package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/features/outbound"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func ownedBare(t *testing.T, port int, parent string) json.RawMessage {
	t.Helper()
	out := map[string]any{"protocol": "vless", "settings": map[string]any{"address": "127.0.0.1", "port": port, "id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}}
	if parent != "" {
		out["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": parent}}
	}
	body, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

type gatedOwnedInstall struct {
	OwnedPathAPI
	entered chan context.Context
	allow   chan struct{}
}

func (a *gatedOwnedInstall) OwnedInstall(ctx context.Context, tag string, body json.RawMessage) (command.PathControlResponse, error) {
	a.entered <- ctx
	select {
	case <-a.allow:
		return a.OwnedPathAPI.OwnedInstall(ctx, tag, body)
	case <-ctx.Done():
		return command.PathControlResponse{}, ctx.Err()
	}
}

func TestOwnedRuntimeCancellingOneOwnerDoesNotCancelSharedInstallation(t *testing.T) {
	conn, manager := ownedPathFixture(t, nil)
	api := &gatedOwnedInstall{OwnedPathAPI: &APIClient{conn: conn}, entered: make(chan context.Context, 1), allow: make(chan struct{})}
	life, stop := context.WithCancel(t.Context())
	defer stop()
	runtime, err := NewOwnedRuntime(life, api, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	body := ownedBare(t, 443, "")
	ctxA, cancelA := context.WithCancel(t.Context())
	defer cancelA()
	first := make(chan error, 1)
	go func() {
		lease, err := runtime.Acquire(ctxA, body)
		if lease != nil {
			lease.Release()
		}
		first <- err
	}()
	var admission context.Context
	select {
	case admission = <-api.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("shared installation did not start")
	}
	type result struct {
		lease *OwnedLease
		err   error
	}
	second := make(chan result, 1)
	go func() { lease, err := runtime.Acquire(t.Context(), body); second <- result{lease, err} }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		runtime.mu.Lock()
		refs := 0
		for entry := range runtime.live {
			refs += entry.refs
		}
		runtime.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second owner did not join pending installation")
		}
		time.Sleep(time.Millisecond)
	}
	cancelA()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("first owner did not cancel independently", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled owner stuck")
	}
	if admission.Err() != nil {
		t.Fatal("one owner cancelled another owner's installation")
	}
	close(api.allow)
	var acquired result
	select {
	case acquired = <-second:
	case <-time.After(3 * time.Second):
		t.Fatal("remaining owner did not finish")
	}
	if acquired.err != nil {
		t.Fatal(acquired.err)
	}
	if manager.GetHandler(acquired.lease.Tag) == nil {
		t.Fatal("remaining owner's path not installed")
	}
	acquired.lease.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedRuntimeCanReturnToServerWhileOldIncarnationDrains(t *testing.T) {
	conn, manager := ownedPathFixture(t, nil)
	life, stop := context.WithCancel(t.Context())
	defer stop()
	runtime, err := NewOwnedRuntime(life, &APIClient{conn: conn}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	body := ownedBare(t, 443, "")
	old, err := runtime.Acquire(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	h, session := outbound.Acquire(manager, old.Tag)
	defer session()
	old.Release()
	fresh, err := runtime.Acquire(t.Context(), body)
	if err != nil {
		t.Fatal("long old session blocked returning to a healthy server", err)
	}
	defer fresh.Release()
	if old.Tag == fresh.Tag {
		t.Fatal("retiring physical identity reused")
	}
	runtime.mu.Lock()
	charged, live := runtime.used, len(runtime.live)
	runtime.mu.Unlock()
	if live != 2 || charged != old.entry.charge+fresh.entry.charge {
		t.Fatal("retiring incarnation lost its resource reservation")
	}
	select {
	case <-h.(outbound.RetainableHandler).Drained():
		t.Fatal("returning to same server force closed old session")
	default:
	}
	fresh.Release()
	session()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedRuntimeWithdrawalStopsAdmissionWithoutCancellingOldSessions(t *testing.T) {
	conn, manager := ownedPathFixture(t, nil)
	life, stop := context.WithCancel(t.Context())
	defer stop()
	runtime, err := NewOwnedRuntime(life, &APIClient{conn: conn}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	h, session := outbound.Acquire(manager, lease.Tag)
	defer session()
	runtime.StopAdmission()
	if _, err := runtime.Acquire(t.Context(), ownedBare(t, 444, "")); !errors.Is(err, ErrOwnedAdmissionStopped) {
		t.Fatal("withdrawn core admitted a new path", err)
	}
	if _, err := runtime.Pin(lease.Tag); !errors.Is(err, ErrOwnedAdmissionStopped) {
		t.Fatal("withdrawn core admitted a new owner", err)
	}
	select {
	case <-h.(outbound.RetainableHandler).Drained():
		t.Fatal("admission withdrawal closed old sessions")
	default:
	}
	lease.Release()
	session()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("withdrawal also disabled old core cleanup", err)
	}
}

func ownedCascade(t *testing.T) json.RawMessage {
	t.Helper()
	grandparent := ownedBare(t, 441, "")
	g, err := PathTag(grandparent)
	if err != nil {
		t.Fatal(err)
	}
	parent := ownedBare(t, 442, g)
	p, err := PathTag(parent)
	if err != nil {
		t.Fatal(err)
	}
	body, err := EncodePath(ownedBare(t, 443, p), []PathHandler{{Tag: g, Definition: grandparent}, {Tag: p, Definition: parent}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestOwnedRuntimeSharesParentsButKeepsProbeAndActiveRootsIndependent(t *testing.T) {
	conn, manager := ownedPathFixture(t, nil)
	api := &APIClient{conn: conn}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runtime, err := NewOwnedRuntime(ctx, api, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	body := ownedCascade(t)
	active, err := runtime.AcquireFor(t.Context(), "active", body)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Release()
	probe, err := runtime.AcquireFor(t.Context(), "probe", body)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Release()
	if active.Tag == probe.Tag {
		t.Fatal("probe reused measured active root")
	}
	parent := active.entry.parents[0]
	grandparent := parent.entry.parents[0]
	if parent.Tag != probe.entry.parents[0].Tag {
		t.Fatal("immutable parent was duplicated")
	}
	_, activeSession := outbound.Acquire(manager, active.Tag)
	defer activeSession()
	_, parentSession := outbound.Acquire(manager, parent.Tag)
	defer parentSession()
	active.Release()
	probe.Release()
	wait, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	if err := probe.WaitReleased(wait); err != nil {
		t.Fatal(err)
	}
	if manager.GetHandler(parent.Tag) == nil || manager.GetHandler(grandparent.Tag) == nil {
		t.Fatal("probe retirement removed active root's ancestors")
	}
	activeSession()
	if err := active.WaitReleased(wait); err != nil {
		t.Fatal(err)
	}
	// The parent still owns a pending dispatch/producer even though both leaves
	// have drained. Its own ancestor must survive until that parent releases.
	ownedControl(t, conn, "retire", parent.Tag, "")
	observe, done := context.WithTimeout(t.Context(), 25*time.Millisecond)
	_, err = command.ControlOwnedPath(observe, conn, command.PathControlRequest{Action: "wait", Tag: parent.Tag})
	done()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatal("parent producer not included in drain", err)
	}
	if manager.GetHandler(grandparent.Tag) == nil {
		t.Fatal("grandparent removed before parent producer drained")
	}
	parentSession()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
	if len(manager.ListHandlers(t.Context())) != 0 {
		t.Fatal("completed path left installed handlers")
	}
}

type lostOwnedAcknowledgement struct {
	OwnedPathAPI
	action string
	lost   atomic.Bool
}

func (a *lostOwnedAcknowledgement) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	result, err := a.OwnedPathAPI.OwnedControl(ctx, request)
	if err == nil && request.Action == a.action && a.lost.CompareAndSwap(false, true) {
		return result, status.Error(codes.Unavailable, "test dropped acknowledgement")
	}
	return result, err
}

func (a *lostOwnedAcknowledgement) OwnedInstall(ctx context.Context, tag string, definition json.RawMessage) (command.PathControlResponse, error) {
	result, err := a.OwnedPathAPI.OwnedInstall(ctx, tag, definition)
	if err == nil && a.action == "install" && a.lost.CompareAndSwap(false, true) {
		return result, status.Error(codes.Unavailable, "test dropped acknowledgement")
	}
	return result, err
}

func TestOwnedRuntimeReconcilesLostReserveInstallAndTerminalAcknowledgements(t *testing.T) {
	for _, action := range []string{"reserve", "install", "ack"} {
		t.Run(action, func(t *testing.T) {
			conn, manager := ownedPathFixture(t, nil)
			api := &lostOwnedAcknowledgement{OwnedPathAPI: &APIClient{conn: conn}, action: action}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runtime, err := NewOwnedRuntime(ctx, api, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			lease, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
			if action == "reserve" {
				if err == nil {
					lease.Release()
					t.Fatal("uncertain reservation was exposed as an installed path")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if manager.GetHandler(lease.Tag) == nil {
					t.Fatal("ack loss duplicated or forgot installed path")
				}
				lease.Release()
			}
			wait, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			if err := runtime.WaitIdle(wait); err != nil {
				t.Fatal("uncertain path cleanup stuck", err)
			}
			if !api.lost.Load() {
				t.Fatal("fixture did not drop requested acknowledgement")
			}
			if len(manager.ListHandlers(t.Context())) != 0 {
				t.Fatal("lost acknowledgement left installed path")
			}
		})
	}
}
