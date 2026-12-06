package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"sync/atomic"
	"testing"
	"time"
)

func TestOwnedWGFamilyNormalizesClampedIdentityAndOverlappingPeers(t *testing.T) {
	secret, peer, other := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	secret[3], peer[4], other[5] = 42, 12, 32
	peer[10] = 255
	body := func(secretKey string, keys ...string) json.RawMessage {
		peers := []map[string]any{}
		for _, key := range keys {
			peers = append(peers, map[string]any{"publicKey": key})
		}
		out, err := json.Marshal(map[string]any{"protocol": "wireguard", "settings": map[string]any{"secretKey": secretKey, "peers": peers}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, err := ownedWGFamily(body(base64.StdEncoding.EncodeToString(secret), base64.StdEncoding.EncodeToString(peer)))
	if err != nil {
		t.Fatal(err)
	}
	for _, encode := range []func([]byte) string{base64.StdEncoding.EncodeToString, base64.RawStdEncoding.EncodeToString, base64.URLEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString, hex.EncodeToString} {
		family, err := ownedWGFamily(body(encode(secret), encode(peer)))
		if err != nil || len(family) != 1 || family[0] != a[0] {
			t.Fatal("valid native WireGuard key encoding rejected", err)
		}
	}
	lower := body(hex.EncodeToString(secret), hex.EncodeToString(peer))
	upper := bytes.Replace(lower, []byte(`"wireguard"`), []byte(`"WIREGUARD"`), 1)
	upperFamily, err := ownedWGFamily(upper)
	if err != nil || len(upperFamily) != 1 || upperFamily[0] != a[0] {
		t.Fatal("protocol case bypassed WG family", err)
	}
	lowerTag, _ := PathTag(lower)
	upperTag, err := PathTag(upper)
	if err != nil || lowerTag != upperTag {
		t.Fatal("protocol case changed canonical WG carrier", err)
	}
	// X25519 clamps these bits; different private-key spellings are one identity.
	secret[0] |= 7
	secret[31] |= 128
	b, err := ownedWGFamily(body(hex.EncodeToString(secret), hex.EncodeToString(other), hex.EncodeToString(peer)))
	if err != nil || len(a) != 1 || len(b) != 2 || a[0] != b[1] {
		t.Fatal("WireGuard family identity mismatch", err)
	}
	runtime := &OwnedRuntime{wgFamilies: map[string]*ownedRuntimeEntry{}, statefulLimit: ownedWGDeviceReservation}
	entry := &ownedRuntimeEntry{anchor: true, refs: 2, ready: make(chan struct{}), done: make(chan struct{})}
	close(entry.ready)
	runtime.wgFamilies[a[0]] = entry
	if _, err := runtime.wgAdmissionLocked(b); !errors.Is(err, ErrOwnedWireGuardConflict) {
		t.Fatal("overlapping peer escaped guard")
	}
	runtime.statefulUsed = ownedWGDeviceReservation
	if _, err := runtime.wgAdmissionLocked(b[:1]); !errors.Is(err, ErrOwnedWireGuardCapacity) {
		t.Fatal("a full device budget was reported as a key conflict", err)
	}
	entry.refs = 1
	victim, err := runtime.wgAdmissionLocked(b)
	if err != nil || victim != entry || !runtime.retireWGAnchorLocked(entry) {
		t.Fatal("idle anchor cannot retire")
	}
	if runtime.wgFamilies[a[0]] != entry {
		t.Fatal("family released before terminal completion")
	}
	victim, err = runtime.wgAdmissionLocked(b)
	if err != nil || victim != entry {
		t.Fatal("retiring Device reservation lost")
	}
	if _, _, err := normalizeOwnedWGBody(body(hex.EncodeToString(make([]byte, 32)), hex.EncodeToString(peer))); err == nil {
		t.Fatal("disabled zero private key became an enabled carrier")
	}
	otherProtocol := json.RawMessage(`{"protocol":"vless","settings":{"peers":"protocol-specific-extension"}}`)
	if unchanged, families, err := normalizeOwnedWGBody(otherProtocol); err != nil || len(families) != 0 || !bytes.Equal(unchanged, otherProtocol) {
		t.Fatal("WG admission parsed another protocol's settings", err)
	}
}

type recordedWGInstall struct {
	OwnedPathAPI
	installs atomic.Int32
}

func (api *recordedWGInstall) OwnedInstall(ctx context.Context, tag string, body json.RawMessage) (command.PathControlResponse, error) {
	api.installs.Add(1)
	return api.OwnedPathAPI.OwnedInstall(ctx, tag, body)
}

func TestOwnedWGResourcesCannotChangeReservedOwnership(t *testing.T) {
	for _, kind := range []string{"secret", "peer", "mtu", "WG-parent", "protocol", "nested-parent", "transport", "credentials"} {
		t.Run(kind, func(t *testing.T) {
			engine, life, _ := ownedWGEngine(t)
			api := &recordedWGInstall{OwnedPathAPI: engine.APIClient}
			var released atomic.Int32
			paths, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), api, 2<<20, func(_ context.Context, out map[string]any) (func(), error) {
				key := make([]byte, 32)
				key[4] = 17
				switch kind {
				case "secret":
					out["settings"].(map[string]any)["secretKey"] = base64.StdEncoding.EncodeToString(key)
				case "peer":
					out["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)["publicKey"] = base64.StdEncoding.EncodeToString(key)
				case "mtu":
					out["settings"].(map[string]any)["mtu"] = 1280
				case "WG-parent":
					out["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": "foreign-carrier"}}
				case "protocol":
					out["protocol"] = "wireguard"
				case "nested-parent":
					out["streamSettings"] = map[string]any{"xhttpSettings": map[string]any{"downloadSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "foreign-carrier"}}}}
				case "transport":
					out["streamSettings"] = map[string]any{"network": "xhttp"}
				case "credentials":
					out["settings"].(map[string]any)["id"] = "22222222-2222-2222-2222-222222222222"
				}
				return func() { released.Add(1) }, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			body := ownedBare(t, 443, "")
			if kind != "protocol" && kind != "nested-parent" && kind != "transport" && kind != "credentials" {
				body, err = json.Marshal(ownedTunnelDefinition(t, "wireguard", ownedTunnelOrigin(t, "A")))
				if err != nil {
					t.Fatal(err)
				}
			}
			if lease, err := paths.AcquireFor(t.Context(), "mutation", body); err == nil {
				lease.Release()
				t.Fatal("helper changed reserved carrier or dependency")
			}
			wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := paths.WaitIdle(wait); err != nil {
				t.Fatal(err)
			}
			if api.installs.Load() != 0 || released.Load() != 1 {
				t.Fatal("mutation reached constructor or skipped owned cleanup", api.installs.Load(), released.Load())
			}
		})
	}
}

func TestOwnedWGHelperMustPreserveReferencePlacement(t *testing.T) {
	for _, swap := range []bool{false, true} {
		t.Run(fmt.Sprint(swap), func(t *testing.T) {
			engine, life, _ := ownedWGEngine(t)
			api := &recordedWGInstall{OwnedPathAPI: engine.APIClient}
			var released atomic.Int32
			paths, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), api, 2<<20, func(_ context.Context, out map[string]any) (func(), error) {
				settings, _ := out["settings"].(map[string]any)
				if fmt.Sprint(settings["port"]) == "443" {
					stream := out["streamSettings"].(map[string]any)
					socket := stream["sockopt"].(map[string]any)
					parent := socket["dialerProxy"]
					if swap {
						download := stream["xhttpSettings"].(map[string]any)["downloadSettings"].(map[string]any)["sockopt"].(map[string]any)
						socket["dialerProxy"], download["dialerProxy"] = download["dialerProxy"], parent
					} else {
						delete(socket, "dialerProxy")
						stream["xhttpSettings"] = map[string]any{"downloadSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": parent}}}
					}
				}
				return func() { released.Add(1) }, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			parent := ownedBare(t, 444, "")
			parentTag, err := PathTag(parent)
			if err != nil {
				t.Fatal(err)
			}
			parents := []PathHandler{{Tag: parentTag, Definition: parent}}
			root, _, err := canonicalPathOutbound(ownedBare(t, 443, parentTag))
			if err != nil {
				t.Fatal(err)
			}
			if swap {
				other := ownedBare(t, 445, "")
				otherTag, err := PathTag(other)
				if err != nil {
					t.Fatal(err)
				}
				parents = append(parents, PathHandler{Tag: otherTag, Definition: other})
				root["streamSettings"].(map[string]any)["xhttpSettings"] = map[string]any{"downloadSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": otherTag}}}
			}
			rootBody, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			definition, err := EncodePath(rootBody, parents)
			if err != nil {
				t.Fatal(err)
			}
			if lease, err := paths.AcquireFor(t.Context(), "edge-placement", definition); err == nil {
				lease.Release()
				t.Fatal("helper moved or swapped parent roles")
			}
			wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := paths.WaitIdle(wait); err != nil {
				t.Fatal(err)
			}
			if int(api.installs.Load()) != len(parents) || int(released.Load()) != len(parents)+1 {
				t.Fatal("changed root reached core or parents leaked", api.installs.Load(), released.Load())
			}
		})
	}
}

type heldWGAck struct {
	OwnedPathAPI
	allow   atomic.Bool
	entered chan struct{}
}

func (api *heldWGAck) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	if request.Action == "ack" && !api.allow.Load() {
		select {
		case api.entered <- struct{}{}:
		default:
		}
		return command.PathControlResponse{}, status.Error(codes.Unavailable, "synthetic lost terminal acknowledgement")
	}
	return api.OwnedPathAPI.OwnedControl(ctx, request)
}

func TestOwnedWGFamilyRemainsReservedUntilTerminalAcknowledgement(t *testing.T) {
	engine, life, _ := ownedWGEngine(t)
	api := &heldWGAck{OwnedPathAPI: engine.APIClient, entered: make(chan struct{}, 1)}
	var constructors atomic.Int32
	paths, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), api, 2<<20, func(_ context.Context, out map[string]any) (func(), error) {
		if out["protocol"] == "wireguard" {
			constructors.Add(1)
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wg := ownedTunnelDefinition(t, "wireguard", ownedTunnelOrigin(t, "A"))
	body, err := json.Marshal(wg)
	if err != nil {
		t.Fatal(err)
	}
	old, err := paths.acquireNode(t.Context(), body, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	old.Release()
	wg["settings"].(map[string]any)["mtu"] = 1280
	next, _ := json.Marshal(wg)
	request, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		lease, err := paths.acquireNode(request, next, nil, "")
		if lease != nil {
			lease.Release()
		}
		done <- err
	}()
	select {
	case <-api.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("old WG never reached terminal ACK")
	}
	paths.mu.Lock()
	reserved, charged := len(paths.wgFamilies), paths.statefulUsed
	paths.mu.Unlock()
	if reserved != 1 || charged != ownedWGDeviceReservation || constructors.Load() != 1 {
		t.Fatal("WG family freed before ACK", reserved, charged, constructors.Load())
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("replacement waiting for ACK did not cancel", err)
	}
	api.allow.Store(true)
	wait, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if err := paths.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
	lease, err := paths.acquireNode(t.Context(), next, nil, "")
	if err != nil {
		t.Fatal("completed family cannot be reused", err)
	}
	if constructors.Load() != 2 {
		t.Fatal("replacement not constructed after ACK")
	}
	lease.Release()
	if err := paths.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func ownedWGEngine(t *testing.T) (*Embedded, context.Context, context.CancelFunc) {
	t.Helper()
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(context.Background())
	t.Cleanup(func() { engine.Close(); stop() })
	return engine, life, stop
}

func TestOwnedWGCancelledWaiterDoesNotCancelSharedCarrier(t *testing.T) {
	engine, life, _ := ownedWGEngine(t)
	api := &gatedOwnedInstall{OwnedPathAPI: engine.APIClient, entered: make(chan context.Context, 8), allow: make(chan struct{})}
	paths, err := NewOwnedRuntime(life, api, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	definition := compiledTunnelFixture(t, ownedTunnelDefinition(t, "wireguard", ownedTunnelOrigin(t, "A")), nil)
	firstCtx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	first := make(chan error, 1)
	go func() {
		lease, err := paths.AcquireFor(firstCtx, "first", definition)
		if lease != nil {
			lease.Release()
		}
		first <- err
	}()
	var build context.Context
	select {
	case build = <-api.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("WG install not entered")
	}
	type result struct {
		lease *OwnedLease
		err   error
	}
	second := make(chan result, 1)
	go func() {
		lease, err := paths.AcquireFor(t.Context(), "second", definition)
		second <- result{lease, err}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		paths.mu.Lock()
		joined := false
		for entry := range paths.live {
			if entry.anchor && entry.refs == 3 {
				joined = true
			}
		}
		paths.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second owner failed to join WG carrier")
		}
		time.Sleep(time.Millisecond)
	}
	cancelFirst()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal("first owner cancellation lost", err)
	}
	if build.Err() != nil {
		t.Fatal("canceled waiter canceled shared Device construction")
	}
	close(api.allow)
	var next result
	select {
	case next = <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("shared WG install stuck")
	}
	if next.err != nil {
		t.Fatal(next.err)
	}
	next.lease.Release()
	wait, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := paths.WaitIdle(wait); err != nil {
		t.Fatal("WG cancellation left resources", err)
	}
}

func TestOwnedWGFailedPreparationReleasesAnchorOnlyAfterCleanup(t *testing.T) {
	engine, life, _ := ownedWGEngine(t)
	var acquired, released atomic.Int32
	paths, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), engine.APIClient, 2<<20, func(_ context.Context, out map[string]any) (func(), error) {
		if out["protocol"] != "wireguard" {
			return nil, nil
		}
		acquired.Add(1)
		return func() { released.Add(1) }, errors.New("synthetic preparation failure")
	})
	if err != nil {
		t.Fatal(err)
	}
	definition := compiledTunnelFixture(t, ownedTunnelDefinition(t, "wireguard", ownedTunnelOrigin(t, "A")), nil)
	if lease, err := paths.AcquireFor(t.Context(), "failed", definition); err == nil {
		lease.Release()
		t.Fatal("failed WG preparation admitted")
	}
	wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := paths.WaitIdle(wait); err != nil {
		t.Fatal("failed WG anchor leaked", err)
	}
	paths.mu.Lock()
	charged, families := paths.statefulUsed, len(paths.wgFamilies)
	paths.mu.Unlock()
	if acquired.Load() != 1 || released.Load() != 1 || charged != 0 || families != 0 {
		t.Fatal("failed WG admission ownership mismatch", acquired.Load(), released.Load(), charged, families)
	}
}
