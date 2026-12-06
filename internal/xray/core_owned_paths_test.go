package xray

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/proxyman"
	command "github.com/xtls/xray-core/app/proxyman/command"
	managedin "github.com/xtls/xray-core/app/proxyman/inbound"
	managedout "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func ownedPathFixture(t *testing.T, wrap func(*managedout.Manager) outbound.Manager) (*grpc.ClientConn, *managedout.Manager) {
	t.Helper()
	instance, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	manager, err := managedout.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var installed outbound.Manager = manager
	if wrap != nil {
		installed = wrap(manager)
	}
	inputs, err := managedin.New(t.Context(), &proxyman.InboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err = instance.AddFeature(inputs); err != nil {
		t.Fatal(err)
	}
	if err = instance.AddFeature(installed); err != nil {
		t.Fatal(err)
	}
	svc, err := core.CreateObject(instance, &command.Config{})
	if err != nil {
		t.Fatal(err)
	}
	rpc := grpc.NewServer()
	svc.(commander.Service).Register(rpc)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rpc.Stop)
	go func() { _ = rpc.Serve(listener) }()
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, manager
}

func ownedDefinition(t *testing.T, tag string) *core.OutboundHandlerConfig {
	t.Helper()
	config, err := confserial.DecodeJSONConfig(bytes.NewBufferString(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	config.OutboundConfigs[0].Tag = tag
	definition, err := config.OutboundConfigs[0].Build()
	if err != nil {
		t.Fatal(err)
	}
	return definition
}

func ownedControl(t *testing.T, conn *grpc.ClientConn, action, tag, id string) command.PathControlResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result, err := command.ControlOwnedPath(ctx, conn, command.PathControlRequest{Action: action, Tag: tag, RequestID: id})
	if err != nil {
		t.Fatalf("path %s: %v", action, err)
	}
	return result
}

func waitOwnedDrain(t *testing.T, conn *grpc.ClientConn, tag string) {
	t.Helper()
	result := ownedControl(t, conn, "wait", tag, "")
	if !result.Drained || result.Installed {
		t.Fatal("terminal observation did not prove actual drain")
	}
}

func TestCoreOwnedPathLostAcknowledgementAndDrainIdentity(t *testing.T) {
	conn, manager := ownedPathFixture(t, nil)
	id := "11111111111111111111111111111111"
	reserved := ownedControl(t, conn, "reserve", "", id)
	if retry := ownedControl(t, conn, "reserve", "", id); retry.Tag != reserved.Tag {
		t.Fatal("reserve retry created another ticket")
	}
	definition := ownedDefinition(t, reserved.Tag)
	// Discard the successful response, as a controller must after losing its
	// acknowledgement. Reconciliation and retry must retain the same object.
	if _, err := command.InstallOwnedPath(t.Context(), conn, definition); err != nil {
		t.Fatal(err)
	}
	first := manager.GetHandler(reserved.Tag)
	if first == nil {
		t.Fatal("handler not installed")
	}
	if result := ownedControl(t, conn, "status", reserved.Tag, ""); !result.Installed || result.Drained {
		t.Fatal("lost ack could not be reconciled")
	}
	if _, err := command.InstallOwnedPath(t.Context(), conn, definition); err != nil || manager.GetHandler(reserved.Tag) != first {
		t.Fatal("install retry replaced handler", err)
	}
	_, release := outbound.Acquire(manager, reserved.Tag)
	defer release()
	retired := ownedControl(t, conn, "retire", reserved.Tag, "")
	if retired.Installed || retired.Drained {
		t.Fatal("tag absence was confused with drain")
	}
	if _, err := command.ControlOwnedPath(t.Context(), conn, command.PathControlRequest{Action: "ack", Tag: reserved.Tag}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("live retirement acknowledged", err)
	}
	second := ownedControl(t, conn, "reserve", "", "22222222222222222222222222222222")
	if second.Tag == reserved.Tag {
		t.Fatal("physical tag reused")
	}
	if _, err := command.InstallOwnedPath(t.Context(), conn, ownedDefinition(t, second.Tag)); err != nil {
		t.Fatal(err)
	}
	release()
	waitOwnedDrain(t, conn, reserved.Tag)
	ownedControl(t, conn, "ack", reserved.Tag, "")
	if _, err := command.InstallOwnedPath(t.Context(), conn, definition); status.Code(err) != codes.NotFound {
		t.Fatal("old install resurrected acknowledged ticket", err)
	}
	if _, err := command.ControlOwnedPath(t.Context(), conn, command.PathControlRequest{Action: "status", Tag: reserved.Tag}); status.Code(err) != codes.NotFound {
		t.Fatal("unknown ticket mistaken for drain", err)
	}
	if manager.GetHandler(second.Tag) == nil {
		t.Fatal("old ticket cleanup removed new installation")
	}
	if _, err := command.ControlOwnedPath(t.Context(), conn, command.PathControlRequest{Action: "reserve", RequestID: id}); status.Code(err) != codes.AlreadyExists {
		t.Fatal("late reserve retry created an orphan after acknowledgement", err)
	}
	third := ownedControl(t, conn, "reserve", "", "11111111111111111111111111111112")
	if third.Tag == reserved.Tag {
		t.Fatal("new allocation reused physical installation")
	}
}

type ownedAdmissionGate struct {
	*managedout.Manager
	entered chan context.Context
	allow   chan struct{}
	done    chan error
	after   bool
}

func (g *ownedAdmissionGate) AddHandler(ctx context.Context, h outbound.Handler) error {
	if g.after {
		err := g.Manager.AddHandler(ctx, h)
		g.entered <- ctx
		<-g.allow
		g.done <- err
		return err
	}
	g.entered <- ctx
	<-g.allow
	err := g.Manager.AddHandler(ctx, h)
	g.done <- err
	return err
}

func TestCoreOwnedRetireAfterPublicationBeforeAckDoesNotForceCloseSession(t *testing.T) {
	gate := &ownedAdmissionGate{entered: make(chan context.Context, 1), allow: make(chan struct{}), done: make(chan error, 1), after: true}
	var allow sync.Once
	defer allow.Do(func() { close(gate.allow) })
	conn, manager := ownedPathFixture(t, func(m *managedout.Manager) outbound.Manager { gate.Manager = m; return gate })
	p, settings := lifetimeProbeFixture(t)
	close(p.finishClose)
	var finish sync.Once
	defer finish.Do(func() { close(p.finish) })
	ticket := ownedControl(t, conn, "reserve", "", "44444444444444444444444444444444")
	definition := &core.OutboundHandlerConfig{Tag: ticket.Tag, ProxySettings: serial.ToTypedMessage(settings)}
	result := make(chan error, 1)
	go func() { _, err := command.InstallOwnedPath(t.Context(), conn, definition); result <- err }()
	select {
	case <-gate.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler not published")
	}
	h, release := outbound.Acquire(manager, ticket.Tag)
	defer release()
	if h == nil {
		t.Fatal("published handler missing")
	}
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 443)}})
	reader, writer := pipe.New()
	dispatched := make(chan struct{})
	go func() {
		outbound.DispatchRetained(ctx, h, &transport.Link{Reader: reader, Writer: writer}, release)
		close(dispatched)
	}()
	select {
	case <-p.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("session not started")
	}
	if ownedControl(t, conn, "retire", ticket.Tag, "").Drained {
		t.Fatal("live session considered drained")
	}
	allow.Do(func() { close(gate.allow) })
	select {
	case <-result:
	case <-time.After(3 * time.Second):
		t.Fatal("install reconciliation stuck")
	}
	wait, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	_, waitErr := command.ControlOwnedPath(wait, conn, command.PathControlRequest{Action: "wait", Tag: ticket.Tag})
	cancel()
	if status.Code(waitErr) != codes.DeadlineExceeded {
		t.Fatal("observation did not wait for the live stream", waitErr)
	}
	select {
	case <-p.closing:
		t.Fatal("lost admission acknowledgement forced a graceful retirement closed")
	default:
	}
	select {
	case <-dispatched:
		t.Fatal("planned retirement cancelled active session")
	default:
	}
	finish.Do(func() { close(p.finish) })
	select {
	case <-dispatched:
	case <-time.After(3 * time.Second):
		t.Fatal("session did not finish")
	}
	waitOwnedDrain(t, conn, ticket.Tag)
	ownedControl(t, conn, "ack", ticket.Tag, "")
}

func TestCoreForcedShutdownCancelsOrdinaryProducer(t *testing.T) {
	conn, manager := ownedPathFixture(t, nil)
	p, settings := lifetimeProbeFixture(t)
	close(p.finishClose)
	var finish sync.Once
	defer finish.Do(func() { close(p.finish) })
	ticket := ownedControl(t, conn, "reserve", "", "55555555555555555555555555555555")
	if _, err := command.InstallOwnedPath(t.Context(), conn, &core.OutboundHandlerConfig{Tag: ticket.Tag, ProxySettings: serial.ToTypedMessage(settings)}); err != nil {
		t.Fatal(err)
	}
	h, release := outbound.Acquire(manager, ticket.Tag)
	defer release()
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 443)}})
	reader, writer := pipe.New()
	dispatched := make(chan struct{})
	go func() {
		outbound.DispatchRetained(ctx, h, &transport.Link{Reader: reader, Writer: writer}, release)
		close(dispatched)
	}()
	select {
	case <-p.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("session did not start")
	}
	closed := make(chan struct{})
	go func() { manager.Close(); close(closed) }()
	select {
	case <-dispatched:
	case <-time.After(3 * time.Second):
		t.Fatal("forced shutdown did not cancel ordinary producer")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("forced shutdown did not finish")
	}
}

func TestCoreOwnedPathRetirementCancelsPendingRealAdmission(t *testing.T) {
	for _, cancelRPC := range []bool{false, true} {
		t.Run(fmt.Sprint("cancel-rpc-", cancelRPC), func(t *testing.T) {
			gate := &ownedAdmissionGate{entered: make(chan context.Context, 1), allow: make(chan struct{}), done: make(chan error, 1)}
			var once sync.Once
			defer once.Do(func() { close(gate.allow) })
			conn, manager := ownedPathFixture(t, func(m *managedout.Manager) outbound.Manager { gate.Manager = m; return gate })
			ticket := ownedControl(t, conn, "reserve", "", "33333333333333333333333333333333")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { _, err := command.InstallOwnedPath(ctx, conn, ownedDefinition(t, ticket.Tag)); result <- err }()
			var admission context.Context
			select {
			case admission = <-gate.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("real handler admission not reached")
			}
			if cancelRPC {
				cancel()
				select {
				case <-result:
				case <-time.After(3 * time.Second):
					t.Fatal("RPC cancellation stuck")
				}
			}
			retiring := ownedControl(t, conn, "retire", ticket.Tag, "")
			if retiring.Drained {
				t.Fatal("pending constructor/admission considered drained")
			}
			if admission.Err() == nil {
				t.Fatal("ticket cancellation not synchronously visible to admission")
			}
			if _, err := command.ControlOwnedPath(t.Context(), conn, command.PathControlRequest{Action: "ack", Tag: ticket.Tag}); status.Code(err) != codes.FailedPrecondition {
				t.Fatal("pending admission forgotten", err)
			}
			once.Do(func() { close(gate.allow) })
			select {
			case err := <-gate.done:
				if err == nil {
					t.Fatal("cancelled admission published handler")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("admission failed to stop")
			}
			if !cancelRPC {
				select {
				case <-result:
				case <-time.After(3 * time.Second):
					t.Fatal("install response stuck")
				}
			}
			waitOwnedDrain(t, conn, ticket.Tag)
			if manager.GetHandler(ticket.Tag) != nil {
				t.Fatal("cancelled path became visible")
			}
			ownedControl(t, conn, "ack", ticket.Tag, "")
		})
	}
}

func TestCoreExactRetirementCannotRemoveReplacement(t *testing.T) {
	manager, err := managedout.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	old := &admissionHandler{tag: "same"}
	replacement := &admissionHandler{tag: "same"}
	if err := manager.AddHandler(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	if err := manager.RemoveHandlerExact(t.Context(), old.Tag(), old); err != nil {
		t.Fatal(err)
	}
	if err := manager.AddHandler(t.Context(), replacement); err != nil {
		t.Fatal(err)
	}
	if err := manager.RemoveHandlerExact(t.Context(), old.Tag(), old); err == nil {
		t.Fatal("stale remove accepted replacement identity")
	}
	if manager.GetHandler(old.Tag()) != replacement {
		t.Fatal("stale remove removed replacement")
	}
}

func TestCoreOwnedReservationBudgetRetainsRetiringAndRecoversAfterAck(t *testing.T) {
	conn, _ := ownedPathFixture(t, nil)
	var tickets []command.PathControlResponse
	for n := 0; n < 2048; n++ {
		request := command.PathControlRequest{Action: "reserve", RequestID: fmt.Sprintf("%032x", n)}
		result, err := command.ControlOwnedPath(t.Context(), conn, request)
		if status.Code(err) == codes.ResourceExhausted {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		tickets = append(tickets, result)
	}
	if len(tickets) == 0 || len(tickets) >= 2048 {
		t.Fatal("reservation budget not enforced")
	}
	ticket := tickets[0]
	if !ownedControl(t, conn, "retire", ticket.Tag, "").Drained {
		t.Fatal("never installed ticket could not be retired")
	}
	request := command.PathControlRequest{Action: "reserve", RequestID: "ffffffffffffffffffffffffffffffff"}
	if _, err := command.ControlOwnedPath(t.Context(), conn, request); status.Code(err) != codes.ResourceExhausted {
		t.Fatal("reservation freed before terminal acknowledgement", err)
	}
	ownedControl(t, conn, "ack", ticket.Tag, "")
	if _, err := command.ControlOwnedPath(t.Context(), conn, request); err != nil {
		t.Fatal("ack did not return reservation", err)
	}
}

func TestCoreOwnedIdentityChangesWithNewInstanceInSameProcess(t *testing.T) {
	one, _ := ownedPathFixture(t, nil)
	two, _ := ownedPathFixture(t, nil)
	first := ownedControl(t, one, "identity", "", "")
	second := ownedControl(t, two, "identity", "", "")
	if first.CoreID == "" || first.CoreID == second.CoreID {
		t.Fatal("core incarnation identity reused")
	}
	if _, err := command.ControlOwnedPath(t.Context(), two, command.PathControlRequest{Action: "reserve", CoreID: first.CoreID, RequestID: "77777777777777777777777777777777"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("stale core identity allocated into a new instance", err)
	}
}
