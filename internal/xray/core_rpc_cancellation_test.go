package xray

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/proxyman"
	command "github.com/xtls/xray-core/app/proxyman/command"
	managedin "github.com/xtls/xray-core/app/proxyman/inbound"
	managedout "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// Gate admission, not the handler implementation: the RPC constructs the real
// bundled VLESS handler. This models waiting for a busy manager deterministically
// without claiming an observed production Start stall (its Start is currently a
// no-op). The context supplied to AddHandler must be the server RPC context.
type gatedAdmissionManager struct {
	outbound.Manager
	entered  chan context.Context
	release  chan struct{}
	finished chan error
	real     chan bool
}

func (m *gatedAdmissionManager) AddHandler(ctx context.Context, h outbound.Handler) error {
	_, real := h.(*managedout.Handler)
	m.real <- real
	m.entered <- ctx
	<-m.release
	err := m.Manager.AddHandler(ctx, h)
	m.finished <- err
	return err
}

func TestCoreRPCOutboundCancellationDoesNotPublishRealVLESSAfterAdmissionWait(t *testing.T) {
	instance, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	manager, err := managedout.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatedAdmissionManager{Manager: manager, entered: make(chan context.Context, 1), release: make(chan struct{}), finished: make(chan error, 1), real: make(chan bool, 1)}
	var release sync.Once
	defer release.Do(func() { close(gate.release) })
	t.Cleanup(func() { release.Do(func() { close(gate.release) }) })
	inbounds, err := managedin.New(t.Context(), &proxyman.InboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.AddFeature(inbounds); err != nil {
		t.Fatal(err)
	}
	if err := instance.AddFeature(gate); err != nil {
		t.Fatal(err)
	}
	service, err := core.CreateObject(instance, &command.Config{})
	if err != nil {
		t.Fatal(err)
	}
	rpc := grpc.NewServer()
	service.(commander.Service).Register(rpc)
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
	t.Cleanup(func() { _ = conn.Close() })
	config, err := confserial.DecodeJSONConfig(bytes.NewBufferString(`{"outbounds":[{"tag":"cancelled-vless","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	definition, err := config.OutboundConfigs[0].Build()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := command.NewHandlerServiceClient(conn).AddOutbound(ctx, &command.AddOutboundRequest{Outbound: definition})
		result <- err
	}()
	var admission context.Context
	select {
	case admission = <-gate.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("real AddOutbound RPC did not reach manager admission")
	}
	if !<-gate.real {
		t.Fatal("RPC did not construct a real bundled proxy handler")
	}
	cancel()
	select {
	case err := <-result:
		if status.Code(err) != codes.Canceled {
			t.Fatal("client did not observe RPC cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled RPC client did not finish")
	}
	select {
	case <-admission.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("server admission lost the request cancellation")
	}
	release.Do(func() { close(gate.release) })
	select {
	case err := <-gate.finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("late admission ignored the cancelled RPC", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server admission did not finish")
	}
	if manager.GetHandler("cancelled-vless") != nil || manager.GetDefaultHandler() != nil {
		t.Fatal("cancelled RPC installed a late VLESS handler")
	}
}
