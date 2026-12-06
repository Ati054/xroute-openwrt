package xray

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	managed "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/types/known/durationpb"
)

type lifetimeProbe struct {
	entered, finish, closing, finishClose chan struct{}
	closeOnce                             sync.Once
}

func (p *lifetimeProbe) Process(ctx context.Context, _ *transport.Link, _ internet.Dialer) error {
	close(p.entered)
	select {
	case <-p.finish:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *lifetimeProbe) Close() error {
	p.closeOnce.Do(func() { close(p.closing); <-p.finishClose })
	return nil
}

var lifetimeProbes = struct {
	sync.Mutex
	once  sync.Once
	next  atomic.Int64
	items map[int64]*lifetimeProbe
}{items: make(map[int64]*lifetimeProbe)}

func lifetimeProbeFixture(t *testing.T) (*lifetimeProbe, *durationpb.Duration) {
	t.Helper()
	lifetimeProbes.once.Do(func() {
		common.Must(common.RegisterConfig((*durationpb.Duration)(nil), func(_ context.Context, raw any) (any, error) {
			name := raw.(*durationpb.Duration).Seconds
			lifetimeProbes.Lock()
			defer lifetimeProbes.Unlock()
			return lifetimeProbes.items[name], nil
		}))
	})
	p := &lifetimeProbe{entered: make(chan struct{}), finish: make(chan struct{}), closing: make(chan struct{}), finishClose: make(chan struct{})}
	key := lifetimeProbes.next.Add(1)
	lifetimeProbes.Lock()
	lifetimeProbes.items[key] = p
	lifetimeProbes.Unlock()
	t.Cleanup(func() { lifetimeProbes.Lock(); delete(lifetimeProbes.items, key); lifetimeProbes.Unlock() })
	return p, &durationpb.Duration{Seconds: key}
}

func TestCoreLookupLeaseSurvivesRemovalAndDrainedWaitsForResourceCleanup(t *testing.T) {
	p, settings := lifetimeProbeFixture(t)
	var finish, finishClose sync.Once
	defer finish.Do(func() { close(p.finish) })
	defer finishClose.Do(func() { close(p.finishClose) })
	instance, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.Close()
	})
	manager, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.AddFeature(manager); err != nil {
		t.Fatal(err)
	}
	if err := core.AddOutboundHandler(instance, &core.OutboundHandlerConfig{Tag: "retiring", ProxySettings: serial.ToTypedMessage(settings)}); err != nil {
		t.Fatal(err)
	}
	h, lease := outbound.Acquire(manager, "retiring")
	if h == nil {
		t.Fatal("handler not acquired")
	}
	defer lease()
	lifetime := h.(outbound.RetainableHandler)
	if err := manager.RemoveHandler(t.Context(), "retiring"); err != nil {
		t.Fatal(err)
	}
	if manager.GetHandler("retiring") != nil {
		t.Fatal("removed handler discoverable")
	}
	select {
	case <-p.closing:
		t.Fatal("lookup lease did not protect pending dispatch")
	default:
	}
	select {
	case <-lifetime.Drained():
		t.Fatal("absence was mistaken for drain")
	default:
	}
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 443)}})
	reader, writer := pipe.New()
	done := make(chan struct{})
	go func() {
		outbound.DispatchRetained(ctx, h, &transport.Link{Reader: reader, Writer: writer}, lease)
		close(done)
	}()
	select {
	case <-p.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("retained dispatch rejected after removal")
	}
	if _, live := lifetime.Retain(); live {
		t.Fatal("retired handler accepted a new session")
	}
	finish.Do(func() { close(p.finish) })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("dispatch did not release its session")
	}
	select {
	case <-p.closing:
	case <-time.After(3 * time.Second):
		t.Fatal("retired resource cleanup did not start")
	}
	select {
	case <-lifetime.Drained():
		t.Fatal("drain published before resource cleanup finished")
	default:
	}
	finishClose.Do(func() { close(p.finishClose) })
	select {
	case <-lifetime.Drained():
	case <-time.After(3 * time.Second):
		t.Fatal("actual completed drain not observable")
	}
}

func TestCoreMuxCompletionBelongsToSessionAndRunsOnce(t *testing.T) {
	manager := mux.NewSessionManager()
	var completed atomic.Int32
	s := manager.AllocateWithCompletion(&mux.ClientStrategy{}, nil, nil, func() { completed.Add(1) })
	if s == nil || completed.Load() != 0 {
		t.Fatal("session did not retain completion")
	}
	s.Close(false)
	s.Close(false)
	manager.Close()
	if completed.Load() != 0 {
		t.Fatal("session released before its final input frame finished")
	}
	s.FinishInput()
	s.FinishInput()
	if completed.Load() != 1 {
		t.Fatal("session completion was lost or duplicated")
	}
}

func TestCoreMuxInputCompletionWaitsForRemoteSessionClose(t *testing.T) {
	manager := mux.NewSessionManager()
	var completed atomic.Int32
	s := manager.AllocateWithCompletion(&mux.ClientStrategy{}, nil, nil, func() { completed.Add(1) })
	if s == nil {
		t.Fatal("session not allocated")
	}
	s.FinishInput()
	if completed.Load() != 0 {
		t.Fatal("input EOF released a still open session")
	}
	s.Close(false)
	if completed.Load() != 1 {
		t.Fatal("completed session did not release handler")
	}
}

func TestCoreMuxMutexWriterClosePreservesAlreadyQueuedFrames(t *testing.T) {
	reader, writer := pipe.New()
	guard := &mux.MutexWriter{Writer: writer}
	frame := buf.New()
	frame.WriteString("pending-frame")
	if err := guard.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	frames, err := reader.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(frames)
	if len(frames) != 1 || string(frames[0].Bytes()) != "pending-frame" {
		t.Fatal("graceful close dropped pending frames")
	}
	if _, err := reader.ReadMultiBuffer(); err != io.EOF {
		t.Fatal("close did not reach wrapped pipe", err)
	}
}

func TestCoreDialerDrainWaitsForTransportLeaseAndCleanup(t *testing.T) {
	stream := &internet.MemoryStreamConfig{}
	lease := stream.AcquireDialer()
	entered, allow := make(chan struct{}), make(chan struct{})
	stream.RegisterDialerCleanup("test", func() { close(entered); <-allow })
	var once sync.Once
	defer once.Do(func() { close(allow) })
	stream.RetireDialers()
	done := make(chan struct{})
	go func() { stream.WaitDialers(); close(done) }()
	select {
	case <-done:
		t.Fatal("active transport lease was not retained")
	default:
	}
	go lease()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("cleanup did not start")
	}
	select {
	case <-done:
		t.Fatal("cleanup callback was mistaken for complete")
	default:
	}
	once.Do(func() { close(allow) })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("dialer drain not signalled")
	}
}
