package xray

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	managed "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/types/known/anypb"
)

var candidateRecords = struct {
	sync.Mutex
	once         sync.Once
	made, closed map[string]int
	contexts     map[string]context.Context
}{made: map[string]int{}, closed: map[string]int{}, contexts: map[string]context.Context{}}

type candidateProxy struct{ name string }

func (*candidateProxy) Process(context.Context, *transport.Link, internet.Dialer) error { return nil }
func (p *candidateProxy) Close() error {
	candidateRecords.Lock()
	defer candidateRecords.Unlock()
	candidateRecords.closed[p.name]++
	return nil
}

type retainErrorManager struct{ outbound.Manager }

func (m retainErrorManager) AddHandler(ctx context.Context, h outbound.Handler) error {
	if err := m.Manager.AddHandler(ctx, h); err != nil {
		return err
	}
	return errors.New("acknowledgement error after retaining handler")
}

func registerCandidateProxy() {
	candidateRecords.once.Do(func() {
		common.Must(common.RegisterConfig((*anypb.Any)(nil), func(ctx context.Context, raw any) (any, error) {
			name := string(raw.(*anypb.Any).Value)
			candidateRecords.Lock()
			candidateRecords.made[name]++
			candidateRecords.contexts[name] = ctx
			candidateRecords.Unlock()
			return &candidateProxy{name}, nil
		}))
	})
}

func resetCandidateRecord(t *testing.T, name string) {
	t.Helper()
	candidateRecords.Lock()
	delete(candidateRecords.made, name)
	delete(candidateRecords.closed, name)
	delete(candidateRecords.contexts, name)
	candidateRecords.Unlock()
}

func TestCoreRejectedOutboundCandidateClosesResourcesWithoutClosingRetainedHandler(t *testing.T) {
	registerCandidateProxy()
	for _, retain := range []bool{false, true} {
		name := t.Name() + "-duplicate"
		if retain {
			name = t.Name() + "-retained"
		}
		resetCandidateRecord(t, name)
		m, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
		if err != nil {
			t.Fatal(err)
		}
		server, err := core.New(&core.Config{})
		if err != nil {
			t.Fatal(err)
		}
		var manager outbound.Manager = m
		if retain {
			manager = retainErrorManager{m}
		}
		if err := server.AddFeature(manager); err != nil {
			t.Fatal(err)
		}
		config := &core.OutboundHandlerConfig{Tag: "candidate", ProxySettings: serial.ToTypedMessage(&anypb.Any{TypeUrl: "xroute.test.candidate", Value: []byte(name)})}
		if retain {
			if err := core.AddOutboundHandler(server, config); err == nil {
				t.Fatal("retaining manager error lost")
			}
		} else {
			if err := core.AddOutboundHandler(server, config); err != nil {
				t.Fatal(err)
			}
			if err := core.AddOutboundHandler(server, config); err == nil {
				t.Fatal("duplicate accepted")
			}
		}
		candidateRecords.Lock()
		made, closed := candidateRecords.made[name], candidateRecords.closed[name]
		candidateRecords.Unlock()
		wantMade, wantClosed := 2, 1
		if retain {
			wantMade, wantClosed = 1, 0
		}
		if made != wantMade || closed != wantClosed || m.GetHandler("candidate") == nil {
			t.Fatalf("candidate lifetime incorrect: made=%d closed=%d", made, closed)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

type cancelAdmissionManager struct {
	outbound.Manager
	cancel context.CancelFunc
}

func (m cancelAdmissionManager) AddHandler(ctx context.Context, h outbound.Handler) error {
	m.cancel()
	return m.Manager.AddHandler(ctx, h)
}

func TestCoreAPIAdmissionUsesRequestContextButInstalledHandlerUsesCoreLifetime(t *testing.T) {
	registerCandidateProxy()
	for _, cancelled := range []bool{true, false} {
		name := t.Name() + "-retained"
		if cancelled {
			name = t.Name() + "-cancelled"
		}
		resetCandidateRecord(t, name)
		m, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
		if err != nil {
			t.Fatal(err)
		}
		server, err := core.New(&core.Config{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		var manager outbound.Manager = m
		if cancelled {
			manager = cancelAdmissionManager{Manager: m, cancel: cancel}
		}
		if err := server.AddFeature(manager); err != nil {
			t.Fatal(err)
		}
		config := &core.OutboundHandlerConfig{Tag: "candidate", ProxySettings: serial.ToTypedMessage(&anypb.Any{TypeUrl: "xroute.test.candidate", Value: []byte(name)})}
		err = core.AddOutboundHandlerWithContext(ctx, server, config)
		cancel()
		candidateRecords.Lock()
		made, closed, lifetime := candidateRecords.made[name], candidateRecords.closed[name], candidateRecords.contexts[name]
		candidateRecords.Unlock()
		if made != 1 || lifetime == nil || lifetime.Err() != nil {
			t.Fatal("handler construction borrowed the transient API request lifetime")
		}
		if cancelled {
			if !errors.Is(err, context.Canceled) || closed != 1 || m.GetHandler("candidate") != nil || m.GetDefaultHandler() != nil {
				t.Fatal("cancelled API admission leaked a published handler or candidate resources", err, closed)
			}
		} else if err != nil || closed != 0 || m.GetHandler("candidate") == nil {
			t.Fatal("successful API admission did not retain its handler", err, closed)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
