package dnsproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func pinnedCorePorts(t *testing.T) xray.BaseConfig {
	t.Helper()
	var held []net.Listener
	defer func() {
		for _, listener := range held {
			listener.Close()
		}
	}()
	allocate := func() int {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, listener)
		return listener.Addr().(*net.TCPAddr).Port
	}
	base := xray.DefaultBaseConfig()
	base.ProbeBudget = 1
	base.APIPort, base.TransparentPort, base.HTTPPort, base.SocksPort, base.DNSPolicyBasePort = allocate(), allocate(), allocate(), allocate(), allocate()
	for attempt := 0; attempt < 100; attempt++ {
		first, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := first.Addr().(*net.TCPAddr).Port
		batch := []net.Listener{first}
		for n := 1; n < 3 && port+n <= 65535; n++ {
			next, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port+n))
			if err != nil {
				break
			}
			batch = append(batch, next)
		}
		if len(batch) == 3 {
			held = append(held, batch...)
			base.ProbeBasePort = port
			return base
		}
		for _, listener := range batch {
			listener.Close()
		}
	}
	t.Fatal("no private core test port range")
	return base
}

func TestPinnedDNSRealCorePlannedSwitchAndHTTP2Retry(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var attempts atomic.Int32
	s, _ := managedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.ProtoMajor != 2 {
			t.Error("expected HTTP/2")
			return
		}
		if attempts.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(cacheableDoHReply(q, 11))
	})
	second := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(cacheableDoHReply(q, 22))
	}))
	second.EnableHTTP2 = true
	second.StartTLS()
	t.Cleanup(second.Close)
	base := pinnedCorePorts(t)
	body, err := xray.RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := xray.StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	// testing.T cancels its context before running Cleanup. Keep the actual
	// core alive until the explicit drain/close below has completed.
	life, cancel := context.WithCancel(context.Background())
	runtime, err := xray.NewOwnedRuntime(life, engine.APIClient, 1<<20)
	if err != nil {
		engine.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.requests().close()
		s.workers.Wait()
		s.closeRouteClients()
		defer cancel()
		defer engine.Close()
		ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
		defer stop()
		tx, err := runtime.BeginStaticSelection(ctx, "resproxy-main", "block")
		if err == nil {
			err = tx.Commit()
		}
		if err == nil {
			err = runtime.WaitIdle(ctx)
		}
		if err != nil {
			t.Error("exact DNS core resources did not drain", err)
		}
	})
	identity := dnsroute.Core{PID: 42, StartTicks: "10", Incarnation: runtime.CoreID()}
	s.config.Routes.SetCore(identity)
	observed := s.config.Routes.Publisher(identity)
	s.config.PolicyProxyPorts = map[string]int{"main": base.DNSPolicyBasePort}
	s.config.PathPinner = func(_ string, stamp dnsroute.Stamp) (*dnsroute.PinnedPath, error) {
		if stamp.CoreID != runtime.CoreID() {
			return nil, errors.New("wrong core")
		}
		return runtime.PinDNSPath(stamp.Tag)
	}
	publish := func(name, address string) {
		definition, _ := json.Marshal(map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": address, "finalRules": []any{map[string]any{"action": "allow"}}}})
		tx, err := runtime.BeginSelection(t.Context(), "resproxy-main", name, definition)
		if err != nil {
			t.Fatal(err)
		}
		observed("resproxy-main", tx.SelectedTag())
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	publish("A", strings.TrimSuffix(strings.TrimPrefix(s.config.ProxyURL, "https://"), "/dns-query"))
	source := netip.MustParseAddr("192.0.2.1")
	old := make(chan []byte, 1)
	s.resolveAsync(t.Context(), dnsQuery("same.test"), source, func(b []byte) { old <- b })
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("old core path did not carry DNS")
	}
	publish("B", strings.TrimPrefix(second.URL, "https://"))
	if fresh := routeAnswer(t, s, "same.test", source); fresh[len(fresh)-1] != 22 {
		t.Fatal("new DNS did not use B")
	}
	unblock()
	pinnedAnswer(t, old, 11)
	if attempts.Load() != 2 || s.dnsFailures.Load() != 0 {
		t.Fatalf("old real-core retry failed: attempts=%d DNS failures=%d", attempts.Load(), s.dnsFailures.Load())
	}
	if again := routeAnswer(t, s, "same.test", source); again[len(again)-1] != 22 {
		t.Fatal("old core response replaced new cache")
	}
}
