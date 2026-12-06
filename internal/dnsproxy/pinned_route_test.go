package dnsproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

const pinnedTestCore = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// Two resolvers return distinct answers. The local CONNECT gateway chooses
// solely by the immutable scope header, never by the current selector.
func pinnedGateway(t *testing.T, destinations map[string]string) (int, *sync.Map) {
	t.Helper()
	counts := &sync.Map{}
	var mu sync.Mutex
	connections := map[net.Conn]bool{}
	var workers sync.WaitGroup
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("X-XRoute-Core") != pinnedTestCore || len(r.Header.Values("X-XRoute-Path")) != 1 {
			http.Error(w, "missing exact path", http.StatusConflict)
			return
		}
		tag := r.Header.Get("X-XRoute-Path")
		destination := destinations[tag]
		if destination == "" {
			http.Error(w, "unknown path", http.StatusConflict)
			return
		}
		count, _ := counts.LoadOrStore(tag, &atomic.Int32{})
		count.(*atomic.Int32).Add(1)
		upstream, err := net.DialTimeout("tcp", destination, time.Second)
		if err != nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		workers.Add(1)
		defer workers.Done()
		mu.Lock()
		connections[client], connections[upstream] = true, true
		mu.Unlock()
		defer func() {
			client.Close()
			upstream.Close()
			mu.Lock()
			delete(connections, client)
			delete(connections, upstream)
			mu.Unlock()
		}()
		if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err := buffered.Flush(); err != nil {
			return
		}
		copied := make(chan struct{}, 2)
		go func() { io.Copy(upstream, buffered); copied <- struct{}{} }()
		go func() { io.Copy(client, upstream); copied <- struct{}{} }()
		<-copied
		client.Close()
		upstream.Close()
		<-copied
	}))
	t.Cleanup(func() {
		gateway.Close()
		mu.Lock()
		for conn := range connections {
			conn.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	_, port, err := net.SplitHostPort(strings.TrimPrefix(gateway.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return n, counts
}

func pinnedFixture(t *testing.T, first http.HandlerFunc) (*server, func(string, string), context.CancelFunc, *sync.Map, *sync.Map) {
	t.Helper()
	s, publish := managedFixture(t, first)
	second := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(cacheableDoHReply(q, 22))
	}))
	second.EnableHTTP2 = true
	second.StartTLS()
	t.Cleanup(second.Close)
	port, calls := pinnedGateway(t, map[string]string{
		"a": strings.TrimSuffix(strings.TrimPrefix(s.config.ProxyURL, "https://"), "/dns-query"),
		"b": strings.TrimPrefix(second.URL, "https://"),
	})
	life, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	released := &sync.Map{}
	s.config.PolicyProxyPorts = map[string]int{"main": port}
	// Exact dialing must override even a template callback returning no scope.
	template := s.proxy.Transport.(*recoveringTransport)
	template.current.GetProxyConnectHeader = func(context.Context, *url.URL, string) (http.Header, error) { return nil, nil }
	s.config.PathPinner = func(_ string, stamp dnsroute.Stamp) (*dnsroute.PinnedPath, error) {
		count, _ := released.LoadOrStore(stamp.Tag, &atomic.Int32{})
		return dnsroute.NewPinnedPath(pinnedTestCore, stamp.Tag, life, func() { count.(*atomic.Int32).Add(1) })
	}
	return s, publish, cancel, released, calls
}

func mapCount(m *sync.Map, key string) int32 {
	value, ok := m.Load(key)
	if !ok {
		return 0
	}
	return value.(*atomic.Int32).Load()
}

func TestGraphDNSHotRulesUseExistingPinnedInlet(t *testing.T) {
	s, _, _, _, connects := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("new graph rule reached the unrelated resolver")
	})
	const alias = "graph:main:rule:strict:tcp"
	selector := "resproxy-" + alias
	core := dnsroute.Core{PID: 42, StartTicks: "10", Incarnation: pinnedTestCore}
	s.config.Routes.SetCore(core)
	policies := []Policy{{ID: alias, EgressPool: true}, {ID: "main", Rules: []Rule{
		{Action: "proxy", GraphPath: alias, Domains: []string{"strict.test"}, OutageAction: "block"},
	}}}
	if err := s.updatePolicies(policies); err != nil {
		t.Fatal("existing DNS listener rejected a new graph rule", err)
	}
	s.config.Routes.LayoutPublisher(core, []string{selector}, nil)(map[string]string{selector: "b"})
	answer := routeAnswer(t, s, "strict.test", netip.MustParseAddr("192.0.2.1"))
	if answer[3]&15 != 0 || answer[len(answer)-1] != 22 || mapCount(connects, "b") == 0 {
		t.Fatalf("new graph rule did not use its profile's pinned CONNECT listener: %x", answer)
	}
	const missing = "graph:missing:rule:strict:tcp"
	if err := s.updatePolicies([]Policy{{ID: missing, EgressPool: true}, {ID: "main", GraphPath: missing}}); err == nil {
		t.Fatal("graph rule without a profile listener was accepted")
	}
}

func pinnedAnswer(t *testing.T, result <-chan []byte, value byte) {
	t.Helper()
	select {
	case answer := <-result:
		if len(answer) < 12 || answer[3]&15 != 0 || answer[len(answer)-1] != value {
			t.Fatalf("wrong pinned response: %x", answer)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pinned query did not finish")
	}
}

func TestPinnedDNSPlannedSwitchRetainsOldRetryAndSharedRecipients(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var attempts atomic.Int32
	s, publish, _, released, connects := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.ProtoMajor != 2 {
			t.Error("fixture requires HTTP/2")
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
	publish("resproxy-main", "a")
	source := netip.MustParseAddr("192.0.2.1")
	first, shared := make(chan []byte, 1), make(chan []byte, 1)
	query := dnsQuery("held.test")
	s.resolveAsync(t.Context(), query, source, func(b []byte) { first <- b })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("old DNS did not start")
	}
	other := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(other[:2], 42)
	s.resolveAsync(t.Context(), other, source, func(b []byte) { shared <- b })
	waitDNSStats(t, s, func(m map[string]uint64) bool { return m["waiting_shared"] == 1 })
	s.routeMu.Lock()
	old := s.routeClients["resproxy-main"].pinned
	s.routeMu.Unlock()
	publish("resproxy-main", "b")
	if mapCount(released, "a") != 0 {
		t.Fatal("old path released while DNS work is live")
	}
	fresh := routeAnswer(t, s, "held.test", source)
	if fresh[len(fresh)-1] != 22 {
		t.Fatal("fresh DNS used the retired route")
	}
	unblock()
	pinnedAnswer(t, first, 11)
	select {
	case answer := <-shared:
		if len(answer) < 12 || binary.BigEndian.Uint16(answer[:2]) != 42 || answer[len(answer)-1] != 11 {
			t.Fatalf("shared recipient lost old path or ID: %x", answer)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shared recipient did not finish")
	}
	old.mu.Lock()
	refs, closed := old.refs, old.closed
	old.mu.Unlock()
	if refs != 0 || !closed || mapCount(released, "a") != 1 || attempts.Load() != 2 || mapCount(connects, "a") != 2 {
		t.Fatalf("old route drain/retry: refs=%d closed=%v releases=%d attempts=%d connects=%d", refs, closed, mapCount(released, "a"), attempts.Load(), mapCount(connects, "a"))
	}
	if s.dnsFailures.Load() != 0 || s.upstreamTransport.Load() != 0 {
		t.Fatal("planned switch caused DNS failure")
	}
	if again := routeAnswer(t, s, "held.test", source); again[len(again)-1] != 22 {
		t.Fatal("old response poisoned new cache")
	}
}

func TestPinnedDNSQueuedJobKeepsAdmittedPath(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var calls atomic.Int32
	s, publish, _, released, _ := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(cacheableDoHReply(q, 11))
	})
	requests := s.requests()
	requests.mu.Lock()
	requests.budget = 2 * dnsRequestMemory
	requests.pendingLimit = dnsRequestMemory
	requests.mu.Unlock()
	publish("resproxy-main", "a")
	first, queued := make(chan []byte, 1), make(chan []byte, 1)
	source := netip.MustParseAddr("192.0.2.1")
	s.resolveAsync(t.Context(), dnsQuery("first.test"), source, func(b []byte) { first <- b })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first job did not start")
	}
	s.resolveAsync(t.Context(), dnsQuery("queued.test"), source, func(b []byte) { queued <- b })
	waitDNSStats(t, s, func(m map[string]uint64) bool { return m["queued_upstream"] == 1 })
	publish("resproxy-main", "b")
	if mapCount(released, "a") != 0 {
		t.Fatal("queued job lost path pin")
	}
	unblock()
	pinnedAnswer(t, first, 11)
	pinnedAnswer(t, queued, 11)
	if mapCount(released, "a") != 1 || s.dnsFailures.Load() != 0 {
		t.Fatal("queued old path failed or leaked")
	}
}

func TestPinnedDNSCoreDeathCancelsWithoutWANFallback(t *testing.T) {
	started := make(chan struct{})
	s, publish, cancel, released, _ := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done() })
	publish("resproxy-main", "a")
	answer := make(chan []byte, 1)
	s.resolveAsync(t.Context(), dnsQuery("held.test"), netip.MustParseAddr("192.0.2.1"), func(b []byte) { answer <- b })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("query did not start")
	}
	cancel()
	s.config.Routes.SetCore(dnsroute.Core{})
	select {
	case body := <-answer:
		if len(body) < 12 || body[3]&15 != 2 {
			t.Fatal("dead core did not fail closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("core death did not cancel query")
	}
	if s.failureRouteChanged.Load() != 1 || s.upstreamTimeouts.Load() != 0 || s.directUse.Load() != 0 || s.fallbackUse.Load() != 0 || mapCount(released, "a") != 1 {
		t.Fatal("core death misclassified, leaked pin, or used WAN")
	}
}

func TestPinnedDNSQueuedCoreDeathCancelsBeforeDispatch(t *testing.T) {
	started := make(chan struct{})
	var calls atomic.Int32
	s, publish, cancel, released, _ := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-r.Context().Done()
	})
	requests := s.requests()
	requests.mu.Lock()
	requests.budget = 2 * dnsRequestMemory
	requests.pendingLimit = dnsRequestMemory
	requests.mu.Unlock()
	publish("resproxy-main", "a")
	answer := make(chan []byte, 2)
	source := netip.MustParseAddr("192.0.2.1")
	s.resolveAsync(t.Context(), dnsQuery("held.test"), source, func(b []byte) { answer <- b })
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("query did not start")
	}
	s.resolveAsync(t.Context(), dnsQuery("queued.test"), source, func(b []byte) { answer <- b })
	waitDNSStats(t, s, func(m map[string]uint64) bool { return m["queued_upstream"] == 1 })
	cancel()
	s.config.Routes.SetCore(dnsroute.Core{})
	for i := 0; i < 2; i++ {
		select {
		case body := <-answer:
			if len(body) < 12 || body[3]&15 != 2 {
				t.Fatal("dead core did not fail closed")
			}
		case <-time.After(time.Second):
			t.Fatal("core death left queued query waiting")
		}
	}
	s.workers.Wait()
	if calls.Load() != 1 || s.failureRouteChanged.Load() != 2 || s.failureQueue.Load() != 0 || mapCount(released, "a") != 1 {
		t.Fatal("queued dead-core work was dispatched or misclassified")
	}
}

func TestPinnedDNSMissingOwnerCannotDialMutableOrDirect(t *testing.T) {
	s, publish, _, released, _ := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) { t.Error("direct resolver reached") })
	s.config.PathPinner = func(_ string, stamp dnsroute.Stamp) (*dnsroute.PinnedPath, error) {
		path, _ := dnsroute.NewPinnedPath(pinnedTestCore, stamp.Tag, t.Context(), func() { value, _ := released.LoadOrStore("failed", &atomic.Int32{}); value.(*atomic.Int32).Add(1) })
		return path, errors.New("not admitted")
	}
	publish("resproxy-main", "a")
	answer := routeAnswer(t, s, "closed.test", netip.MustParseAddr("192.0.2.1"))
	if answer[3]&15 != 2 || s.upstreamExchanges.Load() != 0 || mapCount(released, "failed") != 2 {
		t.Fatal("missing scoped owner escaped to another path")
	}
}

func TestPinnedDNSSameStampRecoversOneFailedLocalRetain(t *testing.T) {
	s, publish, _, _, _ := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(cacheableDoHReply(q, 11))
	})
	original := s.config.PathPinner
	var attempts atomic.Int32
	s.config.PathPinner = func(selector string, stamp dnsroute.Stamp) (*dnsroute.PinnedPath, error) {
		if attempts.Add(1) == 1 {
			return nil, errors.New("temporarily unavailable")
		}
		return original(selector, stamp)
	}
	publish("resproxy-main", "a")
	answer := routeAnswer(t, s, "recovered.test", netip.MustParseAddr("192.0.2.1"))
	if answer[3]&15 != 0 || answer[len(answer)-1] != 11 || attempts.Load() != 2 {
		t.Fatal("same confirmed stamp remained permanently unavailable")
	}
}

func TestPinnedDNSDeadCoreCannotServeCachedReadiness(t *testing.T) {
	s, publish, cancel, _, _ := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(cacheableDoHReply(q, 11))
	})
	publish("resproxy-main", "a")
	source := netip.MustParseAddr("192.0.2.1")
	if answer := routeAnswer(t, s, "cached.test", source); answer[3]&15 != 0 {
		t.Fatal("warm query failed")
	}
	cancel() // Deliberately delay the registry withdrawal notification.
	if answer := routeAnswer(t, s, "cached.test", source); answer[3]&15 != 2 || s.cacheHits.Load() != 0 {
		t.Fatal("cache bypassed exact core readiness")
	}
}

func TestPinnedDNSWireConnectScopeAndRejection(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusConflict} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverErr := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				reader := bufio.NewReader(conn)
				request, err := http.ReadRequest(reader)
				if err != nil {
					serverErr <- err
					return
				}
				if request.Method != "CONNECT" || request.Host != "resolver.test:53" || request.Header.Get("X-XRoute-Core") != pinnedTestCore || request.Header.Get("X-XRoute-Path") != "old" {
					serverErr <- errors.New("wrong CONNECT scope")
					return
				}
				if status != http.StatusOK {
					io.WriteString(conn, "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
					serverErr <- nil
					return
				}
				io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				length := make([]byte, 2)
				_, err = io.ReadFull(reader, length)
				if err != nil {
					serverErr <- err
					return
				}
				q := make([]byte, int(binary.BigEndian.Uint16(length)))
				_, err = io.ReadFull(reader, q)
				if err == nil {
					body := cacheableDoHReply(q, 11)
					binary.BigEndian.PutUint16(length, uint16(len(body)))
					_, err = conn.Write(append(length, body...))
				}
				serverErr <- err
			}()
			path, err := dnsroute.NewPinnedPath(pinnedTestCore, "old", t.Context(), func() {})
			if err != nil {
				t.Fatal(err)
			}
			defer path.Release()
			ctx, cancel := withPinnedPath(t.Context(), path)
			defer cancel()
			answer, err := exchangeWire(ctx, Endpoint{Protocol: "tcp", Address: "resolver.test:53"}, dnsQuery("wire.test"), false, listener.Addr().(*net.TCPAddr).Port)
			if status == http.StatusOK {
				if err != nil || len(answer) < 12 || answer[len(answer)-1] != 11 {
					t.Fatalf("wire response %x: %v", answer, err)
				}
			} else if !errors.Is(err, errDNSRouteChanged) {
				t.Fatalf("scope rejection: %v", err)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}
