package dnsproxy

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/testports"
)

func TestWANUnavailableReasonsCountQueriesBeforeExchange(t *testing.T) {
	var result error
	state := &wanDNSState{lookup: func(context.Context) ([]Endpoint, error) { return nil, result }}
	s := &server{config: Config{DefaultPolicy: "main", DirectURL: WANResolverURL}, wanDNS: state}
	for i, reason := range []error{errors.New("ubus unavailable"), errWANDNSPending, errWANDNSUnavailable} {
		result = reason
		_ = state.refresh(t.Context())
		answer := s.resolve(t.Context(), dnsQuery("wan.example"), netip.MustParseAddr("127.0.0.1"))
		if len(answer) < 12 || answer[3]&15 != 2 || s.failureEndpoint.Load() != uint64(i+1) || s.upstreamExchanges.Load() != 0 {
			t.Fatal("unavailable WAN resolver did not fail before exchange")
		}
	}
	for i := range s.wanDNSUnavailable {
		if s.wanDNSUnavailable[i].Load() != 1 {
			t.Fatalf("WAN DNS unavailable reason %d was not counted exactly once", i)
		}
	}
}

func TestWANOneEventRecoversAfterStatusRetryBatchExhaustion(t *testing.T) {
	var calls atomic.Int32
	state := &wanDNSState{lookup: func(context.Context) ([]Endpoint, error) {
		n := calls.Add(1)
		if n >= 2 && n <= 6 {
			return nil, errors.New("temporary status reader failure")
		}
		address := "192.0.2.53:53"
		if n >= 7 {
			address = "192.0.2.54:53"
		}
		return []Endpoint{{Address: address, Interface: "eth1"}}, nil
	}}
	if err := state.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	changes := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { defer close(done); state.watch(ctx, changes, false) }()
	changes <- struct{}{}
	deadline := time.Now().Add(8 * time.Second)
	observedUnavailable := false
	for time.Now().Before(deadline) {
		snapshot := state.current.Load()
		if snapshot != nil && len(snapshot.servers) == 0 {
			observedUnavailable = true
		}
		if snapshot != nil && len(snapshot.servers) == 1 && snapshot.servers[0].Address == "192.0.2.54:53" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	snapshot := state.current.Load()
	if snapshot == nil || len(snapshot.servers) != 1 || snapshot.servers[0].Address != "192.0.2.54:53" {
		t.Fatalf("one failed notification left ISP DNS unavailable after status recovery: calls=%d", calls.Load())
	}
	if !observedUnavailable {
		t.Fatal("exhausted status verification kept authorizing the stale WAN snapshot")
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 7 {
		t.Fatalf("stable WAN continued to be polled: %d", calls.Load())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("recovery watcher did not stop")
	}
}

func TestWANRecoveryWaitStopsOnCancellationOrClosedNotifications(t *testing.T) {
	for _, closed := range []bool{false, true} {
		state := &wanDNSState{lookup: func(context.Context) ([]Endpoint, error) { return nil, errors.New("status reader unavailable") }}
		ctx, cancel := context.WithCancel(t.Context())
		changes := make(chan struct{}, 1)
		done := make(chan struct{})
		go func() { defer close(done); state.watch(ctx, changes, false) }()
		changes <- struct{}{}
		time.Sleep(80 * time.Millisecond)
		if closed {
			close(changes)
		} else {
			cancel()
		}
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatal("closed notification/cancellation retained recovery work")
		}
		cancel()
	}
}

func TestWANConfirmedMissingStatusEndsRecoveryWithoutPolling(t *testing.T) {
	var calls atomic.Int32
	state := &wanDNSState{lookup: func(context.Context) ([]Endpoint, error) {
		if calls.Add(1) == 1 {
			return []Endpoint{{Address: "192.0.2.53:53", Interface: "eth1"}}, nil
		}
		return nil, errWANDNSUnavailable
	}}
	if err := state.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	changes := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { defer close(done); state.watch(ctx, changes, false) }()
	changes <- struct{}{}
	deadline := time.Now().Add(time.Second)
	for len(state.current.Load().servers) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(state.current.Load().servers) != 0 {
		t.Fatal("confirmed down kept using the old resolver")
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 2 {
		t.Fatal("confirmed missing WAN started periodic discovery")
	}
	cancel()
	<-done
}

func TestWANActiveRouteWithoutDNSRecoversWithoutSecondEvent(t *testing.T) {
	const base = `{"interface":[{"up":true,"interface":"wan","proto":"dhcp","l3_device":"eth1","route":[{"target":"0.0.0.0","mask":0}]`
	var calls atomic.Int32
	enteredRetry := make(chan struct{})
	permitRecovery := make(chan struct{})
	state := &wanDNSState{lookup: func(ctx context.Context) ([]Endpoint, error) {
		switch calls.Add(1) {
		case 1:
			return parseWANDNS([]byte(base+`,"dns-server":["192.0.2.53"]}]}`), nil, nil)
		case 2:
			return parseWANDNS([]byte(base+`, "dns-server":[]}]}`), nil, nil)
		case 3:
			close(enteredRetry)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-permitRecovery:
			}
		}
		return parseWANDNS([]byte(base+`,"dns-server":["192.0.2.54"]}]}`), nil, nil)
	}}
	if err := state.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	changes := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { defer close(done); state.watch(ctx, changes, false) }()
	defer func() { cancel(); <-done }()
	changes <- struct{}{}
	select {
	case <-enteredRetry:
	case <-time.After(2 * time.Second):
		t.Fatal("one event with an active default route but no DNS ended discovery")
	}
	if len(state.current.Load().servers) != 0 {
		t.Fatal("DNS discovery continued to authorize stale WAN resolvers")
	}
	close(permitRecovery)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		servers := state.current.Load().servers
		if len(servers) == 1 && servers[0].Address == "192.0.2.54:53" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	servers := state.current.Load().servers
	if len(servers) != 1 || servers[0].Address != "192.0.2.54:53" {
		t.Fatal("later DNS did not become active")
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 3 {
		t.Fatal("successful discovery continued polling")
	}
}

func TestWANStartupRecoversWithoutInterfaceNotification(t *testing.T) {
	for _, test := range []struct {
		name  string
		first error
	}{
		{"pending-peer-dns", errWANDNSPending},
		{"temporary-status-failure", errors.New("temporary status reader failure")},
		{"confirmed-uplink-down", errWANDNSUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			ports, release := testports.Reserve(t, 1, 1)
			var calls atomic.Int32
			retried := make(chan struct{})
			prepared, err := Prepare(Config{
				Port: ports[0], ProxyPort: ports[1], ProxyURL: "https://1.1.1.1/dns-query",
				DirectURL: WANResolverURL, Mode: "proxy-only", DefaultPolicy: "main",
				WANNameservers: func(context.Context) ([]Endpoint, error) {
					switch calls.Add(1) {
					case 1:
						return nil, test.first
					case 2:
						close(retried)
					}
					return []Endpoint{{Address: "192.0.2.53:53", Interface: "eth1"}}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			release()
			stop, _, err := prepared.Start(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if errors.Is(test.first, errWANDNSUnavailable) {
				select {
				case <-retried:
					t.Fatal("confirmed uplink down triggered startup discovery")
				case <-time.After(100 * time.Millisecond):
				}
				return
			}
			select {
			case <-retried:
			case <-time.After(2 * time.Second):
				t.Fatal("failed startup discovery required an interface notification")
			}
			deadline := time.Now().Add(time.Second)
			for {
				servers := prepared.server.wanDNS.current.Load().servers
				if len(servers) == 1 && servers[0].Address == "192.0.2.53:53" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("startup retry did not install the discovered resolver")
				}
				time.Sleep(time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond)
			if calls.Load() != 2 {
				t.Fatal("startup recovery continued polling after success")
			}
		})
	}
}

func TestWANMissingInterfaceListRequiresAnotherRead(t *testing.T) {
	for _, body := range []string{`null`, `{}`, `{"interface":null}`, `{"interface":{}}`} {
		_, err := parseWANDNS([]byte(body), nil, nil)
		if err == nil || errors.Is(err, errWANDNSUnavailable) {
			t.Fatalf("incomplete netifd reply became a confirmed down event: %s", body)
		}
	}
	if _, err := parseWANDNS([]byte(`{"interface":[]}`), nil, nil); !errors.Is(err, errWANDNSUnavailable) {
		t.Fatal("an explicit empty netifd dump did not confirm the uplink is absent", err)
	}
}
