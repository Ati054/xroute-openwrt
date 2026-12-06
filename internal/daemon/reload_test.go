package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/health"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestDNSTestWaitsForControllerSocketAfterCoreStartup(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir()}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		reply, err := RequestDNSTest(ctx, paths, "example.com", "02:11:22:33:44:55")
		if err == nil && (len(reply) != 1 || reply[0].RCode != 2) {
			err = errors.New("wrong diagnostic response")
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("diagnostic returned before service readiness: %v", err)
	case <-time.After(60 * time.Millisecond):
	}
	_, stop, err := startReloadServer(ctx, paths, func(req reloadRequest) (reloadResult, bool) {
		if req.operation != "dns-test" || req.domain != "example.com" || req.source != "02:11:22:33:44:55" {
			return reloadResult{Status: "error", Error: "wrong DNS diagnostic request"}, true
		}
		return reloadResult{Status: "applied", DNS: []dnsproxy.DiagnosticReply{{Type: "A", RCode: 2}}}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func reloadFixture() settings.Config {
	return settings.Config{Enabled: true, RouteEnabled: true, Base: xray.DefaultBaseConfig(), Subscriptions: []settings.Subscription{{ID: "fixture", URL: "https://example.com/fixture"}}, Policies: []settings.Policy{{ID: "main", Mode: "best", SelectionOrder: []string{"country:CA"}, Health: health.Policy{ActiveLivenessSeconds: 3}}}}
}

func TestMonitoringReloadPreservesCatalogAndChangesOnlyHealth(t *testing.T) {
	previous := reloadFixture()
	next := reloadFixture()
	next.Policies[0].Health.ActiveLivenessSeconds = 5
	next.Policies[0].Health.HistoryLimitKiB = 256
	path := filepath.Join(t.TempDir(), "pool.json")
	nodes := []catalog.Node{{ID: "node", ProviderID: "fixture", Label: "fixture", Country: "CA", Protocol: "vless", Transport: "tcp", Server: "127.0.0.1", Port: 443, Credentials: map[string]string{"uuid": "11111111-1111-4111-8111-111111111111"}}}
	if err := applyMonitoringReload(context.Background(), previous, next, nodes, path); err != nil {
		t.Fatal(err)
	}
	var pool struct {
		Outbounds map[string]any `json:"outbounds"`
		Policies  map[string]struct {
			Policy struct {
				Liveness     int `json:"active_liveness_interval_seconds"`
				HistoryLimit int `json:"history_limit_kib"`
			} `json:"policy"`
		} `json:"health_policies"`
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(body, &pool); err != nil {
		t.Fatal(err)
	}
	if len(pool.Outbounds) != 1 || pool.Policies["resproxy-main"].Policy.Liveness != 5 || pool.Policies["resproxy-main"].Policy.HistoryLimit != 256 || previous.Policies[0].Health.ActiveLivenessSeconds != 3 {
		t.Fatalf("reload changed catalog/previous config: %s", body)
	}
}

func TestStructuralReloadRequiresRestartWithoutPublishing(t *testing.T) {
	for _, change := range []func(*settings.Config){
		func(c *settings.Config) { c.DNSMode = "proxy-only" },
		func(c *settings.Config) { c.Base.TransparentPort++ },
		func(c *settings.Config) { c.RouteEnabled = false },
		func(c *settings.Config) { c.Capture.IPv6Mode = "direct" },
		func(c *settings.Config) { c.Capture.DirectIPs = []string{"203.0.113.4/32"} },
	} {
		previous := reloadFixture()
		next := reloadFixture()
		change(&next)
		path := filepath.Join(t.TempDir(), "pool.json")
		err := applyMonitoringReload(context.Background(), previous, next, nil, path)
		if !errors.Is(err, ErrRestartRequired) {
			t.Fatalf("structural change accepted: %v", err)
		}
		if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("structural reload published health contract")
		}
	}
}

func TestExpiredReloadDoesNotPublish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	previous := reloadFixture()
	next := reloadFixture()
	next.Policies[0].Health.ActiveLivenessSeconds = 5
	path := filepath.Join(t.TempDir(), "pool.json")
	if err := applyMonitoringReload(ctx, previous, next, nil, path); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired request wrote pool")
	}
}

func TestUnchangedReloadDoesNotRewritePool(t *testing.T) {
	config := reloadFixture()
	path := filepath.Join(t.TempDir(), "pool.json")
	if err := applyMonitoringReload(context.Background(), config, config, nil, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unchanged reload rewrote pool")
	}
}

func TestReloadSocketRequiresExplicitRestartResponse(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Unix sockets are exercised on Linux and ARM")
	}
	paths := Paths{RunRoot: t.TempDir()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests, stop, err := startReloadServer(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	go func() { request := <-requests; request.reply <- reloadResult{Status: "restart"} }()
	call, cancelCall := context.WithTimeout(ctx, 2*time.Second)
	defer cancelCall()
	if err := RequestReload(call, paths); !errors.Is(err, ErrRestartRequired) {
		t.Fatal(err)
	}
}

func TestReloadDeadlines(t *testing.T) {
	started := time.Unix(123, 0)
	for _, test := range []struct {
		name        string
		operation   string
		caller      time.Time
		work, reply time.Duration
	}{
		{name: "no caller deadline", operation: "reload", work: 30 * time.Second, reply: 65 * time.Second},
		{name: "caller before work", operation: "reload", caller: started.Add(2 * time.Second), work: 2 * time.Second, reply: 2 * time.Second},
		{name: "caller during confirmation", operation: "reload", caller: started.Add(45 * time.Second), work: 30 * time.Second, reply: 45 * time.Second},
		{name: "caller after server limit", operation: "reload", caller: started.Add(90 * time.Second), work: 30 * time.Second, reply: 65 * time.Second},
		{name: "expired", operation: "reload", caller: started.Add(-time.Second), work: -time.Second, reply: -time.Second},
		{name: "init without caller deadline", operation: "init-reload", work: 65 * time.Second, reply: 105 * time.Second},
		{name: "init caller before work", operation: "init-reload", caller: started.Add(50 * time.Second), work: 50 * time.Second, reply: 50 * time.Second},
		{name: "init caller during confirmation", operation: "init-reload", caller: started.Add(75 * time.Second), work: 65 * time.Second, reply: 75 * time.Second},
		{name: "init caller after server limit", operation: "init-reload", caller: started.Add(120 * time.Second), work: 65 * time.Second, reply: 105 * time.Second},
		{name: "expired init", operation: "init-reload", caller: started.Add(-time.Second), work: -time.Second, reply: -time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			work, reply := reloadDeadlines(started, test.caller, test.operation)
			if !work.Equal(started.Add(test.work)) || !reply.Equal(started.Add(test.reply)) {
				t.Fatalf("got work=%s reply=%s", work.Sub(started), reply.Sub(started))
			}
		})
	}
}

func TestReloadSocketAppliesWorkLimitByOperation(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Unix sockets are exercised on Linux and ARM")
	}
	paths := Paths{RunRoot: t.TempDir()}
	deadlines := make(chan time.Time, 1)
	_, stop, err := startReloadServer(t.Context(), paths, func(req reloadRequest) (reloadResult, bool) {
		deadline, _ := req.ctx.Deadline()
		deadlines <- deadline
		return reloadResult{Status: "applied"}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	started := time.Now()
	if err := RequestReload(t.Context(), paths); err != nil {
		t.Fatal(err)
	}
	if got := <-deadlines; got.Before(started.Add(30*time.Second)) || got.After(time.Now().Add(30*time.Second)) {
		t.Fatalf("wrong reload work deadline: %s after request", got.Sub(started))
	}
	started = time.Now()
	if err := RequestInitReload(t.Context(), paths, ""); err != nil {
		t.Fatal(err)
	}
	if got := <-deadlines; got.Before(started.Add(65*time.Second)) || got.After(time.Now().Add(65*time.Second)) {
		t.Fatalf("wrong init reload work deadline: %s after request", got.Sub(started))
	}
	caller, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	want, _ := caller.Deadline()
	if err := RequestReload(caller, paths); err != nil {
		t.Fatal(err)
	}
	if got := <-deadlines; !got.Equal(want) {
		t.Fatalf("reload ignored caller deadline: got %v, want %v", got, want)
	}
	if err := RequestInitReload(caller, paths, ""); err != nil {
		t.Fatal(err)
	}
	if got := <-deadlines; !got.Equal(want) {
		t.Fatalf("init reload ignored caller deadline: got %v, want %v", got, want)
	}
	for _, operation := range []string{"refresh", "dns-test", "wan-dns-refresh", "capture-restore"} {
		started := time.Now()
		if _, err := exchangeControl(t.Context(), paths, controlMessage{Operation: operation}); err != nil {
			t.Fatal(err)
		}
		if got := <-deadlines; got.Before(started.Add(20*time.Second)) || got.After(time.Now().Add(20*time.Second)) {
			t.Fatalf("%s changed work deadline to %s after request", operation, got.Sub(started))
		}
	}
}

func TestCaptureOnlyReloadClassification(t *testing.T) {
	previous, next := reloadFixture(), reloadFixture()
	next.Capture.IPv6Mode = "block"
	next.Capture.DirectIPs = []string{"203.0.113.4/32"}
	if !captureOnly(previous, next) {
		t.Fatal("capture edits require an unnecessary restart")
	}
	next.DNSMode = "proxy-only"
	if captureOnly(previous, next) {
		t.Fatal("DNS edit incorrectly applied as capture-only")
	}
	next = reloadFixture()
	next.Policies[0].Health.ActiveLivenessSeconds++
	if captureOnly(previous, next) {
		t.Fatal("health edit incorrectly applied as capture-only")
	}
}
