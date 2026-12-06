package dnsproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

func TestDeviceRulesUseCommonDNSPolicyWhenUnmatched(t *testing.T) {
	matchers, err := compilePolicyMatchers([]Policy{
		{ID: "common", Rules: []Rule{{Action: "block", Domains: []string{"shared.example", "restricted.example"}}}},
		{ID: "device", SourceMACs: []string{"02:00:00:00:00:10"}, CommonPolicy: "common", UnmatchedWAN: true,
			Rules: []Rule{{Action: "direct", Domains: []string{"shared.example"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{matchers: matchers}
	for _, tc := range []struct {
		policy, domain, target string
		direct                 bool
	}{
		{"device", "shared.example", "device", true},
		{"device", "restricted.example", blockedByRule, false},
		{"device", "other.example", "common", false},
		{"common", "shared.example", blockedByRule, false},
	} {
		target, direct, fallback := s.ruleDNSRoute(tc.policy, tc.domain)
		if target != tc.target || direct != tc.direct || fallback {
			t.Fatalf("%s/%s: got %q direct=%v fallback=%v", tc.policy, tc.domain, target, direct, fallback)
		}
	}
}

func TestDNSDefaultPoolAfterExplicitRules(t *testing.T) {
	for _, graph := range []string{"", "graph:main:default-pool:tcp"} {
		policies := []Policy{
			{ID: "main", DefaultPool: "pool-internet", DefaultPoolGraph: graph, ProxyOutageAction: "wan", Rules: []Rule{
				{Action: "direct", Domains: []string{"bank.example"}},
				{Action: "proxy", Domains: []string{"video.example"}, PoolID: "pool-video"},
			}},
			{ID: "pool-internet", EgressPool: true},
			{ID: "pool-video", EgressPool: true},
		}
		wantDefault := "pool-internet"
		if graph != "" {
			policies = append(policies, Policy{ID: graph, EgressPool: true})
			wantDefault = graph
		}
		matchers, err := compilePolicyMatchers(policies)
		if err != nil {
			t.Fatal(err)
		}
		s := &server{matchers: matchers}
		for _, check := range []struct {
			name, target string
			direct       bool
		}{
			{"bank.example", "main", true},
			{"video.example", "pool-video", false},
			{"other.example", wantDefault, false},
		} {
			target, direct, fallback := s.ruleDNSRoute("main", check.name)
			if target != check.target || direct != check.direct || fallback {
				t.Errorf("graph %q, name %q: got target %q, direct %v, fallback %v", graph, check.name, target, direct, fallback)
			}
		}
	}
}

func TestDNSDefaultPoolWANRequiresLiveFallback(t *testing.T) {
	matchers, err := compilePolicyMatchers([]Policy{
		{ID: "main", DefaultPool: "pool-internet", DefaultPoolWAN: true},
		{ID: "pool-internet", EgressPool: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{matchers: matchers, ruleWANActive: map[string]bool{"resproxy-pool-internet": true}}
	for _, valid := range []bool{false, true} {
		s.stateValid = valid
		target, direct, fallback := s.ruleDNSRoute("main", "other.example")
		if target != "pool-internet" || direct || fallback != valid {
			t.Fatalf("live state %v: got target %q, direct %v, fallback %v", valid, target, direct, fallback)
		}
	}
}

func TestDNSRuleEgressPoolUsesItsOwnRouteCacheAndOutage(t *testing.T) {
	policies := []Policy{
		{ID: "main", SourceCIDRs: []string{"192.0.2.8/32"}, ProxyOutageAction: "wan", Rules: []Rule{
			{Action: "proxy", Domains: []string{"full:strict.service.example"}, PoolID: "pool-one"},
			{Action: "proxy", Domains: []string{"service.example"}, PoolID: "pool-one", OutageAction: "wan"},
			{Action: "proxy", Domains: []string{"full:strict.list.example"}, PoolID: "pool-one", FallbackToList: true},
			{Action: "proxy", Domains: []string{"list.example"}, PoolID: "pool-one", FallbackToList: true, OutageAction: "wan"},
		}},
		{ID: "pool-one", EgressPool: true},
	}
	matchers, err := compilePolicyMatchers(policies)
	if err != nil {
		t.Fatal(err)
	}
	client := func(mark byte) *http.Client {
		return &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			query, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/dns-message"}},
				Body: io.NopCloser(bytes.NewReader(cacheableDoHReply(query, mark)))}, nil
		})}
	}
	pool := "resproxy-pool-one"
	routes := dnsroute.New([]string{"resproxy-main", pool, dnsroute.WANFallbackSelector("pool-one")})
	s := &server{config: Config{Policies: policies, DefaultPolicy: "main", ProxyURL: "https://proxy.invalid/dns-query", DirectURL: "https://wan.invalid/dns-query", Routes: routes},
		matchers: matchers, prefixes: []policyPrefix{{id: "main", prefix: netip.MustParsePrefix("192.0.2.8/32")}},
		proxy: client(11), direct: client(33), policyProxies: map[string]*http.Client{"pool-one": client(22)}, cacheBudget: 1 << 20,
		stateValid: true, ruleWANActive: map[string]bool{pool: true, "resproxy-main": true}}
	stop := routes.Subscribe(s.routeChanged)
	t.Cleanup(stop)
	t.Cleanup(func() { s.requests().close(); s.workers.Wait(); s.closeRouteClients() })
	core := dnsroute.Core{PID: 42, StartTicks: "10"}
	routes.SetCore(core)
	publish := routes.Publisher(core)
	publish("resproxy-main", "node-a")
	publish(pool, "node-b")
	check := func(name, source string, want byte) {
		t.Helper()
		answer := routeAnswer(t, s, name, netip.MustParseAddr(source))
		if want == 0 {
			if answer[3]&15 != 2 {
				t.Fatal("strict DNS rule used fallback")
			}
		} else if answer[3]&15 != 0 || answer[len(answer)-1] != want {
			t.Fatalf("wrong DNS egress for %s: %x", name, answer)
		}
	}
	check("service.example", "192.0.2.8", 22)
	check("list.example", "192.0.2.8", 22)
	check("ordinary.example", "192.0.2.8", 11)
	check("service.example", "192.0.2.9", 33) // A pool never assigns clients.
	publish(pool, "block")
	publish(dnsroute.WANFallbackSelector("pool-one"), "direct-wan")
	check("service.example", "192.0.2.8", 33)
	check("strict.service.example", "192.0.2.8", 0)
	check("ordinary.example", "192.0.2.8", 11)
	check("list.example", "192.0.2.8", 11)
	check("strict.list.example", "192.0.2.8", 11)
	publish("resproxy-main", "")
	check("list.example", "192.0.2.8", 0)
	s.stateValid = false // The ordered route uses the live selectors alone.
	publish("resproxy-main", "block")
	check("list.example", "192.0.2.8", 33)
	check("strict.list.example", "192.0.2.8", 0)
	publish("resproxy-main", "node-a")
	check("list.example", "192.0.2.8", 11)
	publish(pool, "node-b")
	check("service.example", "192.0.2.8", 22)
	check("list.example", "192.0.2.8", 22)
}

func TestManagedDNSWANFallbackEndsAtLiveSelectorChange(t *testing.T) {
	const selector = "resproxy-main"
	const auxiliary = "resproxy-rule-wan:main"
	var proxyCalls, wanCalls atomic.Int32
	s, _ := managedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		if strings.Contains(r.URL.Path, "wan") {
			wanCalls.Add(1)
			_, _ = w.Write(cacheableDoHReply(query, 11))
			return
		}
		proxyCalls.Add(1)
		_, _ = w.Write(cacheableDoHReply(query, 22))
	})
	s.config.DirectURL += "/wan"
	s.config.Routes = dnsroute.New([]string{selector, auxiliary})
	stop := s.config.Routes.Subscribe(s.routeChanged)
	t.Cleanup(stop)
	s.matchers = map[string]domainMatcher{"main": {proxyWAN: true}}
	core := dnsroute.Core{PID: 42, StartTicks: "10", Incarnation: "first-core"}
	s.config.Routes.SetCore(core)
	publish := s.config.Routes.Publisher(core)
	publish(selector, "block")
	publish(auxiliary, "direct-wan")
	source := netip.MustParseAddr("192.0.2.8")
	answer := routeAnswer(t, s, "same.example", source)
	if answer[len(answer)-1] != 11 || wanCalls.Load() != 1 {
		t.Fatal("first DNS request did not use confirmed WAN before the health file was written")
	}
	if s.failureRouteBlocked.Load() != 0 {
		t.Fatal("confirmed WAN incorrectly counted as a blocked DNS route")
	}

	// Simulate recovery before the health writer replaces its old outage file.
	// The next query must leave the WAN cache and use the restored proxy.
	publish(selector, "restored-proxy")
	answer = routeAnswer(t, s, "same.example", source)
	if answer[len(answer)-1] != 22 || wanCalls.Load() != 1 || proxyCalls.Load() != 1 {
		t.Fatal("restored proxy used stale WAN authorization or a WAN cache entry")
	}

	publish(selector, "block")
	publish(auxiliary, "")
	if answer = routeAnswer(t, s, "same.example", source); answer[3]&15 != 2 || wanCalls.Load() != 1 {
		t.Fatal("unconfirmed auxiliary selector allowed WAN")
	}
	publish(auxiliary, "direct-wan")
	s.config.Routes.SetCore(dnsroute.Core{})
	if answer = routeAnswer(t, s, "same.example", source); answer[3]&15 != 2 || wanCalls.Load() != 1 {
		t.Fatal("withdrawn core allowed WAN")
	}
}

func TestRuleWANDNSRequiresConfirmedOutageAndFirstMatch(t *testing.T) {
	m, err := compileMatcher(Policy{Rules: []Rule{
		{Action: "proxy", Domains: []string{"full:private.example.com"}},
		{Action: "proxy", OutageAction: "wan", Domains: []string{"example.com"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "health.json")
	s := &server{config: Config{Mode: "proxy-only", HealthStatePath: path}, matchers: map[string]domainMatcher{"pc": m, "other": m}}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		s.readState()
	}
	write(`{"resproxy-pc":{"selected":"block","runtime_selected":"block","runtime_confirmed":true,"wan_fallback_active":true}}`)
	if !s.useRuleWAN("pc", "www.example.com") || s.useRuleWAN("pc", "private.example.com") || s.useRuleWAN("pc", "unmatched.test") || s.useRuleWAN("other", "www.example.com") {
		t.Fatal("domain rule scope/order or strict DNS mode changed")
	}
	write(`{"resproxy-pc":{"selected":"node","runtime_selected":"node","runtime_confirmed":true,"wan_fallback_active":true}}`)
	if s.useRuleWAN("pc", "www.example.com") {
		t.Fatal("recovered proxy still resolves fallback domains via WAN")
	}
	write(`{"resproxy-pc":{"selected":"block","runtime_selected":"block","runtime_confirmed":false,"wan_fallback_active":true}}`)
	if s.useRuleWAN("pc", "www.example.com") {
		t.Fatal("unconfirmed state authorized WAN")
	}
	write(`{"resproxy-pc":{"selected":"block","runtime_selected":"block","runtime_confirmed":true,"wan_fallback_active":true}}`)
	old := time.Now().Add(-time.Minute)
	os.Chtimes(path, old, old)
	s.readState()
	if s.useRuleWAN("pc", "www.example.com") {
		t.Fatal("stale state authorized WAN")
	}
}

// A saved global WAN mode from an older release must not authorize DNS
// outside the explicit rule, including strict domains and other devices.
func TestLegacyGlobalDNSModeCannotBypassRuleOutagePolicy(t *testing.T) {
	var proxyCalls, wanCalls atomic.Int32
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		http.Error(w, "proxy unavailable", http.StatusServiceUnavailable)
	}))
	defer proxy.Close()
	wan := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wanCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		body[2], body[3] = 0x81, 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(body)
	}))
	defer wan.Close()
	path := filepath.Join(t.TempDir(), "health.json")
	if err := os.WriteFile(path, []byte(`{"resproxy-pc":{"selected":"block","runtime_selected":"block","runtime_confirmed":true,"wan_fallback_active":true},"resproxy-other":{"selected":"block","runtime_selected":"block","runtime_confirmed":true,"wan_fallback_active":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	matcher, err := compileMatcher(Policy{Rules: []Rule{
		{Action: "proxy", Domains: []string{"full:strict.example.com"}},
		{Action: "proxy", OutageAction: "wan", Domains: []string{"example.com"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{config: Config{Mode: "proxy-fallback-wan", DefaultPolicy: "pc", HealthStatePath: path, ProxyURL: proxy.URL + "/dns-query", DirectURL: wan.URL + "/dns-query"},
		proxy: proxy.Client(), direct: wan.Client(), cache: make(map[string]*cacheEntry),
		matchers: map[string]domainMatcher{"pc": matcher}, prefixes: []policyPrefix{{id: "other", prefix: netip.MustParsePrefix("192.0.2.0/24")}}}
	s.readState()
	for _, test := range []struct {
		name, source string
		rcode        byte
	}{
		{"www.example.com", "198.51.100.1", 0},
		{"strict.example.com", "198.51.100.1", 2},
		{"unmatched.test", "198.51.100.1", 2},
		{"www.example.com", "192.0.2.1", 2},
	} {
		answer := s.resolve(context.Background(), dnsQuery(test.name), netip.MustParseAddr(test.source))
		if len(answer) < 12 || answer[3]&15 != test.rcode {
			t.Fatalf("wrong DNS route for %s from %s: %x", test.name, test.source, answer)
		}
	}
	if wanCalls.Load() != 1 || proxyCalls.Load() != 3 {
		t.Fatalf("legacy global fallback bypassed rule scope: WAN=%d proxy=%d", wanCalls.Load(), proxyCalls.Load())
	}
}
