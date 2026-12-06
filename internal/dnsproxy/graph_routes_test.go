package dnsproxy

import (
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

func TestGraphDNSRoutesFollowConfirmedSelectionsAndLocalWANPermission(t *testing.T) {
	const main = "graph:main:default:tcp"
	const strict = "graph:main:rule:strict:tcp"
	const reserve = "graph:main:rule:reserve:tcp"
	policies := []Policy{
		{ID: main, EgressPool: true},
		{ID: strict, EgressPool: true},
		{ID: reserve, EgressPool: true},
		{ID: "main", GraphPath: main, ProxyOutageAction: "wan", Rules: []Rule{
			{Action: "direct", Domains: []string{"direct.test"}},
			{Action: "proxy", Domains: []string{"legacy.test"}},
			{Action: "proxy", Domains: []string{"strict.test"}, GraphPath: strict, OutageAction: "block"},
			{Action: "proxy", Domains: []string{"reserve.test"}, GraphPath: reserve, OutageAction: "wan"},
		}},
	}
	matchers, err := compilePolicyMatchers(policies)
	if err != nil {
		t.Fatal(err)
	}
	registry := dnsroute.New([]string{"resproxy-" + main, "resproxy-" + strict, "resproxy-" + reserve})
	core := dnsroute.Core{PID: 12, StartTicks: "100", Incarnation: "core-a"}
	registry.SetCore(core)
	publish := registry.Publisher(core)
	s := &server{config: Config{Routes: registry}, matchers: matchers}
	assertRoute := func(domain, wantTarget string, wantDirect, wantFallback bool) {
		t.Helper()
		target, direct, fallback := s.ruleDNSRoute("main", domain)
		if target != wantTarget || direct != wantDirect || fallback != wantFallback {
			t.Fatalf("%s chose %q direct=%t fallback=%t", domain, target, direct, fallback)
		}
	}
	assertRoute("direct.test", "main", true, false)
	assertRoute("legacy.test", "main", false, false)
	assertRoute("plain.test", main, false, false)
	assertRoute("reserve.test", reserve, false, false)
	for _, alias := range []string{main, strict, reserve} {
		publish("resproxy-"+alias, "direct-wan")
	}
	assertRoute("plain.test", main, false, true)
	assertRoute("legacy.test", "main", false, false)
	assertRoute("strict.test", strict, false, false)
	assertRoute("reserve.test", reserve, false, true)
	publish("resproxy-"+reserve, "owned-selected-exit")
	assertRoute("reserve.test", reserve, false, false)
	registry.SetCore(dnsroute.Core{PID: core.PID, StartTicks: core.StartTicks, Incarnation: "core-b"})
	publish("resproxy-"+main, "direct-wan")
	assertRoute("plain.test", main, false, false)
}
