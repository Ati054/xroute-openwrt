package daemon

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphDNSProjectionSharesPinnedInletAndPreservesStrictRule(t *testing.T) {
	const policyID = "main"
	defaultKey := xray.GraphRouteKey{Policy: policyID}
	strictKey := xray.GraphRouteKey{Policy: policyID, Rule: "strict"}
	base := xray.DefaultBaseConfig()
	base.GraphRoutes = []xray.GraphRouteKey{defaultKey, strictKey}
	base.Policies = []xray.BasePolicy{
		{ID: policyID, Rules: []xray.RouteRule{
			{ID: strictKey.Rule, Action: "proxy", PoolID: "pool", Domains: []string{"service.test"}},
			{ID: "direct", Action: "direct", ProxyOutageAction: "wan", Domains: []string{"direct.test"}},
		}},
		{ID: "pool", EgressPool: true},
	}
	ports := dnsProxyPortsFromBase(base)
	if ports[graphDNSAlias(defaultKey)] != ports[policyID] || ports[graphDNSAlias(strictKey)] != ports[policyID] {
		t.Fatal("graph queries were not bound to the owning pinned inlet")
	}
	for _, p := range dnsPoliciesFromBase(base) {
		if p.ID != policyID {
			continue
		}
		if p.GraphPath != graphDNSAlias(defaultKey) || p.ProxyOutageAction != "wan" ||
			p.Rules[0].GraphPath != graphDNSAlias(strictKey) || p.Rules[0].PoolID != "" || p.Rules[0].OutageAction != "block" ||
			p.Rules[1].Action != "direct" || p.Rules[1].GraphPath != "" {
			t.Fatalf("wrong rule routing projection: %+v", p)
		}
		return
	}
	t.Fatal("missing DNS policy")
}

func TestGraphNetworkStateKeepsAppliedOutageAndFallbackPermission(t *testing.T) {
	cfg := captureInputFixture()
	cfg.Base.Policies = []xray.BasePolicy{
		{ID: "main", Rules: []xray.RouteRule{
			{ID: "svc", Action: "proxy", Domains: []string{"service.example.test"}, PoolID: "pool", FallbackToList: true},
		}},
		{ID: "pool", EgressPool: true},
	}
	cfg.Base.GraphRoutes = []xray.GraphRouteKey{{Policy: "main"}, {Policy: "main", Rule: "svc"}}
	marshal := func(v any) json.RawMessage {
		t.Helper()
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	capture, err := EncodeCaptureRestore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := generation.StateManifest{
		Applied: marshal(cfg), Resolved: marshal(cfg.Base), Capture: capture,
		Routes: []generation.StateRoute{
			{Policy: "main", Target: "default", Outage: "block"},
			{Policy: "main", Rule: "svc", Target: "dedicated", FallbackTarget: "default", Outage: "block"},
		},
	}
	authorize := func(state *generation.StateManifest) {
		state.Authorization = marshal(graphNetworkAuthorization{
			Routes: state.Routes, DNSMode: cfg.DNSMode, DNSProxyURL: cfg.DNSProxyURL, DNSWANURL: cfg.DNSDirectURL,
		})
	}
	authorize(&m)
	if err := validateGraphNetworkState(t.Context(), m, nil); err != nil {
		t.Fatal("valid applied graph network rejected", err)
	}
	for _, change := range []func(*generation.StateManifest){
		func(next *generation.StateManifest) { next.Routes[1].Outage = "wan" },
		func(next *generation.StateManifest) { next.Routes[1].FallbackTarget = "different-pool" },
		func(next *generation.StateManifest) { next.Routes[1].Rule = "other" },
		func(next *generation.StateManifest) { next.Capture = json.RawMessage(`{"enabled":false}`) },
	} {
		next := m
		next.Routes = slices.Clone(m.Routes)
		change(&next)
		authorize(&next)
		if err := validateGraphNetworkState(t.Context(), next, nil); !errors.Is(err, generation.ErrInvalidState) {
			t.Fatal("graph changed applied authorization", err)
		}
	}
}

func TestGraphLayoutDerivesOnlyLocallyAuthorizedExits(t *testing.T) {
	config := captureInputFixture()
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "service", Action: "proxy", PoolID: "pool", FallbackToList: true, Domains: []string{"service.test"}},
		{ID: "direct", Action: "direct", Domains: []string{"direct.test"}},
	}
	config.Base.Policies = append(config.Base.Policies, xray.BasePolicy{ID: "pool", EgressPool: true})
	main := xray.GraphRouteKey{Policy: "main"}
	service := xray.GraphRouteKey{Policy: "main", Rule: "service"}
	layout, routes, err := graphRouteLayout(config.Base, map[xray.GraphRouteKey]string{main: "existing", service: "separate"})
	if err != nil || !slices.Equal(layout, []xray.GraphRouteKey{main, service}) || routes[1].Outage != "block" || routes[1].FallbackTarget != "existing" {
		t.Fatal("graph layout widened local permission or lost the opted-in fallback", err)
	}
	for _, choices := range []map[xray.GraphRouteKey]string{
		{service: "missing-backup"},
		{{Policy: "main", Rule: "direct"}: "proxy"},
		{{Policy: "pool"}: "proxy"},
		{main: "same", service: "same"},
	} {
		if _, _, err := graphRouteLayout(config.Base, choices); !errors.Is(err, generation.ErrInvalidState) {
			t.Fatal("invalid graph target assignment broadened existing rules", err)
		}
	}
}
