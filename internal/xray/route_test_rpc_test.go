package xray

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestLiveRouteQueryReportsRuleAndRespectsProfileOrder(t *testing.T) {
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	base.Policies[0].UnmatchedWAN = true
	base.Policies[0].Rules = []RouteRule{
		{ID: "restricted", Action: "block", Domains: []string{"restricted.example"}},
		{ID: "exceptions", Action: "direct", Domains: []string{"domain:example"}},
	}
	base.Policies = append(base.Policies, BasePolicy{ID: "work", SourceCIDRs: []string{"192.0.2.16/32"}, UnmatchedWAN: true})
	release := ownedTestLayout(t, &base)
	data, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := StartEmbedded(data, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct {
		source, destination string
		decision            RouteDecision
	}{
		{"", "restricted.example", RouteDecision{"main", "restricted", "block"}},
		{"", "open.example", RouteDecision{"main", "exceptions", "direct-wan"}},
		{"192.0.2.16", "restricted.example", RouteDecision{"work", "", "direct-wan"}},
		{"", "unmatched.test", RouteDecision{"main", "", "direct-wan"}},
	} {
		decision, err := engine.TestRoute(ctx, RouteQuery{Destination: tc.destination, Source: tc.source, Network: "tcp", Port: 443})
		if err != nil || decision != tc.decision {
			t.Fatalf("%s via %s: got %+v, %v", tc.destination, tc.source, decision, err)
		}
	}
}

func TestDeviceCardOverridesOnlyItsOwnResources(t *testing.T) {
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	base.Policies[0].UnmatchedWAN = true
	base.Policies[0].Rules = []RouteRule{{ID: "common", Action: "block", Domains: []string{"shared.example", "restricted.example"}}}
	base.Policies = append(base.Policies,
		BasePolicy{ID: "device-mac", DeviceRules: true, SourceMACs: []string{"02:00:00:00:00:10"}, UnmatchedWAN: true,
			Rules: []RouteRule{{ID: "specific", Action: "direct", Domains: []string{"shared.example"}}}},
		BasePolicy{ID: "device-ip", DeviceRules: true, SourceCIDRs: []string{"192.0.2.16/32"}, UnmatchedWAN: true,
			Rules: []RouteRule{{ID: "specific", Action: "direct", Domains: []string{"shared.example"}}}})
	release := ownedTestLayout(t, &base)
	data, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := StartEmbedded(data, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct {
		source, destination string
		decision            RouteDecision
	}{
		{"02:00:00:00:00:10", "shared.example", RouteDecision{"device-mac", "specific", "direct-wan"}},
		{"02:00:00:00:00:10", "restricted.example", RouteDecision{"main", "common", "block"}},
		{"192.0.2.16", "shared.example", RouteDecision{"device-ip", "specific", "direct-wan"}},
		{"192.0.2.16", "restricted.example", RouteDecision{"main", "common", "block"}},
		{"192.0.2.17", "shared.example", RouteDecision{"main", "common", "block"}},
		{"02:00:00:00:00:10", "unmatched.test", RouteDecision{"main", "", "direct-wan"}},
	} {
		decision, err := engine.TestClientRoute(ctx, RouteQuery{Destination: tc.destination, Source: tc.source, Network: "tcp", Port: 443}, base)
		if err != nil || decision != tc.decision {
			t.Fatalf("%s via %s: got %+v, %v", tc.destination, tc.source, decision, err)
		}
	}
}
