package xray

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestPackageProxyUsesSelectedExitAndPreservesExplicitBlocks(t *testing.T) {
	cfg := DefaultBaseConfig()
	cfg.Policies = append(cfg.Policies, BasePolicy{
		ID: "packages", SourceCIDRs: []string{"192.0.2.1/32"}, ProxyFailure: "block", UnmatchedWAN: true,
		Rules: []RouteRule{
			{ID: "wan", Action: "direct", Domains: []string{"mirror.example"}},
			{ID: "deny", Action: "block", Domains: []string{"blocked.example"}},
		},
	})
	cfg.GraphRoutes = []GraphRouteKey{{Policy: "main"}, {Policy: "packages"}}
	cfg.PackagePolicy = "packages"
	raw, err := RenderBase(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var rendered struct {
		Inbounds []struct {
			Tag, Listen string
			Port        int
		}
		Routing struct {
			Rules []struct {
				InboundTag           []string
				Domain, SourceIP, IP []string
				OutboundTag, RuleTag string
				BalancerTag          string
			}
		}
	}
	if err := json.Unmarshal(raw, &rendered); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rendered.Inbounds, func(in struct {
		Tag, Listen string
		Port        int
	}) bool {
		return in.Tag == packageInbound && in.Listen == "127.0.0.1" && in.Port == PackageProxyPort
	}) {
		t.Fatal("missing loopback package listener")
	}
	var exits []string
	for _, rule := range rendered.Routing.Rules {
		if !slices.Contains(rule.InboundTag, packageInbound) {
			continue
		}
		if len(rule.SourceIP) != 0 {
			t.Fatal("LAN source filter leaked into the router's package profile")
		}
		if len(rule.IP) != 0 {
			continue // Reserved address protection applies before profile rules.
		}
		if rule.OutboundTag != "" {
			exits = append(exits, rule.OutboundTag)
		} else {
			exits = append(exits, rule.BalancerTag)
		}
	}
	if len(exits) < 2 || exits[0] != "block" || slices.ContainsFunc(exits[1:], func(exit string) bool {
		return exit != PackageGraphSelector
	}) {
		t.Fatalf("wrong package routing, got %v", exits)
	}
	cfg.PackagePolicy = "removed"
	if cfg.Validate() == nil {
		t.Fatal("missing package profile was accepted")
	}
}

func TestPackageConnectionIsIsolatedFromLAN(t *testing.T) {
	cfg := DefaultBaseConfig()
	cfg.PackagePolicy = "path:vpn-work"
	cfg.Policies = append(cfg.Policies, BasePolicy{ID: "xroute-packages", PackageOnly: true, ProxyFailure: "block"})
	for _, graphReady := range []bool{false, true} {
		if graphReady {
			cfg.GraphRoutes = []GraphRouteKey{{Policy: "main"}, {Policy: "xroute-packages"}}
		}
		raw, err := RenderBase(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var rendered struct {
			Routing struct {
				Rules []struct {
					InboundTag               []string
					IP                       []string
					OutboundTag, BalancerTag string
				}
			}
		}
		if err := json.Unmarshal(raw, &rendered); err != nil {
			t.Fatal(err)
		}
		packageMatch := false
		for _, rule := range rendered.Routing.Rules {
			if rule.BalancerTag == PackageGraphSelector &&
				!slices.Equal(rule.InboundTag, []string{packageInbound}) {
				t.Fatalf("package connection leaked to other inbounds: %v", rule)
			}
			if !slices.Equal(rule.InboundTag, []string{packageInbound}) || len(rule.IP) != 0 {
				continue
			}
			packageMatch = true
			if graphReady && rule.BalancerTag != PackageGraphSelector ||
				!graphReady && rule.OutboundTag != "block" {
				t.Fatalf("wrong destination for package connection: %v", rule)
			}
		}
		if !packageMatch {
			t.Fatal("missing rule for package downloads")
		}
	}
}

func TestPackageLegacyProxyExcludesWANFallback(t *testing.T) {
	base := DefaultBaseConfig()
	base.Policies = append(base.Policies, BasePolicy{ID: "packages", ProxyFailure: "wan"})
	base.PackagePolicy = "packages"
	if got := base.PackageProxySelector(); got != "resproxy-packages" || got == WANFallbackTag("packages") {
		t.Fatalf("package policy selected %q", got)
	}
	base.PackagePolicy = "path:subscription:provider"
	base.Policies = append(base.Policies, BasePolicy{ID: "source", PackageOnly: true, ProxyFailure: "block"})
	if got := base.PackageProxySelector(); got != "resproxy-source" {
		t.Fatalf("flat package source selected %q", got)
	}
}

func TestPackageGraphSelectorDoesNotAliasSubscriptionProxy(t *testing.T) {
	base := DefaultBaseConfig()
	base.Policies[0].ID = "packages"
	base.DefaultPolicy = "packages"
	base.Policies = append(base.Policies, BasePolicy{ID: "another"})
	base.PackagePolicy = "another"
	base.GraphRoutes = []GraphRouteKey{{Policy: "packages"}, {Policy: "another"}}
	seen := make(map[string]bool)
	for _, tag := range balancerTags(base) {
		if seen[tag] {
			t.Fatalf("duplicate balancer for a user profile named packages: %q", tag)
		}
		seen[tag] = true
	}
	if !seen[PackageGraphSelector] || !seen[GraphProxyOnlySelector(base.DefaultPolicy)] {
		t.Fatal("package and subscription routing must have independent strict selectors")
	}
}
