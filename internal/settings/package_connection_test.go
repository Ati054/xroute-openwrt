package settings

import (
	"slices"
	"strings"
	"testing"
)

func TestPackageConnectionDoesNotReplaceTheDefaultProfile(t *testing.T) {
	values := map[string]string{
		"resproxy.main.package_policy":     "path:vpn-work",
		"resproxy.@policy[0].id":           "xroute-packages",
		"resproxy.@policy[0].source_cidrs": "192.0.2.8/32",
		"resproxy.@policy[0].source_macs":  "02:00:00:00:00:08",
		"resproxy.@system_vpn[0].id":       "vpn-work",
		"resproxy.@system_vpn[0].name":     "AmneziaWG",
		"resproxy.@system_vpn[0].network":  "awg0",
	}
	config, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	if config.Base.PackagePolicy != values["resproxy.main.package_policy"] ||
		config.Base.DefaultPolicy != "xroute-packages" || !config.Capture.OnlyScoped ||
		len(config.Base.Policies) != 2 || len(config.Policies) != 2 {
		t.Fatalf("package connection changed the LAN policy: %+v", config.Base)
	}
	base, selector := config.Base.Policies[1], config.Policies[1]
	if !base.PackageOnly || base.ID != selector.ID || base.ID == config.Base.DefaultPolicy ||
		selector.ConnectionTarget != "vpn-work" || selector.WANFallback {
		t.Fatalf("incorrect package connection: %+v, %+v", base, selector)
	}
	values["resproxy.main.package_policy"] = "path:vpn-unknown"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil || !strings.Contains(err.Error(), "unknown connection path") {
		t.Fatalf("missing VPN accepted: %v", err)
	}
}

func TestPackageSourceUsesOnlyItsConfiguredNodes(t *testing.T) {
	values := map[string]string{
		"resproxy.main.package_policy":        "path:subscription:warp",
		"resproxy.@policy[0].id":              "main",
		"resproxy.@subscription[0].id":        "ordinary",
		"resproxy.@subscription[0].url":       "https://example.org/subscription",
		"resproxy.@subscription[1].id":        "warp",
		"resproxy.@subscription[1].kind":      "manual",
		"resproxy.@subscription[1].input_ref": strings.Repeat("a", 64),
	}
	config, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	base, policy := config.Base.Policies[1], config.Policies[1]
	if config.Base.DefaultPolicy != "main" || config.Base.PackagePolicy != values["resproxy.main.package_policy"] ||
		!base.PackageOnly || base.ProxyFailure != "block" || base.ID != policy.ID ||
		policy.ConnectionTarget != "" || policy.NodeFilter.Subscription != "warp" ||
		!slices.Equal(policy.SelectionOrder, []string{"all:*"}) || policy.WANFallback {
		t.Fatalf("incorrect package source: %+v, %+v", base, policy)
	}
	values["resproxy.main.package_policy"] = "path:subscription:removed"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil || !strings.Contains(err.Error(), "unknown source") {
		t.Fatalf("missing package source accepted: %v", err)
	}
}
