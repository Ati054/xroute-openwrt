package settings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestScopedOnlyRouteListsRestrictCaptureToTheirClients(t *testing.T) {
	values := map[string]string{
		"resproxy.@policy[0].id": "pc", "resproxy.@policy[0].source_cidrs": "192.0.2.20/32",
		"resproxy.@policy[1].id": "phone", "resproxy.@policy[1].source_cidrs": "2001:db8::20/128",
	}
	config, err := ReadUCI(context.Background(), fake(values))
	if err != nil || strings.Join(config.Capture.ClientCIDRs, " ") != "192.0.2.20/32 2001:db8::20/128" {
		t.Fatalf("selected clients were promoted to a global proxy: %+v %v", config.Capture, err)
	}
	values["resproxy.@policy[2].id"] = "all"
	config, err = ReadUCI(context.Background(), fake(values))
	if err != nil || len(config.Capture.ClientCIDRs) != 0 || config.Base.DefaultPolicy != "all" {
		t.Fatalf("explicit all-device list did not restore common capture: %+v %v", config, err)
	}
}

func TestDeviceRulesInheritCommonUntilDefaultExitIsSet(t *testing.T) {
	values := map[string]string{
		"resproxy.@policy[0].id": "common", "resproxy.@policy[0].default_egress": "proxy",
		"resproxy.@policy[1].id": "phone", "resproxy.@policy[1].source_macs": "02:aa:00:00:00:01",
		"resproxy.@policy[1].device_rules": "1", "resproxy.@policy[1].routing_mode": "custom",
	}
	for _, exit := range []string{"", "wan", "proxy", ""} {
		values["resproxy.@policy[1].default_egress"] = exit
		cfg, err := ReadUCI(t.Context(), fake(values))
		if err != nil {
			t.Fatal(err)
		}
		device := cfg.Base.Policies[1]
		if device.DeviceRules != (exit == "") || device.UnmatchedWAN != (exit != "proxy") {
			t.Fatalf("exit %q produced device policy %+v", exit, device)
		}
	}
}

func TestMACProfileKeepsDeviceScopeAcrossIPv4AndIPv6(t *testing.T) {
	values := map[string]string{
		"resproxy.@policy[0].id": "phone", "resproxy.@policy[0].source_macs": "02:AA:00:00:00:01",
		"resproxy.@policy[1].id": "work", "resproxy.@policy[1].source_cidrs": "192.0.2.20/32",
	}
	cfg, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	scopes := cfg.Capture.SourceScopes
	if !cfg.Capture.OnlyScoped || len(scopes) != 2 || len(scopes[0].SourceCIDRs) != 0 ||
		len(scopes[0].SourceMACs) != 1 || scopes[0].SourceMACs[0] != "02:aa:00:00:00:01" {
		t.Fatalf("unexpected client scopes: %+v", cfg.Capture)
	}
	rules, err := capture.Render("br-lan", cfg.Base.TransparentPort, cfg.DNSPort, cfg.Capture)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(rules, "ether saddr { 02:aa:00:00:00:01 } meta l4proto { tcp, udp } tproxy") != 2 ||
		!strings.Contains(rules, "ether saddr { 02:aa:00:00:00:01 } fib daddr type local") {
		t.Fatal("MAC is not used for both address families and router DNS")
	}
	emergency, err := capture.RenderEmergency("br-lan", cfg.Base.TransparentPort, cfg.Capture,
		[]capture.EmergencyPolicy{{SourceMACs: scopes[0].SourceMACs}, {AllowWAN: true}})
	if err != nil || !strings.Contains(emergency, "ether saddr { 02:aa:00:00:00:01 } meta l4proto { tcp, udp } counter drop") {
		t.Fatal("strict MAC scope escaped emergency protection", err)
	}
	body, err := xray.RenderBase(cfg.Base)
	if err != nil {
		t.Fatal(err)
	}
	var core struct {
		Routing struct {
			Rules []struct {
				InboundTag  []string
				SourceIP    []string
				OutboundTag string
			}
		}
	}
	if err := json.Unmarshal(body, &core); err != nil {
		t.Fatal(err)
	}
	for _, rule := range core.Routing.Rules {
		for _, tag := range rule.InboundTag {
			if strings.HasPrefix(tag, "resproxy-transparent-scope-") && strings.HasSuffix(tag, "-phone") && len(rule.SourceIP) != 0 {
				t.Fatalf("MAC-scoped inbound also requires an IP match: %+v", rule)
			}
		}
	}
	values["resproxy.@policy[0].source_macs"] = "01:aa:00:00:00:01"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil {
		t.Fatal("accepted a multicast device MAC")
	}
}
