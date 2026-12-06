package dnsproxy

import (
	"net/netip"
	"testing"
)

func TestPolicyAssignmentRemovalFencesBothFamiliesAndRetiredScope(t *testing.T) {
	const deviceMAC = "02:00:00:00:00:01"
	old := []Policy{
		{ID: "main", Rules: []Rule{{Action: "block", Domains: []string{"example.test"}}}},
		{ID: "device", SourceCIDRs: []string{"192.0.2.8/32", "2001:db8::8/128"}, SourceMACs: []string{deviceMAC}, UnmatchedWAN: true},
		{ID: "second", SourceCIDRs: []string{"192.0.2.0/24", "2001:db8::/64"}},
	}
	config := Config{DefaultPolicy: "main", Policies: old, Port: 1053, ProxyPort: 19080,
		ProxyURL: "https://proxy.example.test/dns-query", DirectURL: "https://direct.example.test/dns-query", Mode: "proxy-only"}
	prepared, err := Prepare(config)
	if err != nil {
		t.Fatal(err)
	}
	s := prepared.server
	if s.scopeForMAC(deviceMAC) != "device" {
		t.Fatal("configured MAC was unavailable to DNS diagnostics")
	}
	unchanged := netip.MustParseAddr("192.0.2.9")
	before := s.currentAssignment(unchanged, "")
	for _, raw := range []string{"192.0.2.8", "2001:db8::8"} {
		addr := netip.MustParseAddr(raw)
		if _, _, direct, _, _ := s.authorizeDNS(addr, "", "example.test"); !direct {
			t.Fatal("fixture did not start with a direct rule for the selected device")
		}
	}
	if err := s.updatePolicies(SuspendPolicySources(old, map[string]bool{"device": true})); err != nil {
		t.Fatal(err)
	}
	if s.currentAssignment(unchanged, "") != before {
		t.Fatal("the fence changed the identity of another client")
	}
	for _, raw := range []string{"192.0.2.8", "2001:db8::8"} {
		if _, target, _, _, _ := s.authorizeDNS(netip.MustParseAddr(raw), "", "example.test"); target != blockedByRule {
			t.Fatalf("transitional DNS accepted the old policy for %s", raw)
		}
	}
	if err := s.updatePolicies([]Policy{old[0], old[2]}); err != nil {
		t.Fatal(err)
	}
	if s.scopeForMAC(deviceMAC) != "" {
		t.Fatal("DNS diagnostics retained the removed MAC's policy")
	}
	for _, raw := range []string{"192.0.2.8", "2001:db8::8"} {
		addr := netip.MustParseAddr(raw)
		if assignment, target, direct, _, _ := s.authorizeDNS(addr, "", "example.test"); assignment.policy != "second" || target != "second" || direct {
			t.Fatalf("the surviving overlap was not applied to %s", raw)
		}
		if _, target, _, _, _ := s.authorizeDNS(addr, "device", "example.test"); target != blockedByRule {
			t.Fatalf("a retired listener accepted a request from %s", raw)
		}
	}
}
