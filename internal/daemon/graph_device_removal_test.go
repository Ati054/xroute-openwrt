package daemon

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphDeviceRemovalRetainsListenerSlotsAndBlocksRetiredDNS(t *testing.T) {
	previous := captureInputFixture()
	previous.SystemVPNs = []settings.SystemVPN{{ID: "vpn-local", Name: "WireGuard", Network: "wg_corp"}}
	base := &previous.Base
	base.Policies = append(base.Policies,
		xray.BasePolicy{ID: "mac-device", SourceMACs: []string{"02:00:00:00:00:01"}, DefaultPool: "unused-pool"},
		xray.BasePolicy{ID: "ip-device", SourceCIDRs: []string{"192.0.2.0/24", "2001:db8::/64"}},
		xray.BasePolicy{ID: "unused-pool", EgressPool: true},
		xray.BasePolicy{ID: "remaining-pool", EgressPool: true})
	base.Policies[0].DefaultPool = "remaining-pool"
	base.GraphRoutes = []xray.GraphRouteKey{{Policy: base.DefaultPolicy}, {Policy: "mac-device"}, {Policy: "ip-device"}}
	previous.Policies = append(previous.Policies, settings.Policy{ID: "mac-device"}, settings.Policy{ID: "ip-device"},
		settings.Policy{ID: "unused-pool"}, settings.Policy{ID: "remaining-pool"})
	previous.Capture.SourceScopes = base.SourceProfileScopes()
	oldMAC, oldIP := previous.Capture.SourceScopes[0], previous.Capture.SourceScopes[1]
	oldRemainingPoolPort := base.PolicyDNSPort(4)
	requested := func(from settings.Config, IDs ...string) settings.Config {
		from.SystemVPNs = slices.Clone(from.SystemVPNs)
		from.SystemVPNs[0].DNS = []string{} // Legacy UCI input compared with a JSON manifest.
		from.Policies = slices.DeleteFunc(slices.Clone(from.Policies), func(p settings.Policy) bool { return slices.Contains(IDs, p.ID) })
		from.Base.Policies = slices.DeleteFunc(slices.Clone(from.Base.Policies), func(p xray.BasePolicy) bool { return slices.Contains(IDs, p.ID) })
		// UCI has the current user's policies and derives a compact port layout.
		from.Base.PolicySlots, from.Base.GraphRoutes, from.Base.ForceScopedProfiles = nil, nil, false
		from.Capture.SourceScopes, from.Capture.RetiredPorts = from.Base.SourceProfileScopes(), nil
		return from
	}
	afterMAC, retired := graphDeviceRemoval(previous, requested(previous, "mac-device", "unused-pool"))
	if !retired["mac-device"] || !retired["unused-pool"] || len(retired) != 2 || !afterMAC.Base.ForceScopedProfiles ||
		!reflect.DeepEqual(afterMAC.Capture.SourceScopes, []capture.SourceScope{oldIP}) || afterMAC.Base.PolicyDNSPort(2) != oldRemainingPoolPort {
		t.Fatalf("MAC removal shifted a surviving scope or egress port: %+v, %+v", afterMAC.Base.PolicySlots, retired)
	}
	if len(afterMAC.Capture.RetiredPorts) != 1 || afterMAC.Capture.RetiredPorts[0].DNSPort != oldMAC.DNSPort {
		t.Fatal("DNS protection was lost for the original MAC listener")
	}
	if noChange := retainGraphPolicySlots(afterMAC, requested(afterMAC)); !reflect.DeepEqual(noChange.Capture, afterMAC.Capture) ||
		!reflect.DeepEqual(noChange.Base.PolicySlots, afterMAC.Base.PolicySlots) {
		t.Fatal("an unchanged reload lost acknowledged scope assignments")
	}
	afterIP, retired := graphDeviceRemoval(afterMAC, requested(afterMAC, "ip-device"))
	if !retired["ip-device"] || afterIP.Base.ForceScopedProfiles || len(afterIP.Capture.SourceScopes) != 0 || len(afterIP.Capture.RetiredPorts) != 2 ||
		afterIP.Base.PolicyDNSPort(1) != oldRemainingPoolPort {
		t.Fatal("a second deletion lost surviving listener assignments or prior retired ports")
	}
	rules, err := capture.Render(afterIP.LANInterface, afterIP.Base.TransparentPort, afterIP.DNSPort, afterIP.Capture)
	if err != nil || !strings.Contains(rules, fmt.Sprintf("th dport %d counter drop", oldMAC.DNSPort)) ||
		!strings.Contains(rules, fmt.Sprintf("th dport %d counter drop", oldIP.DNSPort)) ||
		strings.Contains(rules, "02:00:00:00:00:01") {
		t.Fatal("retired DNS ports must drop stale bindings without capturing the removed devices", err)
	}
	changed := requested(previous, "mac-device")
	changed.Base.Policies[0].ProxyFailure = "wan"
	if _, retired := graphDeviceRemoval(previous, changed); len(retired) != 0 {
		t.Fatal("the narrow removal path accepted an unrelated exit policy change")
	}
}
