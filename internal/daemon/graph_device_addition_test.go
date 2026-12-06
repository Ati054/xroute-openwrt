package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestHotDeviceAdditionAfterManifestWithUnfilteredSubscription(t *testing.T) {
	values := map[string]string{
		"network.lan.device": "br-lan", "resproxy.main.enabled": "1", "resproxy.main.route_enabled": "1",
		"resproxy.@subscription[0].id": "nodes", "resproxy.@subscription[0].url": "https://example.test/feed",
		"resproxy.@cascade[0].id": "cascade-entry", "resproxy.@cascade[0].name": "Entry",
		"resproxy.@cascade[0].exit": "location:000000000000000000000001", "resproxy.@cascade[0].transit": "subscription:nodes",
		"resproxy.@policy[0].id": "common",
		"resproxy.@policy[1].id": "phone", "resproxy.@policy[1].source_macs": "02:00:00:00:00:01",
		"resproxy.@policy[1].device_rules": "1", "resproxy.@policy[1].backup_connection": "subscription:nodes",
		"resproxy.@policy[2].id": "readded", "resproxy.@policy[2].source_cidrs": "192.0.2.3/32",
	}
	read := func() settings.Config {
		t.Helper()
		c, err := settings.ReadUCI(t.Context(), func(_ context.Context, key string) (string, error) {
			if v, ok := values[key]; ok {
				return v, nil
			}
			return "", errors.New("no such option")
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	applied, err := normalizeAppliedRouteSettings(read())
	if err != nil {
		t.Fatal(err)
	}
	applied.Base.GraphRoutes = []xray.GraphRouteKey{{Policy: "common"}, {Policy: "phone"}, {Policy: "readded"}}
	applied.Base.PolicySlots = map[string]int{"common": 0, "phone": 2, "readded": 1}
	applied.Capture.SourceScopes = applied.Base.SourceProfileScopes()
	values["resproxy.@policy[3].id"], values["resproxy.@policy[3].source_cidrs"] = "third", "192.0.2.9/32"
	next := retainGraphPolicySlots(applied, read())
	next.Base.GraphRoutes = applied.Base.GraphRoutes
	if added := graphDeviceAddition(applied, next); len(added) != 1 || !added["third"] {
		t.Fatal("reading an unfiltered reserve or cascade from UCI prevented the next hot profile addition")
	}
	// A user's actual change to a surviving reserve must still require separate reconciliation.
	values["resproxy.@policy[1].backup_selection_order"] = "country:NL"
	if added := graphDeviceAddition(applied, read()); len(added) != 0 {
		t.Fatal("hot addition ignored a changed backup filter")
	}
}

func TestGraphDeviceAdditionProbesResolvedAliases(t *testing.T) {
	bindings := connectioncatalog.Bindings{
		"logical-new":      graphPolicyPool("new"),
		"logical-fallback": graphPolicyPool("fallback"),
		"logical-old":      graphPolicyPool("old"),
	}
	focus := make(map[string]bool)
	addGraphProfileProbeTargets(focus, bindings, generation.StateRoute{
		Policy: "new", Target: "logical-new", FallbackTarget: "logical-fallback",
	})
	if len(focus) != 2 || !focus[graphPolicyPool("new")] || !focus[graphPolicyPool("fallback")] {
		t.Fatalf("new route probes must target its two resolved paths: %v", focus)
	}
}

func TestHotDeviceChurnReusesGuardedSlots(t *testing.T) {
	before := captureInputFixture()
	before.Base.GraphRoutes = []xray.GraphRouteKey{{Policy: before.Base.DefaultPolicy}}
	common := before.Base.Policies[0]
	port := before.Base.PolicyDNSPort(0) + 1
	for i := range 12 {
		id := fmt.Sprintf("device-%d", i/2)
		active := before
		active.Policies = []settings.Policy{before.Policies[0], {ID: id}}
		active.Base.Policies = []xray.BasePolicy{common, {ID: id, SourceMACs: []string{"02:00:00:00:00:12"}}}
		var err error
		active, err = reserveAddedProfileSlots(before, active, nil)
		if err != nil || active.Base.PolicyDNSPort(1) != port || len(active.Capture.RetiredPorts) != 0 {
			t.Fatalf("iteration %d could not reuse the free scoped slot: %v, %v", i, active.Capture, err)
		}
		active.Base.GraphRoutes = []xray.GraphRouteKey{{Policy: common.ID}, {Policy: id}}
		next, removed := graphDeviceRemoval(active, before)
		if !removed[id] || len(next.Capture.RetiredPorts) != 1 || next.Capture.RetiredPorts[0].DNSPort != port+32 {
			t.Fatalf("iteration %d did not guard the retired DNS redirect: %v", i, next.Capture)
		}
		before = next
	}
}

func TestDeviceRemovalWithOptionalEmptySourceLists(t *testing.T) {
	applied := captureInputFixture()
	policy := xray.BasePolicy{ID: "device", SourceCIDRs: []string{"192.0.2.2/32"}}
	applied.Base.Policies = append(applied.Base.Policies, policy)
	applied.Policies = append(applied.Policies, settings.Policy{ID: policy.ID})
	applied.Base.GraphRoutes = []xray.GraphRouteKey{{Policy: applied.Base.DefaultPolicy}, {Policy: policy.ID}}
	desired := applied
	survivor := applied.Base.Policies[0]
	survivor.SourceMACs = []string{}
	desired.Base.Policies = []xray.BasePolicy{survivor}
	desired.Policies = desired.Policies[:1]
	if _, removed := graphDeviceRemoval(applied, desired); len(removed) != 0 {
		t.Fatal("fixture no longer distinguishes the two in-memory representations")
	}
	normalized, err := normalizeAppliedRouteSettings(desired)
	if err != nil {
		t.Fatal(err)
	}
	if _, removed := graphDeviceRemoval(applied, normalized); !removed[policy.ID] {
		t.Fatal("an optional empty source list prevented a compatible device removal")
	}
}

func TestGraphDeviceAdditionRetainsPortsAcrossInsertionAndRetirement(t *testing.T) {
	before := captureInputFixture()
	before.Base.GraphRoutes = []xray.GraphRouteKey{{Policy: before.Base.DefaultPolicy}}
	common := before.Base.Policies[0]
	before.Base.Policies = append(before.Base.Policies, xray.BasePolicy{ID: "existing", SourceCIDRs: []string{"192.0.2.2/32"}})
	before.Policies = append(before.Policies, settings.Policy{ID: "existing"})
	next := before
	next.Base.Policies = []xray.BasePolicy{common, {ID: "new", SourceMACs: []string{"02:00:00:00:00:01"}}, before.Base.Policies[1]}
	next.Policies = []settings.Policy{before.Policies[0], {ID: "new"}, before.Policies[1]}
	known := graphDeviceAddition(before, next)
	if len(known) != 1 || !known["new"] {
		t.Fatalf("profile insertion not eligible: %v", known)
	}
	basePort := before.Base.DNSPolicyBasePort
	before.Capture.RetiredPorts = []capture.ProfilePorts{{TrafficPort: basePort + 18, DNSPort: basePort + 34}}
	candidate, err := reserveAddedProfileSlots(before, next, map[string][]int{"resproxy-dns-retired": {basePort + 2}})
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Base.PolicyDNSPort(0) != basePort || candidate.Base.PolicyDNSPort(2) != basePort+1 || candidate.Base.PolicyDNSPort(1) != basePort+3 {
		t.Fatalf("unexpected listener ports: %v", candidate.Base.PolicySlots)
	}
	if len(candidate.Capture.SourceScopes) != 2 || len(candidate.Capture.RetiredPorts) != 1 {
		t.Fatal("first MAC profile did not preserve the retained scoped listener guard")
	}
	if _, err := reserveAddedProfileSlots(before, next, map[string][]int{"resproxy-dns-new": {basePort + 5}}); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("a reused live handler tag should require new topology: %v", err)
	}
	next.Base.Policies[2].ProxyFailure = "wan"
	if got := graphDeviceAddition(before, next); len(got) != 0 {
		t.Fatal("a mixed edit changed a previously applied policy")
	}
}
