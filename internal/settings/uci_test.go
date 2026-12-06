package settings

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func fake(values map[string]string) Getter {
	return func(_ context.Context, key string) (string, error) {
		if value, found := values[key]; found {
			return value, nil
		}
		return "", errors.New("missing UCI option")
	}
}

func TestReadUCIWithPoliciesAndMonitorIntervals(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.enabled": "1", "resproxy.main.subscription_url": "https://example.test/feed",
		"resproxy.@policy[0].id": "home", "resproxy.@policy[0].mode": "priority",
		"resproxy.@policy[0].selection_order":         "country:CA country:US",
		"resproxy.@policy[0].source_cidrs":            "192.168.10.0/24",
		"resproxy.@policy[0].active_liveness_seconds": "3",
		"resproxy.@policy[0].failure_retry_seconds":   "2",
		"resproxy.@policy[0].block_recovery_seconds":  "15",
	}))
	if err != nil || !config.Enabled || len(config.Policies) != 1 || config.Policies[0].Mode != "priority" ||
		len(config.Policies[0].SelectionOrder) != 2 || config.Policies[0].Health.ActiveLivenessSeconds != 3 {
		t.Fatalf("unexpected UCI config: %+v %v", config, err)
	}
}

func TestReadUCISharedMonitorOverridesOldPerListIntervals(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.active_liveness_seconds":       "5",
		"resproxy.main.failure_retry_seconds":         "2",
		"resproxy.main.active_check_seconds":          "70",
		"resproxy.main.backup_check_seconds":          "400",
		"resproxy.main.full_scan_seconds":             "1900",
		"resproxy.main.probe_batch_size":              "0",
		"resproxy.@policy[0].id":                      "first",
		"resproxy.@policy[0].mode":                    "best",
		"resproxy.@policy[0].active_liveness_seconds": "3",
		"resproxy.@policy[0].probe_batch_size":        "3",
		"resproxy.@policy[1].id":                      "second",
		"resproxy.@policy[1].mode":                    "priority",
		"resproxy.@policy[1].active_liveness_seconds": "10",
	}))
	if err != nil || len(config.Policies) != 2 {
		t.Fatalf("failed to read two route lists: %v", err)
	}
	for _, policy := range config.Policies {
		if policy.Health.ActiveLivenessSeconds != 5 || policy.Health.ActiveCheckSeconds != 70 || policy.Health.ProbeBatchSize != 10 {
			t.Fatalf("shared monitor settings did not win for %s: %+v", policy.ID, policy.Health)
		}
	}
}

func TestReadUCILoadsSharedDefaultsAndPerListSwitchRules(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.@policy[0].id":                        "main",
		"resproxy.@policy[0].active_liveness_seconds":   "4",
		"resproxy.@policy[0].failure_retry_seconds":     "2",
		"resproxy.@policy[0].probe_batch_size":          "4",
		"resproxy.@policy[0].max_active_candidates":     "7",
		"resproxy.@policy[0].max_packet_loss_percent":   "22.5",
		"resproxy.@policy[0].speed_improvement_percent": "35",
	}))
	if err != nil || len(config.Policies) != 1 {
		t.Fatalf("legacy route list rejected: %v", err)
	}
	policy := config.Policies[0].Health
	if policy.ActiveLivenessSeconds != 3 || policy.ProbeBatchSize != 10 || policy.SwitchImprovementMS != 50 {
		t.Fatalf("legacy or per-list values lost: %+v", policy)
	}
}

func TestReadUCISharedMonitorWithoutExplicitRouteList(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.active_liveness_seconds": "6",
		"resproxy.main.probe_batch_size":        "0",
	}))
	if err != nil || len(config.Policies) != 1 || config.Policies[0].Health.ActiveLivenessSeconds != 6 || config.Policies[0].Health.ProbeBatchSize != 10 {
		t.Fatalf("default route ignored shared monitor: %+v %v", config.Policies, err)
	}
}

func TestReadUCISharedIntervalsCannotInvalidateSavedRoute(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.active_liveness_seconds": "2",
		"resproxy.main.failure_retry_seconds":   "10",
		"resproxy.main.active_check_seconds":    "600",
		"resproxy.main.backup_check_seconds":    "300",
		"resproxy.main.full_scan_seconds":       "100",
		"resproxy.@policy[0].id":                "main",
	}))
	if err != nil || len(config.Policies) != 1 {
		t.Fatalf("individually valid shared intervals stopped a saved route: %v", err)
	}
}

func TestReadUCIReusableRuleGroups(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.@rule[0].id":          "office",
		"resproxy.@rule[0].action":      "direct",
		"resproxy.@rule[0].domains":     "example.com\nfull:login.example.com",
		"resproxy.@rule[0].cidrs":       "203.0.113.0/24",
		"resproxy.@policy[0].id":        "main",
		"resproxy.@policy[0].rule_refs": "office",
	}))
	if err != nil || len(config.RuleGroups) != 1 || len(config.Base.Policies[0].Rules) != 1 ||
		len(config.Base.Policies[0].Rules[0].Domains) != 2 {
		t.Fatalf("reusable rule group not loaded: %+v %v", config, err)
	}
}

func TestReadUCIRuleEgressPoolsDoNotExpandClientScope(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id": "service", "resproxy.@rule[0].action": "proxy",
		"resproxy.@rule[0].domains": "service.example", "resproxy.@rule[0].outage_action": "wan",
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].source_cidrs": "192.0.2.8/32",
		"resproxy.@policy[0].rule_refs": "service@pool-exit",
		"resproxy.@pool[0].id":          "pool-exit", "resproxy.@pool[0].selection_countries": "AL",
		"resproxy.@pool[1].id": "pool-unused",
	}
	config, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Policies) != 2 || config.Base.DefaultPolicy != "main" || config.Policies[0].WANFallback ||
		len(config.Capture.ClientCIDRs) != 1 || config.Capture.ClientCIDRs[0] != "192.0.2.8/32" ||
		config.Base.Policies[0].Rules[0].PoolID != "pool-exit" || !config.Base.Policies[1].PoolWAN ||
		!config.Policies[1].EgressPool || !config.Policies[1].WANFallback || len(config.Policies[1].NodeFilter.Countries) != 1 ||
		config.Policies[1].NodeFilter.Countries[0] != "AL" {
		t.Fatalf("incorrect pool or client assignment: %+v", config.Policies)
	}
	if config.Base.Policies[0].Rules[0].FallbackToList {
		t.Fatal("an existing pool assignment changed its outage behavior")
	}
	values["resproxy.@policy[0].rule_refs"] = "service@pool-exit@list"
	config, err = ReadUCI(t.Context(), fake(values))
	if err != nil || !config.Base.Policies[0].Rules[0].FallbackToList || config.Policies[0].WANFallback {
		t.Fatal("list proxy fallback did not stay local to the rule", err)
	}
	for _, ref := range []string{"service@pool-missing", "service@pool-exit service", "service@pool-exit@pool-unused", "service@@list", "service@pool-exit@list@list"} {
		values["resproxy.@policy[0].rule_refs"] = ref
		if _, err := ReadUCI(t.Context(), fake(values)); err == nil {
			t.Fatalf("invalid pool reference accepted: %s", ref)
		}
	}
}

func TestReadUCIDefaultPoolWithoutServiceRules(t *testing.T) {
	values := map[string]string{
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].default_egress": "pool-internet",
		"resproxy.@policy[0].proxy_failure": "wan", "resproxy.@policy[0].rule_refs": "bank@wan",
		"resproxy.@rule[0].id": "bank", "resproxy.@rule[0].action": "direct",
		"resproxy.@rule[0].domains": "bank.example",
		"resproxy.@pool[0].id":      "pool-internet",
	}
	config, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	policy := config.Base.Policies[0]
	if len(config.Policies) != 2 || policy.DefaultPool != "pool-internet" ||
		len(policy.Rules) != 1 || policy.Rules[0].Action != "direct" || config.Base.Policies[1].PoolWAN {
		t.Fatalf("incorrect default route or service assignment: %+v", config.Base.Policies)
	}
	values["resproxy.@policy[0].default_egress"] = "wan"
	config, err = ReadUCI(t.Context(), fake(values))
	if err != nil || len(config.Policies) != 1 || !config.Base.Policies[0].UnmatchedWAN {
		t.Fatalf("disabling the default pool must restore WAN: %+v %v", config.Base.Policies, err)
	}
	values["resproxy.@policy[0].default_egress"] = "pool-missing"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil {
		t.Fatal("accepted an unknown default pool")
	}
}

func TestReadUCIDestinationOverridesStayWithinRoute(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id":             "service",
		"resproxy.@rule[0].action":         "direct",
		"resproxy.@rule[0].domains":        "service.example",
		"resproxy.@policy[0].id":           "main",
		"resproxy.@policy[0].rule_refs":    "service",
		"resproxy.@policy[1].id":           "guests",
		"resproxy.@policy[1].source_cidrs": "192.0.2.8/32",
		"resproxy.@pool[0].id":             "pool-exit",
	}
	for _, tc := range []struct {
		ref, action, pool string
		fallback          bool
	}{
		{"service@wan", "direct", "", false},
		{"service@block", "block", "", false},
		{"service@proxy", "proxy", "", false},
		{"service@proxy:pool-exit@list", "proxy", "pool-exit", true},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			values["resproxy.@policy[1].rule_refs"] = tc.ref
			cfg, err := ReadUCI(t.Context(), fake(values))
			if err != nil {
				t.Fatal(err)
			}
			main, guest := cfg.Base.Policies[0].Rules[0], cfg.Base.Policies[1].Rules[0]
			if main.Action != "direct" || main.PoolID != "" || guest.Action != tc.action ||
				guest.PoolID != tc.pool || guest.FallbackToList != tc.fallback {
				t.Fatalf("main=%+v guests=%+v", main, guest)
			}
		})
	}
	for _, ref := range []string{"service@wan@list", "service@proxy@list", "service@proxy:", "service@pool-exit"} {
		values["resproxy.@policy[1].rule_refs"] = ref
		if _, err := ReadUCI(t.Context(), fake(values)); err == nil {
			t.Fatalf("invalid override accepted: %s", ref)
		}
	}
}

func TestReadUCIProfileModesPreserveSharedRulesAndFallback(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id": "service", "resproxy.@rule[0].action": "direct",
		"resproxy.@rule[0].domains": "service.example", "resproxy.@rule[0].outage_action": "wan",
		"resproxy.@policy[0].id": "home", "resproxy.@policy[0].rule_refs": "service@wan",
		"resproxy.@policy[0].routing_mode": "selected", "resproxy.@policy[0].proxy_failure": "block",
		"resproxy.@policy[1].id": "work", "resproxy.@policy[1].source_cidrs": "192.0.2.8/32",
		"resproxy.@policy[1].routing_mode": "except", "resproxy.@policy[1].rule_refs": "service@proxy",
	}
	cfg, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	home, work := cfg.Base.Policies[0], cfg.Base.Policies[1]
	if !home.UnmatchedWAN || home.Rules[0].Action != "direct" || home.HasWANFallback() || work.UnmatchedWAN || work.Rules[0].Action != "direct" || cfg.RuleGroups[0].Action != "direct" {
		t.Fatalf("unexpected profile actions: %+v / %+v", home, work)
	}
	values["resproxy.@policy[0].routing_mode"] = "custom"
	values["resproxy.@policy[0].default_egress"] = "wan"
	cfg, err = ReadUCI(t.Context(), fake(values))
	if err != nil || !cfg.Base.Policies[0].UnmatchedWAN || cfg.Base.Policies[0].Rules[0].Action != "direct" {
		t.Fatalf("switch did not restore original rule choice: %v", err)
	}
}

func TestReadUCIWANConnectionKeepsExplicitRuleExits(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id": "shared", "resproxy.@rule[0].action": "proxy", "resproxy.@rule[0].domains": "shared.example",
		"resproxy.@rule[1].id": "private", "resproxy.@rule[1].action": "proxy", "resproxy.@rule[1].domains": "private.example",
		"resproxy.@rule[2].id": "deny", "resproxy.@rule[2].action": "block", "resproxy.@rule[2].domains": "deny.example",
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].connection_target": "wan",
		"resproxy.@policy[0].rule_refs":      "shared@proxy private@proxy:pool-private@list deny@block",
		"resproxy.@policy[0].default_egress": "proxy", "resproxy.@policy[0].proxy_failure": "wan",
		"resproxy.@policy[0].selection_source": "sub-a", "resproxy.@policy[0].selection_order": "country:DE",
		"resproxy.@pool[0].id": "pool-private",
	}
	cfg, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	selector, policy := cfg.Policies[0], cfg.Base.Policies[0]
	if selector.ConnectionTarget != "" || len(selector.SelectionOrder) != 0 || selector.WANFallback || !policy.UnmatchedWAN ||
		policy.Rules[0].Action != "direct" || policy.Rules[1].PoolID != "pool-private" || policy.Rules[1].FallbackToList || policy.Rules[2].Action != "block" {
		t.Fatalf("WAN profile changed explicit exits or retained a shared proxy: %+v / %+v", selector, policy)
	}
	delete(values, "resproxy.@policy[0].connection_target")
	cfg, err = ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	selector, policy = cfg.Policies[0], cfg.Base.Policies[0]
	if selector.NodeFilter.Subscription != "sub-a" || len(selector.SelectionOrder) != 1 || selector.SelectionOrder[0] != "country:DE" ||
		!selector.WANFallback || policy.UnmatchedWAN || policy.Rules[0].Action != "proxy" || !policy.Rules[1].FallbackToList {
		t.Fatalf("switching back did not restore the proxy settings: %+v / %+v", selector, policy)
	}
	values["resproxy.@pool[0].connection_target"] = "wan"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil {
		t.Fatal("a dedicated proxy pool accepted a direct WAN target")
	}
}

func TestReadUCIProfileBackupConnection(t *testing.T) {
	values := map[string]string{
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].selection_order": "all:*",
		"resproxy.@subscription[0].id": "feed", "resproxy.@subscription[0].url": "https://example.test/feed",
		"resproxy.@system_vpn[0].id": "vpn-local", "resproxy.@system_vpn[0].name": "AmneziaWG", "resproxy.@system_vpn[0].network": "awg0",
	}
	for _, tc := range []struct {
		primary, source, backup string
		valid                   bool
	}{
		{"", "", "vpn-local", true},
		{"", "", "subscription:feed", true},
		{"", "feed", "subscription:feed", false},
		{"vpn-local", "", "vpn-local", false},
		{"", "", "subscription:missing", false},
		{"", "", "wan", false},
		{"wan", "", "vpn-local", true},
	} {
		values["resproxy.@policy[0].connection_target"] = tc.primary
		values["resproxy.@policy[0].selection_source"] = tc.source
		values["resproxy.@policy[0].backup_connection"] = tc.backup
		cfg, err := ReadUCI(t.Context(), fake(values))
		if !tc.valid {
			if err == nil {
				t.Fatalf("accepted invalid backup %q with primary %q and source %q", tc.backup, tc.primary, tc.source)
			}
			continue
		}
		want := tc.backup
		if tc.primary == "wan" {
			want = ""
		}
		if err != nil || cfg.Policies[0].BackupConnection != want {
			t.Fatalf("failed to compile primary %q and backup %q: %v", tc.primary, tc.backup, err)
		}
	}
	values["resproxy.@policy[0].connection_target"] = "vpn-local"
	values["resproxy.@policy[0].backup_connection"] = "subscription:feed"
	values["resproxy.@policy[0].backup_selection_order"] = "country:DE city:FI:Helsinki"
	values["resproxy.@policy[0].backup_mode"] = "priority"
	values["resproxy.@policy[0].backup_selection_protocols"] = "shadowsocks"
	values["resproxy.@policy[0].backup_selection_include"] = "Berlin"
	cfg, err := ReadUCI(t.Context(), fake(values))
	if err != nil || strings.Join(cfg.Policies[0].BackupSelectionOrder, " ") != "country:DE city:FI:Helsinki" ||
		cfg.Policies[0].BackupMode != "priority" || cfg.Policies[0].BackupNodeFilter.Include != "Berlin" ||
		strings.Join(cfg.Policies[0].BackupNodeFilter.Protocols, " ") != "shadowsocks" {
		t.Fatalf("failed to read scoped backup selection: %v", err)
	}
	values["resproxy.@policy[0].backup_selection_order"] = "invalid"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil || !strings.Contains(err.Error(), "backup selection") {
		t.Fatalf("accepted an invalid backup selection: %v", err)
	}
}

func TestReadUCICascadeEntryPool(t *testing.T) {
	first := "location:111111111111111111111111"
	second := "location:222222222222222222222222"
	exit := "location:333333333333333333333333"
	const cascade = "resproxy.@cascade[0]."
	for _, scenario := range []struct {
		name, source, mode, order string
		valid                     bool
	}{
		{"ordered entries", "feed", "priority", first + " " + second, true},
		{"all compatible entries", "feed", "", "", true},
		{"unknown subscription", "missing", "best", "", false},
		{"invalid mode", "feed", "manual", "", false},
		{"duplicate entry", "feed", "priority", first + " " + first, false},
		{"exit used as entry", "feed", "priority", exit, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			config, err := ReadUCI(t.Context(), fake(map[string]string{
				"resproxy.@subscription[0].id": "feed", "resproxy.@subscription[0].url": "https://example.test/feed",
				cascade + "id": "cascade-qa", cascade + "name": "QA", cascade + "exit": exit,
				cascade + "transit":      CascadeSubscriptionPrefix + scenario.source,
				cascade + "transit_mode": scenario.mode, cascade + "transit_selection_order": scenario.order,
			}))
			if (err == nil) != scenario.valid {
				t.Fatalf("unexpected error: %v", err)
			}
			if !scenario.valid {
				return
			}
			entry := config.Cascades[0]
			mode := scenario.mode
			if mode == "" {
				mode = "best"
			}
			if entry.TransitMode != mode || strings.Join(entry.TransitOrder, " ") != scenario.order {
				t.Fatal(entry)
			}
		})
	}
}

func TestReadUCISystemVPNDNS(t *testing.T) {
	values := map[string]string{
		"resproxy.@system_vpn[0].id": "vpn-local", "resproxy.@system_vpn[0].name": "WireGuard",
		"resproxy.@system_vpn[0].network": "wg_corp",
	}
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{"", nil}, {" \t ", nil},
		{"::ffff:10.0.0.53 2001:0db8::53", []string{"10.0.0.53", "2001:db8::53"}},
		{"fe80::53", []string{"fe80::53"}},
	} {
		if tc.raw != "" {
			values["resproxy.@system_vpn[0].dns"] = tc.raw
		}
		config, err := ReadUCI(t.Context(), fake(values))
		if err != nil || len(config.SystemVPNs) != 1 {
			t.Fatalf("read VPN with DNS %q: %+v, %v", tc.raw, config.SystemVPNs, err)
		}
		got := config.SystemVPNs[0].DNS
		if !slices.Equal(got, tc.want) || (tc.want == nil && got != nil) {
			t.Fatalf("DNS %q: got %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	for _, raw := range []string{"169.254.1.1", "::ffff:169.254.1.1", "127.0.0.1", "::ffff:127.0.0.1",
		"::1", "0.0.0.0", "::", "224.0.0.1", "ff02::53", "1.1.1.1/24", "fe80::53%wg_corp", "1.1.1.1 169.254.1.1",
		"255.255.255.255", "::ffff:255.255.255.255", "::ffff:ffff:ffff"} {
		values["resproxy.@system_vpn[0].dns"] = raw
		_, err := ReadUCI(t.Context(), fake(values))
		if err == nil || !strings.Contains(err.Error(), "invalid DNS server") {
			t.Fatalf("invalid VPN DNS %q: %v", raw, err)
		}
	}
}

func TestSimpleProfilePreservesStrictFallbackWhenCombiningExits(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id": "strict", "resproxy.@rule[0].action": "proxy", "resproxy.@rule[0].domains": "strict.example", "resproxy.@rule[0].proxy_outage_action": "block",
		"resproxy.@rule[1].id": "media", "resproxy.@rule[1].action": "direct", "resproxy.@rule[1].domains": "media.example", "resproxy.@rule[1].proxy_outage_action": "wan",
		"resproxy.@policy[0].id": "home", "resproxy.@policy[0].rule_refs": "strict@pool-private media@wan",
		"resproxy.@policy[0].routing_mode": "selected", "resproxy.@pool[0].id": "pool-private",
	}
	for _, mode := range []string{"selected", "except"} {
		values["resproxy.@policy[0].routing_mode"] = mode
		cfg, err := ReadUCI(t.Context(), fake(values))
		if err != nil || len(cfg.Base.Policies) != 1 || cfg.Base.Policies[0].HasWANFallback() {
			t.Fatalf("%s widened the existing strict rule or could not apply: %v", mode, err)
		}
	}
}

func TestReadUCICountryRuleModes(t *testing.T) {
	for _, mode := range []string{"geosite", "geoip", "both"} {
		config, err := ReadUCI(context.Background(), fake(map[string]string{
			"resproxy.@rule[0].id": "country-ru", "resproxy.@rule[0].action": "direct",
			"resproxy.@rule[0].country": "ru", "resproxy.@rule[0].geo_mode": mode,
			"resproxy.@policy[0].id": "main", "resproxy.@policy[0].rule_refs": "country-ru",
		}))
		if err != nil || len(config.RuleGroups) != 1 {
			t.Fatalf("country mode %s rejected: %v", mode, err)
		}
		rule := config.RuleGroups[0]
		if rule.UseGeosite != (mode != "geoip") || rule.UseGeoIP != (mode != "geosite") {
			t.Fatalf("country mode %s: %+v", mode, rule)
		}
	}
	for _, mode := range []string{"unknown", "off"} {
		if _, err := ReadUCI(context.Background(), fake(map[string]string{
			"resproxy.@rule[0].id": "country-ru", "resproxy.@rule[0].action": "direct",
			"resproxy.@rule[0].country": "ru", "resproxy.@rule[0].geo_mode": mode,
		})); err == nil {
			t.Fatalf("invalid empty country rule accepted: %s", mode)
		}
	}
}

func TestReadUCIRejectsUnsafeURLAndBadTiming(t *testing.T) {
	for _, values := range []map[string]string{
		{"resproxy.main.subscription_url": "http://insecure.test/feed"},
		{"resproxy.@policy[0].id": "main", "resproxy.main.active_liveness_seconds": "1"},
		{"resproxy.main.api_port": "19080"},
		{"resproxy.main.route_enabled": "1", "network.lan.device": "wg0;reboot"},
		{"resproxy.main.update_mode": "sometimes"},
		{"resproxy.main.dns_mode": "unknown"},
		{"resproxy.main.dns_handoff_confirmed": "maybe"},
		{"resproxy.main.dns_proxy_url": "http://1.1.1.1/dns-query"},
		{"resproxy.main.dns_direct_url": "https://user:pass@1.1.1.1/dns-query"},
		{"resproxy.main.dns_proxy_provider": "unknown"},
		{"resproxy.main.dns_proxy_protocol": "udp"},
		{"resproxy.main.dns_direct_protocol": "quic"},
		{"resproxy.main.dns_proxy_protocol": "dot", "resproxy.main.dns_proxy_provider": "custom", "resproxy.main.dns_proxy_url": "https://dns.example/dns-query"},
		{"resproxy.main.dns_direct_protocol": "tcp", "resproxy.main.dns_direct_provider": "custom", "resproxy.main.dns_direct_url": "tcp://dns.example:53"},
		{"resproxy.main.dns_port": "12345"},
		{"resproxy.@policy[0].id": "main", "resproxy.@policy[0].rule_refs": "missing"},
		{"resproxy.@rule[0].id": "bad", "resproxy.@rule[0].action": "direct", "resproxy.@rule[0].domains": "site.*.example.com"},
		{"resproxy.@rule[0].id": "bad", "resproxy.@rule[0].action": "direct", "resproxy.@rule[0].list_url": "http://example.test/rules.txt"},
	} {
		if _, err := ReadUCI(context.Background(), fake(values)); err == nil {
			t.Fatalf("unsafe UCI config accepted: %+v", values)
		}
	}
}

func TestReadUCIDNSDefaults(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(nil))
	if err != nil || config.DNSMode != "system" || config.DNSPort != 1053 ||
		config.DNSProxyURL != "https://1.1.1.1/dns-query" {
		t.Fatalf("unexpected DNS defaults: %+v %v", config, err)
	}
}

func TestReadUCIDNSProtocols(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_proxy_protocol":  "dot",
		"resproxy.main.dns_proxy_provider":  "quad9",
		"resproxy.main.dns_direct_protocol": "udp",
		"resproxy.main.dns_direct_provider": "adguard",
	}))
	if err != nil || config.DNSProxyURL != "tls://dns.quad9.net:853" ||
		config.DNSDirectURL != "dns://94.140.14.14:53" {
		t.Fatalf("DNS protocols not resolved: %+v %v", config, err)
	}
	if _, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_proxy_protocol": "udp",
		"resproxy.main.dns_proxy_provider": "cloudflare",
	})); err == nil {
		t.Fatal("plain UDP through the HTTP proxy was accepted")
	}
}

func TestReadUCIDNSProviderPresetsAndLegacyURL(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_proxy_provider":  "google",
		"resproxy.main.dns_direct_provider": "yandex",
		"resproxy.main.dns_proxy_url":       "https://old.example/dns-query",
	}))
	if err != nil || config.DNSProxyURL != "https://dns.google/dns-query" ||
		config.DNSDirectURL != "https://common.dot.dns.yandex.net/dns-query" {
		t.Fatalf("DNS presets not resolved: %+v %v", config, err)
	}
	legacy, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_proxy_url": "https://resolver.example/dns-query",
	}))
	if err != nil || legacy.DNSProxyURL != "https://resolver.example/dns-query" {
		t.Fatalf("legacy DNS URL was replaced: %+v %v", legacy, err)
	}
}

func TestReadUCICloudflareWANUsesCertificateValidatedIPEndpoint(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_proxy_protocol":  "doh",
		"resproxy.main.dns_proxy_provider":  "cloudflare",
		"resproxy.main.dns_direct_protocol": "doh",
		"resproxy.main.dns_direct_provider": "cloudflare",
	}))
	if err != nil || config.DNSDirectURL != "https://1.1.1.1/dns-query" ||
		config.DNSProxyURL != "https://cloudflare-dns.com/dns-query" {
		t.Fatalf("Cloudflare endpoints not resolved by path: %+v %v", config, err)
	}
	custom, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_direct_protocol": "doh",
		"resproxy.main.dns_direct_provider": "custom",
		"resproxy.main.dns_direct_url":      "https://cloudflare-dns.com/dns-query",
	}))
	if err != nil || custom.DNSDirectURL != "https://cloudflare-dns.com/dns-query" {
		t.Fatalf("custom WAN endpoint replaced: %+v %v", custom, err)
	}
}

func TestReadUCIIgnoresRemovedBootstrapDNSOptions(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.dns_bootstrap_enabled": "1",
		"resproxy.main.dns_bootstrap_port":    "1154",
	}))
	if err != nil || config.DNSMode != "system" {
		t.Fatalf("removed bootstrap DNS options changed active DNS: %+v %v", config, err)
	}
}

func TestReadUCIManualRefreshMode(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.update_mode": "manual",
	}))
	if err != nil || config.UpdateMode != "manual" {
		t.Fatalf("manual update mode not loaded: %q, %v", config.UpdateMode, err)
	}
}

func TestReadUCIRulesetsAlwaysAutomatic(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.main.ruleset_update_mode": "manual",
	}))
	if err != nil || config.RulesetUpdateMode != "automatic" {
		t.Fatalf("legacy manual rulesets left enabled: %q, %v", config.RulesetUpdateMode, err)
	}
}

func TestReadUCIMultipleSubscriptionSources(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.@subscription[0].id":          "primary",
		"resproxy.@subscription[0].url":         "https://one.test/feed",
		"resproxy.@subscription[0].fetch_via":   "direct-only",
		"resproxy.@subscription[1].id":          "reserve",
		"resproxy.@subscription[1].url":         "https://two.test/feed",
		"resproxy.@subscription[1].update_mode": "manual",
		"resproxy.@subscription[1].fetch_via":   "proxy-only",
	}))
	if err != nil || len(config.Subscriptions) != 2 || config.Subscriptions[0].FetchVia != "direct-only" || config.Subscriptions[1].UpdateMode != "manual" {
		t.Fatalf("multiple sources not loaded: %+v %v", config.Subscriptions, err)
	}
}

func TestReadUCISourceNameKeepsCapitalsAndSpaces(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.@subscription[0].id":  "Office VPN",
		"resproxy.@subscription[0].url": "https://one.test/feed",
	}))
	if err != nil || len(config.Subscriptions) != 1 || config.Subscriptions[0].ID != "Office VPN" {
		t.Fatalf("source name changed or rejected: %+v %v", config.Subscriptions, err)
	}
}

func TestReadUCIRejectsInvalidSources(t *testing.T) {
	for _, change := range []map[string]string{
		{"resproxy.@subscription[0].url": "http://insecure.test/feed"},
		{"resproxy.@subscription[1].id": "primary"},
		{"resproxy.@subscription[1].id": "PRIMARY"},
		{"resproxy.@subscription[0].fetch_via": "random"},
		{"resproxy.@subscription[0].update_mode": "hourly"},
	} {
		values := map[string]string{
			"resproxy.@subscription[0].id":  "primary",
			"resproxy.@subscription[0].url": "https://one.test/feed",
			"resproxy.@subscription[1].id":  "reserve",
			"resproxy.@subscription[1].url": "https://two.test/feed",
		}
		for key, value := range change {
			values[key] = value
		}
		if _, err := ReadUCI(context.Background(), fake(values)); err == nil {
			t.Fatalf("invalid source accepted: %+v", change)
		}
	}
}

func TestReadUCIAllDevicePolicyRemainsDefaultAfterReordering(t *testing.T) {
	for _, ids := range [][]string{{"main", "office"}, {"office", "main"}} {
		data := map[string]string{}
		for i, id := range ids {
			key := fmt.Sprintf("resproxy.@policy[%d].", i)
			data[key+"id"] = id
			if id == "office" {
				data[key+"source_cidrs"] = "192.168.1.20/32 fd00::20/128"
			}
		}
		config, err := ReadUCI(context.Background(), fake(data))
		if err != nil {
			t.Fatal(err)
		}
		if config.Base.DefaultPolicy != "main" {
			t.Fatalf("order %v default=%s", ids, config.Base.DefaultPolicy)
		}
	}
}

func TestReadUCINodeFilter(t *testing.T) {
	config, err := ReadUCI(context.Background(), fake(map[string]string{
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].selection_order": "all:*",
		"resproxy.@policy[0].selection_source": "Source A", "resproxy.@policy[0].selection_countries": "CA US",
		"resproxy.@policy[0].selection_protocols": "vless", "resproxy.@policy[0].selection_include": "🇨🇦, premium",
		"resproxy.@policy[0].selection_exclude": "test, trial",
	}))
	if err != nil {
		t.Fatal(err)
	}
	filter := config.Policies[0].NodeFilter
	if filter.Subscription != "Source A" || len(filter.Countries) != 2 || filter.Include != "🇨🇦, premium" || filter.Exclude != "test, trial" {
		t.Fatalf("filter lost: %+v", filter)
	}
}

func TestReadUCIIgnoresRetiredSpeedControls(t *testing.T) {
	for _, value := range []string{"0", "50", "100", "bad"} {
		config, err := ReadUCI(context.Background(), fake(map[string]string{"resproxy.@policy[0].id": "main", "resproxy.@policy[0].speed_degradation_percent": value, "resproxy.main.probe_batch_size": "64"}))
		if err != nil || config.Policies[0].Health.ProbeBatchSize != 64 {
			t.Fatalf("retired control blocks migration: %v", err)
		}
	}
}

func TestSharedURLTestImprovementPreservesLegacyUntilSaved(t *testing.T) {
	values := map[string]string{
		"resproxy.@policy[0].id": "a", "resproxy.@policy[0].switch_improvement_ms": "75",
		"resproxy.@policy[1].id": "b", "resproxy.@policy[1].switch_improvement_ms": "120",
	}
	cfg, err := ReadUCI(context.Background(), fake(values))
	if err != nil || cfg.Policies[0].Health.SwitchImprovementMS != 75 || cfg.Policies[1].Health.SwitchImprovementMS != 120 {
		t.Fatal(cfg, err)
	}
	values["resproxy.main.switch_improvement_ms"] = "90"
	values["resproxy.@policy[0].switch_improvement_ms"] = "retired-invalid"
	cfg, err = ReadUCI(context.Background(), fake(values))
	if err != nil || cfg.Policies[0].Health.SwitchImprovementMS != 90 || cfg.Policies[1].Health.SwitchImprovementMS != 90 {
		t.Fatal(cfg, err)
	}
	delete(values, "resproxy.@policy[0].id")
	delete(values, "resproxy.@policy[1].id")
	cfg, err = ReadUCI(context.Background(), fake(values))
	if err != nil || cfg.Policies[0].Health.SwitchImprovementMS != 90 {
		t.Fatal(cfg, err)
	}
	values["resproxy.main.switch_improvement_ms"] = "30001"
	if _, err = ReadUCI(context.Background(), fake(values)); err == nil {
		t.Fatal("invalid shared improvement accepted")
	}
}
