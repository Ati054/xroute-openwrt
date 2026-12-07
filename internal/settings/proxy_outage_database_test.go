package settings

import (
	"context"
	"reflect"
	"testing"
)

func TestExplicitProxyFailureUsesTheSameRuntimeSettingsAsEquivalentDefault(t *testing.T) {
	for _, tc := range []struct {
		name, inherited, ruleOverride, explicit string
		wantEqual                               bool
	}{
		{name: "implicit block", explicit: "block", wantEqual: true},
		{name: "inherited WAN", inherited: "wan", explicit: "wan", wantEqual: true},
		{name: "revoke rule WAN override", ruleOverride: "wan", explicit: "block"},
		{name: "change permission", explicit: "wan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{
				"resproxy.@rule[0].id":                  "video",
				"resproxy.@rule[0].action":              "proxy",
				"resproxy.@rule[0].domains":             "video.example",
				"resproxy.@rule[0].proxy_outage_action": tc.inherited,
				"resproxy.@rule[0].outage_action":       tc.ruleOverride,
				"resproxy.@policy[0].id":                "device",
				"resproxy.@policy[0].rule_refs":         "video",
			}
			before, err := ReadUCI(t.Context(), fake(values))
			if err != nil {
				t.Fatal(err)
			}
			values["resproxy.@policy[0].proxy_failure"] = tc.explicit
			after, err := ReadUCI(t.Context(), fake(values))
			if err != nil {
				t.Fatal(err)
			}
			if reflect.DeepEqual(before, after) != tc.wantEqual {
				t.Fatalf("runtime equality differs from the effective outage policy: before %+v, after %+v", before.Base.Policies[0], after.Base.Policies[0])
			}
		})
	}
}

func TestDatabaseOutageIndependentOfCardAction(t *testing.T) {
	for _, action := range []string{"direct", "proxy"} {
		for _, outage := range []string{"block", "wan"} {
			c, err := ReadUCI(context.Background(), fake(map[string]string{"resproxy.@rule[0].id": "cards", "resproxy.@rule[0].action": action, "resproxy.@rule[0].domains": "example.com", "resproxy.@rule[0].proxy_outage_action": outage, "resproxy.@policy[0].id": "pc", "resproxy.@policy[0].rule_refs": "cards", "resproxy.@policy[1].id": "other"}))
			if err != nil {
				t.Fatal(err)
			}
			if c.Policies[0].WANFallback != (outage == "wan") || c.Policies[1].WANFallback || c.Base.Policies[0].Rules[0].Action != action {
				t.Fatalf("action %s outage %s: %+v", action, outage, c.Policies)
			}
		}
	}
}
func TestDatabaseOutageConflictsRejected(t *testing.T) {
	_, err := ReadUCI(context.Background(), fake(map[string]string{"resproxy.@rule[0].id": "a", "resproxy.@rule[0].action": "direct", "resproxy.@rule[0].domains": "a.test", "resproxy.@rule[0].proxy_outage_action": "wan", "resproxy.@rule[1].id": "b", "resproxy.@rule[1].action": "proxy", "resproxy.@rule[1].domains": "b.test", "resproxy.@rule[1].proxy_outage_action": "block", "resproxy.@policy[0].id": "pc", "resproxy.@policy[0].rule_refs": "a b"}))
	if err == nil {
		t.Fatal("conflicting behavior silently accepted")
	}
}

func TestInheritedServiceOutageFollowsEachProfile(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id": "service", "resproxy.@rule[0].action": "proxy",
		"resproxy.@rule[0].domains": "service.test", "resproxy.@rule[0].proxy_outage_action": "inherit",
		"resproxy.@rule[1].id": "strict", "resproxy.@rule[1].action": "proxy",
		"resproxy.@rule[1].domains": "strict.test", "resproxy.@rule[1].proxy_outage_action": "block",
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].proxy_failure": "block",
		"resproxy.@policy[0].rule_refs": "service@proxy:pool-media strict@proxy:pool-media",
		"resproxy.@policy[1].id":        "guest", "resproxy.@policy[1].proxy_failure": "wan",
		"resproxy.@policy[1].source_cidrs": "192.0.2.8/32", "resproxy.@policy[1].rule_refs": "service@proxy:pool-media strict@proxy:pool-media",
		"resproxy.@pool[0].id": "pool-media",
	}
	for _, first := range []string{"block", "wan"} {
		values["resproxy.@policy[0].proxy_failure"] = first
		cfg, err := ReadUCI(t.Context(), fake(values))
		if err != nil {
			t.Fatal(err)
		}
		for i, want := range []string{first, "wan"} {
			policy := cfg.Base.Policies[i]
			if policy.Rules[0].AllowsPoolWAN() != (want == "wan") || policy.Rules[1].AllowsPoolWAN() ||
				policy.HasWANFallback() != (want == "wan") {
				t.Fatalf("profile %q: inherited service or explicit block changed: %+v", policy.ID, policy)
			}
		}
	}
	delete(values, "resproxy.@policy[0].proxy_failure")
	values["resproxy.@policy[0].rule_refs"] = "strict service"
	cfg, err := ReadUCI(t.Context(), fake(values))
	if err != nil || cfg.Base.Policies[0].HasWANFallback() {
		t.Fatalf("adding a service changed a legacy strict profile: %v", err)
	}
}

func TestMovedRuleFollowsDestinationOutage(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id":                  "manual",
		"resproxy.@rule[0].action":              "proxy",
		"resproxy.@rule[0].domains":             "manual.test",
		"resproxy.@rule[0].proxy_outage_action": "wan",
		"resproxy.@rule[0].outage_action":       "wan",
		"resproxy.@policy[0].id":                "destination",
		"resproxy.@policy[1].id":                "still-shared",
		"resproxy.@policy[1].source_cidrs":      "192.0.2.8/32",
		"resproxy.@policy[1].rule_refs":         "manual@proxy:pool-media",
		"resproxy.@pool[0].id":                  "pool-media",
	}
	for _, assignment := range []struct {
		ref, action, pool string
		retry             bool
	}{
		{"manual@wan@inherit", "direct", "", false},
		{"manual@proxy@inherit", "proxy", "", false},
		{"manual@proxy:pool-media@inherit", "proxy", "pool-media", false},
		{"manual@proxy:pool-media@list@inherit", "proxy", "pool-media", true},
	} {
		t.Run(assignment.ref, func(t *testing.T) {
			values["resproxy.@policy[0].rule_refs"] = assignment.ref
			cfg, err := ReadUCI(t.Context(), fake(values))
			if err != nil {
				t.Fatal(err)
			}
			moved := cfg.Base.Policies[0].Rules[0]
			if moved.Action != assignment.action || moved.PoolID != assignment.pool ||
				moved.FallbackToList != assignment.retry || moved.OutageAction != "" ||
				moved.AllowsPoolWAN() || cfg.Base.Policies[0].HasWANFallback() {
				t.Fatalf("rule carried its old outage action to the destination: %+v", moved)
			}
			shared := cfg.Base.Policies[1].Rules[0]
			if !shared.AllowsPoolWAN() || shared.OutageAction != "wan" {
				t.Fatalf("moving one assignment changed the other profile: %+v", shared)
			}
		})
	}
}

func TestNamedExitOutageOverridesStayWithEachAssignment(t *testing.T) {
	values := map[string]string{
		"resproxy.@rule[0].id": "video", "resproxy.@rule[0].action": "proxy",
		"resproxy.@rule[0].domains": "video.example", "resproxy.@rule[0].proxy_outage_action": "inherit",
		"resproxy.@policy[0].id": "main", "resproxy.@policy[0].default_egress": "pool-video",
		"resproxy.@policy[0].default_pool_failure": "wan",
		"resproxy.@policy[0].rule_refs":            "video@proxy:pool-video@block",
		"resproxy.@policy[1].id":                   "guest", "resproxy.@policy[1].source_cidrs": "192.0.2.10/32",
		"resproxy.@policy[1].rule_refs": "video@proxy:pool-video@list@wan",
		"resproxy.@pool[0].id":          "pool-video",
	}
	cfg, err := ReadUCI(t.Context(), fake(values))
	if err != nil {
		t.Fatal(err)
	}
	main, guest := cfg.Base.Policies[0], cfg.Base.Policies[1]
	if main.Rules[0].AllowsPoolWAN() || !main.DefaultPoolWAN || !main.RulesWithDefaultPool()[1].AllowsPoolWAN() {
		t.Fatalf("default and explicit rules did not preserve their independent outage choices: %+v", main)
	}
	if !guest.Rules[0].AllowsPoolWAN() || !guest.Rules[0].FallbackToList || !cfg.Base.Policies[2].PoolWAN {
		t.Fatalf("another assignment lost its reserve or WAN choice: %+v", guest)
	}
	values["resproxy.@policy[1].rule_refs"] = "video@proxy@wan"
	if _, err := ReadUCI(t.Context(), fake(values)); err == nil {
		t.Fatal("accepted a named exit outage override without a named exit")
	}
}
