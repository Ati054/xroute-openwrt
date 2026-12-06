package settings

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"
)

func TestMigrationConvertsLegacyBetaRoutingModesWithoutChangingTraffic(t *testing.T) {
	for _, mode := range []string{"selected", "except"} {
		t.Run(mode, func(t *testing.T) {
			sections := migrationSections()
			sections["main-policy"]["routing_mode"] = mode
			sections["main-policy"]["rule_refs"] = []any{"service"}
			sections["rule"]["proxy_outage_action"] = "wan"
			result, changed, err := migrateRouteSchema(t.Context(), sections, nil)
			if err != nil || !changed {
				t.Fatalf("migration failed: %v", err)
			}
			reference, defaultExit := "service@proxy", "wan"
			if mode == "except" {
				reference, defaultExit = "service@wan", "proxy"
			}
			got := result["main-policy"]
			if got["routing_mode"] != "custom" || got["default_egress"] != defaultExit || !reflect.DeepEqual(got["rule_refs"], []any{reference}) {
				t.Fatalf("legacy mode did not become an explicit route: %#v", got)
			}
			if _, changed, err := migrateRouteSchema(t.Context(), result, nil); err != nil || changed {
				t.Fatalf("migration was not idempotent: %v", err)
			}
		})
	}
}

func TestMigrationRetainsInheritedOutage(t *testing.T) {
	sections := migrationSections()
	sections["main-policy"]["routing_mode"] = "selected"
	sections["main-policy"]["rule_refs"] = []any{"service@proxy@inherit"}
	sections["main-policy"]["proxy_failure"] = "block"
	sections["rule"]["proxy_outage_action"] = "wan"
	result, changed, err := migrateRouteSchema(t.Context(), sections, nil)
	if err != nil || !changed {
		t.Fatalf("migration failed: %v", err)
	}
	if got := uciRefs(result["main-policy"]["rule_refs"]); !reflect.DeepEqual(got, []string{"service@proxy@inherit"}) {
		t.Fatalf("inherited outage changed: %v", got)
	}
}

func TestMigrationPreservesMixedLegacyRoutesAndDeviceDefaults(t *testing.T) {
	sections := migrationSections()
	main := sections["main-policy"]
	main["routing_mode"], main["rules"] = "selected", []any{"service", "corp", "another"}
	sections["corp"] = map[string]any{".index": float64(4), ".type": "rule", "id": "corp", "action": "direct", "domains": []any{"corp.test"}}
	sections["tv"] = map[string]any{".index": float64(5), ".type": "policy", "id": "tv", "routing_mode": "except", "proxy_failure": "wan", "source_cidrs": []any{"192.168.1.102/32"}, "rule_refs": []any{"corp"}}
	sections["phone"] = map[string]any{".index": float64(6), ".type": "policy", "id": "phone", "routing_mode": "except", "proxy_failure": "block", "source_cidrs": []any{"192.168.1.103/32"}}
	result, changed, err := migrateRouteSchema(t.Context(), sections, nil)
	if err != nil || !changed {
		t.Fatalf("migration failed: %v", err)
	}
	got := result["main-policy"]
	if refs := uciRefs(got["rule_refs"]); !reflect.DeepEqual(refs, []string{"service@proxy", "corp@wan", "another@proxy"}) || got["default_egress"] != "wan" || got["rules"] != nil {
		t.Fatalf("mixed routes or their priority changed: %#v", got)
	}
	var cards map[string]map[string]string
	if err := json.Unmarshal([]byte(uciText(got, "route_cards")), &cards); err != nil || cards["service"]["id"] != "profile" || cards["another"]["id"] != "profile" || cards["corp"]["id"] != "wan:profile" {
		t.Fatalf("unexpected legacy layout: %#v (%v)", cards, err)
	}
	for id, fallback := range map[string]string{"tv": "wan", "phone": "block"} {
		device := result[id]
		if device["device_rules"] != "1" || device["default_egress"] != "proxy" || device["proxy_failure"] != fallback {
			t.Fatalf("device %s lost its default or outage policy: %#v", id, device)
		}
		var deviceCards map[string]map[string]string
		if err := json.Unmarshal([]byte(uciText(device, "route_cards")), &deviceCards); err != nil || deviceCards["@default"]["id"] != "profile" {
			t.Fatalf("device %s lost its default card: %v", id, err)
		}
	}
	if _, changed, err := migrateRouteSchema(t.Context(), result, nil); err != nil || changed {
		t.Fatalf("migration was not idempotent: %v", err)
	}
}

func TestMigrationMakesPublicDeviceDefaultExplicit(t *testing.T) {
	sections := migrationSections()
	delete(sections["main-policy"], "routing_mode")
	sections["main-policy"]["rule_refs"] = []any{"another"}
	sections["wan"] = map[string]any{".index": float64(4), ".type": "rule", "id": "bank", "action": "direct", "domains": []any{"bank.test"}}
	sections["tv"] = map[string]any{".index": float64(5), ".type": "policy", "id": "tv", "name": "TV",
		"source_cidrs":    []any{"192.168.1.102/32", "fd00::102/128"},
		"selection_order": []any{"all:*"}, "rule_refs": []any{"service", "bank"}}
	sections["phone"] = map[string]any{".index": float64(6), ".type": "policy", "id": "phone", "source_cidrs": []any{"192.168.1.103/32"}}
	sections["inherit"] = map[string]any{".index": float64(7), ".type": "policy", "id": "inherit",
		"source_cidrs": []any{"192.168.1.104/32"}, "device_rules": "1", "routing_mode": "custom"}
	next, changed, err := migrateRouteSchema(t.Context(), sections, nil)
	if err != nil || !changed {
		t.Fatalf("public configuration did not migrate: %v", err)
	}
	for _, id := range []string{"tv", "phone"} {
		got := maps.Clone(next[id])
		var cards map[string]map[string]string
		if err := json.Unmarshal([]byte(uciText(got, "route_cards")), &cards); err != nil ||
			got["device_rules"] != "1" || got["default_egress"] != "proxy" ||
			cards["@default"]["id"] != "profile" || cards["@profile"]["target"] != "proxy" {
			t.Fatalf("profile %s lost its existing default: %+v, %v", id, got, err)
		}
		delete(got, "device_rules")
		delete(got, "default_egress")
		delete(got, "route_cards")
		if !reflect.DeepEqual(sections[id], got) {
			t.Fatalf("profile %s changed selectors or rule order", id)
		}
	}
	if !reflect.DeepEqual(next["main-policy"], sections["main-policy"]) || !reflect.DeepEqual(next["inherit"], sections["inherit"]) {
		t.Fatal("migration changed the main profile or an explicitly inheriting profile")
	}
	if _, repeated, err := migrateRouteSchema(t.Context(), next, nil); err != nil || repeated {
		t.Fatalf("public device migration was not idempotent: %v", err)
	}
}

func TestMigrationSeparatesUnnamedRoutesAroundWANRule(t *testing.T) {
	sections := migrationSections()
	sections["main-policy"]["rule_refs"] = []any{"service@pool-shared", "direct@wan", "another@pool-shared"}
	sections["direct"] = map[string]any{".index": float64(4), ".type": "rule", "id": "direct", "action": "direct", "domains": []any{"wan.test"}}
	sections["pool"] = map[string]any{".index": float64(5), ".type": "pool", "id": "pool-shared", "name": "Shared exit", "selection_order": []any{"all:*"}}
	result, changed, err := migrateRouteSchema(t.Context(), sections, nil)
	if err != nil || !changed {
		t.Fatalf("migration failed: %v", err)
	}
	refs := uciRefs(result["main-policy"]["rule_refs"])
	if len(refs) != 3 || refs[0] != "service@pool-shared" || refs[1] != "direct@wan" || routeRefPool(refs[2]) == "pool-shared" {
		t.Fatalf("traffic around the WAN rule did not keep its own exits: %v", refs)
	}
	if _, changed, err := migrateRouteSchema(t.Context(), result, nil); err != nil || changed {
		t.Fatalf("migration was not idempotent: %v", err)
	}
}

func TestMigrationSeparatesPoolAcrossProfilesAndCards(t *testing.T) {
	sections := migrationSections()
	sections["main-policy"]["rule_refs"] = []any{"service@proxy:pool-shared@block", "another@pool-shared@list@wan"}
	sections["main-policy"]["route_cards"] = `{"service":{"id":"one","pool":"pool-shared"},"another":{"id":"two","pool":"pool-shared"}}`
	sections["device"] = map[string]any{".index": float64(4), ".type": "policy", "id": "pc", "source_cidrs": []any{"192.168.1.9/32"}, "default_egress": "pool-shared", "default_pool_failure": "block", "rule_refs": []any{"service@pool-shared"}}
	sections["pool"] = map[string]any{".index": float64(6), ".type": "pool", "id": "pool-shared", "name": "Shared's exit", "mode": "priority", "selection_order": []any{"country:DE", "country:FI"}}
	result, changed, err := migrateRouteSchema(t.Context(), sections, nil)
	if err != nil || !changed {
		t.Fatalf("migration failed: %v", err)
	}
	mainRefs := uciRefs(result["main-policy"]["rule_refs"])
	pcPool := uciText(result["device"], "default_egress")
	if len(mainRefs) != 2 || mainRefs[0] != "service@proxy:pool-shared@block" || pcPool == "pool-shared" || pcPool == routeRefPool(mainRefs[1]) {
		t.Fatal("cards do not own their configured pool")
	}
	if got := uciRefs(result["device"]["rule_refs"]); !reflect.DeepEqual(got, []string{"service@" + pcPool}) {
		t.Fatal("the device default and its attached service diverged")
	}
	var cards map[string]map[string]string
	if err := json.Unmarshal([]byte(uciText(result["main-policy"], "route_cards")), &cards); err != nil || cards["another"]["pool"] != routeRefPool(mainRefs[1]) {
		t.Fatalf("card metadata lost its new exit: %v", err)
	}
	for _, sid := range orderedUCISections(result, "pool") {
		if !reflect.DeepEqual(result[sid]["selection_order"], sections["pool"]["selection_order"]) {
			t.Fatal("copy reordered the servers")
		}
	}
	if _, changed, err := migrateRouteSchema(t.Context(), result, nil); err != nil || changed {
		t.Fatalf("migration was not idempotent: %v", err)
	}
}

func TestRouteMigrationRemovesUndefinedParentWithoutTouchingRuleReferences(t *testing.T) {
	sections := migrationSections()
	policy := sections["main-policy"]
	policy["rule_refs"] = []any{"service@proxy"}
	policy["route_cards"] = `{"@undefined":{"id":"card-1","target":"proxy"},"service":{"id":"card-1"},"@card-1":{"id":"card-1","target":"proxy"}}`
	next, changed, err := migrateRouteSchema(t.Context(), sections, uciSections{})
	if err != nil || !changed || uciText(next["main-policy"], "route_cards") != `{"@card-1":{"id":"card-1","target":"proxy"},"service":{"id":"card-1"}}` {
		t.Fatal("the route migration did not remove only the invalid parent", err)
	}
	if !slices.Equal(uciRefs(policy["rule_refs"]), uciRefs(next["main-policy"]["rule_refs"])) {
		t.Fatal("the existing rule reference changed")
	}
	if _, repeated, err := migrateRouteSchema(t.Context(), next, uciSections{}); err != nil || repeated {
		t.Fatal("the migrated parent change was not idempotent", err)
	}
}

func migrationSections() uciSections {
	return uciSections{
		"main":        {".index": float64(0), ".type": "resproxy", "enabled": "1"},
		"main-policy": {".index": float64(1), ".type": "policy", "id": "main-policy", "routing_mode": "custom", "selection_order": []any{"all:*"}},
		"rule":        {".index": float64(2), ".type": "rule", "id": "service", "action": "proxy", "domains": []any{"example.test"}},
		"another":     {".index": float64(3), ".type": "rule", "id": "another", "action": "proxy", "domains": []any{"another.test"}},
	}
}

func TestRouteMigrationRenamesGoogleGeminiPresetInPlace(t *testing.T) {
	for _, preset := range []string{"pack:antigravity", "group:ww-antigravity"} {
		sections := migrationSections()
		rule := sections["rule"]
		rule["name"], rule["preset_key"], rule["service_packs"] = "My AI route", preset, []any{"antigravity", "github", "google-gemini"}
		sections["main-policy"]["rule_refs"] = []any{"service@wan"}
		next, changed, err := migrateRouteSchema(t.Context(), sections, uciSections{})
		if err != nil || !changed || uciText(next["rule"], "preset_key") != "pack:google-gemini" ||
			uciText(next["rule"], "name") != "My AI route" || uciText(next["rule"], "id") != "service" ||
			!slices.Equal(uciRefs(next["rule"]["service_packs"]), []string{"google-gemini", "github"}) ||
			!slices.Equal(uciRefs(next["main-policy"]["rule_refs"]), []string{"service@wan"}) {
			t.Fatal("Antigravity card did not migrate with its existing action and references", err)
		}
		if _, changed, err := migrateRouteSchema(t.Context(), next, uciSections{}); changed || err != nil {
			t.Fatal("the preset migration did not finish after one pass", err)
		}
	}
}
