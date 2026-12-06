package settings

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type uciSections = map[string]map[string]any

func orderedUCISections(sections uciSections, kind string) []string {
	var ids []string
	for id, section := range sections {
		if kind == "" || section[".type"] == kind {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b string) int {
		return int(sections[a][".index"].(float64) - sections[b][".index"].(float64))
	})
	return ids
}

func migrateRouteSchema(ctx context.Context, routes, network uciSections) (uciSections, bool, error) {
	read := func(sections uciSections) (Config, error) {
		get, err := snapshotGetter(map[string]uciSections{"resproxy": sections, "network": network})
		if err != nil {
			return Config{}, err
		}
		return ReadUCI(ctx, get)
	}
	before, err := read(routes)
	if err != nil {
		return nil, false, err
	}
	next := make(uciSections, len(routes))
	for id, section := range routes {
		next[id] = maps.Clone(section)
	}
	policies := make(map[string]xray.BasePolicy, len(before.Base.Policies))
	for _, policy := range before.Base.Policies {
		policies[policy.ID] = policy
	}
	type owner struct{ section, card string }
	poolOwners := map[string][]owner{}
	policyCards := map[string]map[string]map[string]any{}
	policyRuleCards := map[string]map[string]string{}
	policyDefaultCards := map[string]string{}
	sectionByPool := map[string]map[string]any{}
	usedNames := map[string]bool{}
	for _, sid := range orderedUCISections(routes, "pool") {
		pool := routes[sid]
		sectionByPool[uciText(pool, "id")] = pool
		usedNames[strings.ToLower(uciText(pool, "name"))] = true
	}
	register := func(pool string, card owner) {
		if sectionByPool[pool] != nil && !slices.Contains(poolOwners[pool], card) {
			poolOwners[pool] = append(poolOwners[pool], card)
		}
	}
	changed := false
	for _, sid := range orderedUCISections(routes, "rule") {
		rule := next[sid]
		old := uciRefs(rule["service_packs"])
		if current := canonicalServicePacks(old); !slices.Equal(old, current) {
			value := make([]any, len(current))
			for i, id := range current {
				value[i] = id
			}
			rule["service_packs"], changed = value, true
		}
		switch uciText(rule, "preset_key") {
		case "pack:antigravity", "group:ww-antigravity":
			rule["preset_key"], changed = "pack:google-gemini", true
		}
	}
	for _, sid := range orderedUCISections(routes, "policy") {
		policy := next[sid]
		effective := policies[uciText(policy, "id")]
		mode := uciText(policy, "routing_mode")
		legacyMode := mode == "selected" || mode == "except"
		publicDevice := effective.Scoped() && !effective.DeviceRules && !effective.UnmatchedWAN &&
			mode == "" && uciText(policy, "default_egress") == "" && uciText(policy, "device_rules") == "" &&
			uciText(policy, "route_cards") == ""
		var cards map[string]map[string]any
		if raw := uciText(policy, "route_cards"); raw != "" && (legacyMode || len(sectionByPool) > 0 || strings.Contains(raw, `"@undefined"`)) {
			if err := json.Unmarshal([]byte(raw), &cards); err != nil {
				return nil, false, errors.New("cannot migrate invalid route card assignments")
			}
		}
		if _, ghost := cards["@undefined"]; ghost {
			delete(cards, "@undefined")
			updated, err := json.Marshal(cards)
			if err != nil {
				return nil, false, err
			}
			policy["route_cards"] = string(updated)
			changed = true
		}
		if legacyMode {
			var refs []any
			originalRefs := uciRefs(policy["rule_refs"])
			if len(originalRefs) == 0 {
				originalRefs = uciRefs(policy["rules"])
			}
			for _, rule := range effective.Rules {
				action := rule.Action
				if action == "direct" {
					action = "wan"
				}
				ref := rule.ID + "@" + action
				for _, original := range originalRefs {
					id, _, _ := strings.Cut(original, "@")
					if id == rule.ID && strings.HasSuffix(original, "@inherit") {
						ref += "@inherit"
						break
					}
				}
				refs = append(refs, ref)
			}
			policy["routing_mode"], policy["rule_refs"] = "custom", refs
			delete(policy, "rules")
			policy["proxy_failure"] = effective.ProxyFailure
			if len(effective.SourceCIDRs)+len(effective.SourceMACs) > 0 {
				policy["device_rules"] = "1"
			}
			if effective.DeviceRules {
				delete(policy, "default_egress")
			} else if effective.UnmatchedWAN {
				policy["default_egress"] = "wan"
			} else {
				policy["default_egress"] = "proxy"
			}
			changed = true
		}
		if publicDevice {
			// Public 0.1.26 sent unmatched traffic through the device's own
			// selector even though it had no explicit default exit option.
			policy["device_rules"] = "1"
			policy["default_egress"] = "proxy"
			changed = true
		}
		if (legacyMode || publicDevice) && len(cards) == 0 && (len(effective.Rules) > 0 || policy["device_rules"] == "1") {
			cards = map[string]map[string]any{}
			const mainCard = "profile"
			cards["@"+mainCard] = map[string]any{"id": mainCard, "target": "proxy"}
			if policy["device_rules"] == "1" && !effective.DeviceRules && !effective.UnmatchedWAN {
				cards["@default"] = map[string]any{"id": mainCard}
			}
			for _, rule := range effective.Rules {
				switch rule.Action {
				case "proxy":
					cards[rule.ID] = map[string]any{"id": mainCard}
				case "direct":
					cards[rule.ID] = map[string]any{"id": "wan:" + mainCard}
				}
			}
			raw, err := json.Marshal(cards)
			if err != nil {
				return nil, false, err
			}
			policy["route_cards"] = string(raw)
		}
		if len(sectionByPool) == 0 {
			continue
		}
		policyCards[sid] = cards
		ruleCards := map[string]string{}
		policyRuleCards[sid] = ruleCards
		var previousPool, previousCard string
		for _, rule := range effective.Rules {
			card := uciText(cards[rule.ID], "id")
			if card == "" && rule.PoolID != "" {
				if previousPool != rule.PoolID || previousCard == "" {
					previousCard = "rule:" + rule.ID
				}
				card, previousPool = previousCard, rule.PoolID
			} else {
				previousCard, previousPool = "", ""
			}
			ruleCards[rule.ID] = card
			register(rule.PoolID, owner{sid, card})
		}
		defaultCard := defaultPoolCard(cards, ruleCards, effective)
		policyDefaultCards[sid] = defaultCard
		register(effective.DefaultPool, owner{sid, defaultCard})
		for _, key := range slices.Sorted(maps.Keys(cards)) {
			card := cards[key]
			if id := uciText(card, "id"); id != "" {
				for _, field := range []string{"pool", "target", "defaultProxy"} {
					register(uciText(card, field), owner{sid, id})
				}
			}
		}
	}
	var duplicates int
	for _, owners := range poolOwners {
		duplicates += max(len(owners)-1, 0)
	}
	if len(sectionByPool)+duplicates > xray.MaxEgressPools {
		return nil, false, errors.New("separating saved routes would exceed the egress pool limit")
	}
	replacements := map[owner]map[string]string{}
	aliases := map[string]string{}
	maxIndex := float64(0)
	for _, section := range next {
		maxIndex = max(maxIndex, section[".index"].(float64))
	}
	for _, poolID := range slices.Sorted(maps.Keys(poolOwners)) {
		for i, card := range poolOwners[poolID][1:] {
			digest := sha256.Sum256([]byte(poolID + "\x00" + card.section + "\x00" + card.card))
			id, sid := fmt.Sprintf("pool-%x", digest[:10]), fmt.Sprintf("xroute_%x", digest[:10])
			if sectionByPool[id] != nil || next[sid] != nil {
				return nil, false, errors.New("route migration generated a duplicate pool identifier")
			}
			pool := maps.Clone(sectionByPool[poolID])
			name := uciText(pool, "name")
			if name == "" {
				name = poolID
			}
			for n := i + 2; ; n++ {
				suffix := fmt.Sprintf(" (%d)", n)
				runes := []rune(name)
				nameWithSuffix := string(runes[:min(len(runes), 120-len(suffix))]) + suffix
				key := strings.ToLower(nameWithSuffix)
				if !usedNames[key] {
					usedNames[key], pool["name"] = true, nameWithSuffix
					break
				}
			}
			maxIndex++
			pool["id"], pool[".name"], pool[".index"], pool[".anonymous"] = id, sid, maxIndex, false
			delete(pool, "route_creator")
			next[sid], sectionByPool[id], aliases[id] = pool, pool, poolID
			if replacements[card] == nil {
				replacements[card] = map[string]string{}
			}
			replacements[card][poolID] = id
			changed = true
		}
	}
	for sid, cards := range policyCards {
		if len(aliases) == 0 {
			break
		}
		policy := next[sid]
		effective := policies[uciText(policy, "id")]
		var refs []any
		refsChanged, cardsChanged := false, false
		for _, ref := range uciRefs(policy["rule_refs"]) {
			rule, _, _ := strings.Cut(ref, "@")
			updated := migrateRouteRef(ref, replacements[owner{sid, policyRuleCards[sid][rule]}])
			refs = append(refs, updated)
			refsChanged = refsChanged || updated != ref
		}
		if refsChanged {
			policy["rule_refs"] = refs
		}
		if pool := replacements[owner{sid, policyDefaultCards[sid]}][effective.DefaultPool]; pool != "" {
			policy["default_egress"] = pool
		}
		for _, card := range cards {
			updates := replacements[owner{sid, uciText(card, "id")}]
			for _, field := range []string{"pool", "target", "defaultProxy"} {
				if pool := updates[uciText(card, field)]; pool != "" {
					card[field], cardsChanged = pool, true
				}
			}
			if ref := uciText(card, "proxy"); ref != "" {
				if updated := migrateRouteRef(ref, updates); updated != ref {
					card["proxy"], cardsChanged = updated, true
				}
			}
		}
		if cardsChanged {
			raw, err := json.Marshal(cards)
			if err != nil {
				return nil, false, err
			}
			policy["route_cards"] = string(raw)
		}
	}
	if !changed {
		return routes, false, nil
	}
	after, err := read(next)
	if err != nil {
		return nil, false, fmt.Errorf("validate migrated routes: %w", err)
	}
	if !matchingMigratedRoutes(before.Base, after.Base, aliases) {
		return nil, false, errors.New("route migration would change active traffic decisions")
	}
	return next, true, nil
}

func canonicalServicePacks(ids []string) []string {
	if !slices.Contains(ids, "antigravity") {
		return ids
	}
	result := make([]string, 0, len(ids))
	gemini := false
	for _, id := range ids {
		id = rulesets.CanonicalServiceID(id)
		if id == "google-gemini" {
			if gemini {
				continue
			}
			gemini = true
		}
		result = append(result, id)
	}
	return result
}

func uciText(section map[string]any, key string) string {
	text, _ := section[key].(string)
	return text
}

func uciRefs(value any) []string {
	if list, ok := value.([]any); ok {
		var refs []string
		for _, item := range list {
			if ref, ok := item.(string); ok {
				refs = append(refs, strings.Fields(ref)...)
			}
		}
		return refs
	}
	text, _ := value.(string)
	return strings.Fields(text)
}

func defaultPoolCard(cards map[string]map[string]any, ruleCards map[string]string, policy xray.BasePolicy) string {
	if id := uciText(cards["@default"], "id"); id != "" {
		return id
	}
	for _, rule := range policy.Rules {
		if rule.PoolID == policy.DefaultPool && uciText(cards[rule.ID], "parent") == "" {
			return ruleCards[rule.ID]
		}
	}
	return "default:" + policy.DefaultPool
}

func routeRefPool(ref string) string {
	_, rest, _ := strings.Cut(ref, "@")
	target, _, _ := strings.Cut(rest, "@")
	return strings.TrimPrefix(target, "proxy:")
}

func migrateRouteRef(ref string, replacements map[string]string) string {
	pool := routeRefPool(ref)
	if replacement := replacements[pool]; replacement != "" {
		rule, rest, _ := strings.Cut(ref, "@")
		target, suffix, hasSuffix := strings.Cut(rest, "@")
		if hasSuffix {
			suffix = "@" + suffix
		}
		return rule + "@" + strings.TrimSuffix(target, pool) + replacement + suffix
	}
	return ref
}

func matchingMigratedRoutes(before, after xray.BaseConfig, aliases map[string]string) bool {
	policyOnly := func(config xray.BaseConfig) []xray.BasePolicy {
		policies := make([]xray.BasePolicy, 0, len(config.Policies))
		for _, policy := range config.Policies {
			if policy.EgressPool {
				continue
			}
			policy.Rules = slices.Clone(policy.Rules)
			if pool := aliases[policy.DefaultPool]; pool != "" {
				policy.DefaultPool = pool
			}
			for i := range policy.Rules {
				if pool := aliases[policy.Rules[i].PoolID]; pool != "" {
					policy.Rules[i].PoolID = pool
				}
			}
			policies = append(policies, policy)
		}
		return policies
	}
	before.Policies, after.Policies = policyOnly(before), policyOnly(after)
	return reflect.DeepEqual(before, after)
}
