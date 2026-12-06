package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// prepareAppliedGraph reads the same configured URLs and private manual inputs
// as the normal refresh worker. It constructs one sealed candidate using the
// router's own bindings and does not change the running configuration.
func prepareAppliedGraph(ctx context.Context, config settings.Config, resolved xray.BaseConfig, paths Paths, proxyAvailable bool,
	service *refresh.Service, local connectioncatalog.Draft,
	bind func(*connectioncatalog.Snapshot, connectioncatalog.Bindings) (map[xray.GraphRouteKey]string, map[string]string, error),
	assets json.RawMessage, cached *graphImportInput,
) (generation.StateHead, *generation.StateSnapshot, error) {
	if service == nil || bind == nil || !config.Enabled || !config.RouteEnabled ||
		config.Base.Validate() != nil || resolved.Validate() != nil || !sameRecoveredRoutingIntent(config.Base, resolved) {
		return generation.StateHead{}, nil, generation.ErrInvalidState
	}
	inputs := make([]refresh.GraphSourceInput, 0, len(config.Subscriptions))
	legacy := map[string][]catalog.Node{}
	if len(config.SystemVPNs) > 0 || len(config.Cascades) > 0 {
		_, nodes, err := service.Store.CurrentMetadata()
		if err != nil && !os.IsNotExist(err) {
			return generation.StateHead{}, nil, err
		}
		for _, node := range nodes {
			legacy[node.ProviderID] = append(legacy[node.ProviderID], node)
		}
	}
	for _, source := range config.Subscriptions {
		if nodes := legacy[source.ID]; len(nodes) > 0 && (cached == nil || cached.source != source) {
			inputs = append(inputs, refresh.GraphSourceInput{ID: source.ID, Legacy: nodes})
			continue
		}
		inputs = append(inputs, refresh.GraphSourceInput{ID: source.ID, MaxNodes: source.MaxNodes, Fetch: func(ctx context.Context) ([]byte, error) {
			if cached != nil && cached.source == source {
				return cached.body, ctx.Err()
			}
			body, _, _, err := fetchConfiguredSource(ctx, source, paths, proxyAvailable, config.Base.HTTPPort, "")
			return body, err
		}})
	}
	return service.PrepareFirstGraph(ctx, inputs, local,
		func(graph *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings) (generation.StateManifest, error) {
			targets, choices, err := bind(graph, bindings)
			if err != nil {
				return generation.StateManifest{}, err
			}
			layout, routes, err := graphRouteLayout(resolved, targets)
			if err != nil {
				return generation.StateManifest{}, err
			}
			config.Base.GraphRoutes, resolved.GraphRoutes = layout, layout
			return graphNetworkManifest(config, resolved, routes, choices, assets)
		}, validateGraphNetworkState)
}

func graphNetworkManifest(config settings.Config, resolved xray.BaseConfig, routes []generation.StateRoute, choices map[string]string, assets json.RawMessage) (generation.StateManifest, error) {
	var m generation.StateManifest
	if err := verifyGraphRouteAuthorization(resolved, routes); err != nil {
		return m, err
	}
	applied, err := json.Marshal(config)
	if err != nil {
		return m, err
	}
	routing, err := json.Marshal(resolved)
	if err != nil {
		return m, err
	}
	capture, err := EncodeCaptureRestore(config)
	if err != nil {
		return m, err
	}
	authorization, err := json.Marshal(graphNetworkAuthorization{
		Routes: routes, DNSMode: config.DNSMode, DNSProxyURL: config.DNSProxyURL, DNSWANURL: config.DNSDirectURL,
	})
	if err != nil {
		return m, err
	}
	return generation.StateManifest{Schema: generation.StateSchema, Applied: applied, Resolved: routing, Capture: capture,
		Authorization: authorization, Assets: assets, Routes: routes, PoolChoices: choices}, nil
}

type graphNetworkAuthorization struct {
	Routes      []generation.StateRoute `json:"routes"`
	DNSMode     string                  `json:"dns_mode"`
	DNSProxyURL string                  `json:"dns_proxy_url"`
	DNSWANURL   string                  `json:"dns_wan_url"`
}

// validateGraphNetworkState binds the stored graph rules to the applied
// OpenWrt configuration. Configuration and capture are locally derived;
// provider graphs can change members and transit, but cannot add permission.
func validateGraphNetworkState(ctx context.Context, m generation.StateManifest, graph generation.StateGraph) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var applied settings.Config
	var resolved xray.BaseConfig
	var authorized graphNetworkAuthorization
	if json.Unmarshal(m.Applied, &applied) != nil || json.Unmarshal(m.Resolved, &resolved) != nil ||
		json.Unmarshal(m.Authorization, &authorized) != nil || verifyGraphRouteLayout(applied, resolved) != nil {
		return generation.ErrInvalidState
	}
	if err := verifyGraphRouteAuthorization(resolved, m.Routes); err != nil {
		return err
	}
	if graph != nil {
		if err := verifyDormantGraphPolicies(m, graph, applied.Policies); err != nil {
			return err
		}
	}
	want := graphNetworkAuthorization{
		Routes: m.Routes, DNSMode: applied.DNSMode, DNSProxyURL: applied.DNSProxyURL, DNSWANURL: applied.DNSDirectURL,
	}
	if !reflect.DeepEqual(authorized, want) {
		return generation.ErrInvalidState
	}
	encoded, err := EncodeCaptureRestore(applied)
	if err != nil {
		return generation.ErrInvalidState
	}
	expected, err := DecodeCaptureRestore(bytes.NewReader(encoded))
	if err != nil {
		return generation.ErrInvalidState
	}
	actual, err := DecodeCaptureRestore(bytes.NewReader(m.Capture))
	if err != nil || !reflect.DeepEqual(expected, actual) {
		return generation.ErrInvalidState
	}
	return ctx.Err()
}

// A route-only publication can pin a previous catalog for its private node
// data. Detached policy pools may still exist in that catalog but no live
// route, including package/fallback routes, or retained graph may reach them.
func verifyDormantGraphPolicies(m generation.StateManifest, graph generation.StateGraph, policies []settings.Policy) error {
	dormant, err := dormantGraphPolicyPools(graph, m.Bindings, configuredGraphPolicyPools(policies))
	if err != nil || len(dormant) == 0 {
		return err
	}
	for _, route := range m.Routes {
		if dormant[route.Target] || dormant[route.FallbackTarget] {
			return generation.ErrInvalidState
		}
	}
	targets, _, err := graph.ResolveBindings(m.Bindings, m.PoolChoices)
	if err != nil {
		return err
	}
	aliases := make(map[string]bool, len(dormant))
	for logical := range dormant {
		aliases[m.Bindings[logical]] = true
	}
	for logical, target := range targets {
		if !dormant[logical] && graphDependsOnDormantPool(target, aliases) {
			return generation.ErrInvalidState
		}
	}
	return nil
}

func graphDependsOnDormantPool(target connectiongraph.Target, aliases map[string]bool) bool {
	contains := func(alias string) bool { return aliases[alias] }
	return aliases[target.Transit] || slices.ContainsFunc(target.Members, contains) || slices.ContainsFunc(target.Fallback, contains)
}

func verifyGraphRouteLayout(applied settings.Config, resolved xray.BaseConfig) error {
	if !applied.Enabled || !applied.RouteEnabled || len(resolved.GraphRoutes) == 0 ||
		applied.Base.Validate() != nil || resolved.Validate() != nil || !sameRecoveredRoutingIntent(applied.Base, resolved) {
		return generation.ErrInvalidState
	}
	return nil
}

func verifyGraphRouteAuthorization(base xray.BaseConfig, routes []generation.StateRoute) error {
	if len(routes) != len(base.GraphRoutes) {
		return generation.ErrInvalidState
	}
	targets := make(map[xray.GraphRouteKey]string, len(routes))
	byKey := make(map[xray.GraphRouteKey]generation.StateRoute, len(routes))
	for _, route := range routes {
		key := xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}
		if _, duplicate := byKey[key]; duplicate {
			return generation.ErrInvalidState
		}
		byKey[key] = route
		targets[key] = route.Target
	}
	layout, expected, err := graphRouteLayout(base, targets)
	if err != nil {
		return err
	}
	keys := make(map[xray.GraphRouteKey]bool, len(layout))
	for _, key := range layout {
		keys[key] = true
	}
	for _, key := range base.GraphRoutes {
		if !keys[key] {
			return generation.ErrInvalidState
		}
	}
	for _, route := range expected {
		if byKey[xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}] != route {
			return generation.ErrInvalidState
		}
	}
	return nil
}

// Only local list/rule settings supply the forwarding and outage permission.
// The chosen catalog target can constrain capabilities but never grant WAN.
func graphRouteLayout(base xray.BaseConfig, targets map[xray.GraphRouteKey]string) ([]xray.GraphRouteKey, []generation.StateRoute, error) {
	remaining := maps.Clone(targets)
	layout := make([]xray.GraphRouteKey, 0, len(targets))
	routes := make([]generation.StateRoute, 0, len(targets))
	add := func(key xray.GraphRouteKey, target, outage, backup string) {
		delete(remaining, key)
		layout = append(layout, key)
		routes = append(routes, generation.StateRoute{Policy: key.Policy, Rule: key.Rule, Target: target, Outage: outage, FallbackTarget: backup})
	}
	for _, policy := range base.Policies {
		if policy.EgressPool {
			continue
		}
		outage, err := policy.ProxyOutageBehavior()
		if err != nil {
			return nil, nil, generation.ErrInvalidState
		}
		listKey := xray.GraphRouteKey{Policy: policy.ID}
		listTarget := targets[listKey]
		if listTarget != "" {
			add(listKey, listTarget, outage, "")
		}
		for _, rule := range policy.RulesWithDefaultPool() {
			key := xray.GraphRouteKey{Policy: policy.ID, Rule: rule.ID}
			target := remaining[key]
			if target == "" || rule.Action != "proxy" {
				continue
			}
			backup := ""
			if rule.FallbackToList {
				backup = listTarget
				if backup == "" || backup == target {
					return nil, nil, generation.ErrInvalidState
				}
			}
			add(key, target, graphRuleOutage(outage, rule), backup)
		}
	}
	if len(remaining) != 0 || len(routes) == 0 {
		return nil, nil, generation.ErrInvalidState
	}
	return layout, routes, nil
}

func graphRuleOutage(policyOutage string, rule xray.RouteRule) string {
	if rule.PoolID != "" {
		if rule.AllowsPoolWAN() {
			return "wan"
		}
		return "block"
	}
	if rule.OutageAction == "wan" {
		return "wan"
	}
	return policyOutage
}
