package daemon

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

const routePoolPrefix = "route-pool:"
const inactiveGraphMember = connectioncatalog.DerivedEmptyPoolMember

func graphLocalTarget(id string) string { return routePoolPrefix + "local:" + id }

// Route pools are generated from applied router settings. Imported names
// cannot reserve these IDs, or choose which client rules use their nodes.
func graphPolicyPool(policy string) string { return connectioncatalog.DerivedPolicyPoolPrefix + policy }

func configuredGraphPolicyPools(policies []settings.Policy) map[string]bool {
	active := make(map[string]bool, len(policies))
	for _, policy := range policies {
		id := graphPolicyPool(policy.ID)
		active[id] = true
		if policy.BackupConnection != "" {
			active[id+":primary"], active[id+":backup"] = true, true
		}
	}
	return active
}

func configuredGraphHealthPools(config settings.Config) map[string]bool {
	active := configuredGraphPolicyPools(config.Policies)
	entries := make(map[string]string, len(config.Cascades))
	for _, cascade := range config.Cascades {
		entries[cascade.ID] = cascade.Transit
	}
	visit := func(id string) {
		for id != "" && !active[graphLocalTarget(id)] {
			entry, exists := entries[id]
			if !exists {
				break
			}
			active[graphLocalTarget(id)] = true
			id = entry
		}
	}
	for _, policy := range config.Policies {
		visit(policy.ConnectionTarget)
		visit(policy.BackupConnection)
	}
	return active
}

// Only locally generated policy pools can become dormant. All imported and
// explicit local connections retain their configured health behaviour.
func dormantGraphPolicyPool(pool connectioncatalog.PoolSelection, bindings connectioncatalog.Bindings, active map[string]bool) bool {
	alias := bindings[pool.ID]
	return pool.Local && pool.Options.Dialect == "xroute" && strings.HasPrefix(alias, connectioncatalog.DerivedPolicyPoolPrefix) && !active[alias]
}

func dormantGraphPolicyPools(graph generation.StateGraph, bindings connectioncatalog.Bindings, active map[string]bool) (map[string]bool, error) {
	pools, err := graph.Pools(bindings)
	if err != nil {
		return nil, err
	}
	var dormant map[string]bool
	for _, pool := range pools {
		if dormantGraphPolicyPool(pool, bindings, active) {
			if dormant == nil {
				dormant = make(map[string]bool)
			}
			dormant[pool.ID] = true
		}
	}
	return dormant, nil
}

func deriveGraphPolicyPools(config settings.Config) *connectioncatalog.DerivedTargets {
	return &connectioncatalog.DerivedTargets{
		Prefix: routePoolPrefix,
		Build: func(targets []connectioncatalog.Target) ([]connectioncatalog.Target, error) {
			return graphPolicyPools(config, targets)
		},
	}
}

func graphPolicyPools(config settings.Config, targets []connectioncatalog.Target) ([]connectioncatalog.Target, error) {
	order := make(map[string]int, len(config.Subscriptions))
	for i, source := range config.Subscriptions {
		order[source.ID] = i
	}
	candidates := make([]connectioncatalog.Target, 0, len(targets))
	for _, target := range targets {
		if _, configured := order[target.Source]; configured && target.Node != nil {
			candidates = append(candidates, target)
		}
	}
	slices.SortFunc(candidates, func(a, b connectioncatalog.Target) int {
		if result := cmp.Compare(order[a.Source], order[b.Source]); result != 0 {
			return result
		}
		if result := cmp.Compare(a.Node.Position, b.Node.Position); result != 0 {
			return result
		}
		return cmp.Compare(a.Graph.ID, b.Graph.ID)
	})
	nodes := make([]catalog.Node, 0, len(candidates))
	for _, target := range candidates {
		n := target.Node
		nodes = append(nodes, catalog.Node{
			ID: target.Graph.ID, ProviderID: target.Source, SelectionIdentity: n.SelectionIdentity, Label: target.Label,
			Protocol: n.Protocol, Transport: n.Transport, Country: n.Country, City: n.City,
		})
	}
	local, err := graphCascades(config.Cascades, candidates)
	if err != nil {
		return nil, err
	}
	for _, tunnel := range config.SystemVPNs {
		local = append(local, connectioncatalog.Target{
			Source: connectioncatalog.LocalSource, Label: tunnel.Name, Interface: tunnel.Network, InterfaceDNS: tunnel.DNS,
			Graph: connectiongraph.Target{ID: graphLocalTarget(tunnel.ID), Kind: connectiongraph.Interface, TCP: true, UDP: true},
		})
	}
	pools := local
	var missing bool
	makePool := func(id string, members []string, options connectioncatalog.PoolOptions) connectioncatalog.Target {
		if len(members) == 0 {
			members = []string{inactiveGraphMember}
			missing = true
		}
		return connectioncatalog.Target{
			Source: connectioncatalog.LocalSource,
			Graph:  connectiongraph.Target{ID: id, Kind: connectiongraph.Pool, Members: members},
			Pool:   &options,
		}
	}
	for _, policy := range config.Policies {
		var members []string
		if policy.ConnectionTarget != "" {
			members = []string{graphLocalTarget(policy.ConnectionTarget)}
		} else {
			members, _, err = selection.Candidates(nodes, policy.SelectionOrder, policy.NodeFilter)
			if err != nil {
				return nil, err
			}
		}
		mode := "url-test"
		if policy.Mode == "priority" {
			mode = "fallback"
		}
		options := connectioncatalog.PoolOptions{Dialect: "xroute", Mode: mode}
		if policy.Health.ActiveCheckSeconds > 0 {
			interval := int64(policy.Health.ActiveCheckSeconds) * 1000
			options.IntervalMS = &interval
		}
		if policy.Health.SwitchImprovementMS > 0 {
			tolerance := uint32(policy.Health.SwitchImprovementMS)
			options.ToleranceMS = &tolerance
		}
		id := graphPolicyPool(policy.ID)
		if policy.BackupConnection == "" {
			pools = append(pools, makePool(id, members, options))
			continue
		}
		var backup []string
		if source, ok := strings.CutPrefix(policy.BackupConnection, "subscription:"); ok {
			primary := make(map[string]bool, len(members))
			for _, member := range members {
				primary[member] = true
			}
			var reserveNodes []catalog.Node
			for _, node := range nodes {
				if node.ProviderID == source && !primary[node.ID] {
					reserveNodes = append(reserveNodes, node)
				}
			}
			order := policy.BackupSelectionOrder
			if len(order) == 0 {
				order = []string{"all:*"}
			}
			backup, _, err = selection.Candidates(reserveNodes, order, policy.BackupNodeFilter)
			if err != nil {
				return nil, err
			}
		} else {
			backup = []string{graphLocalTarget(policy.BackupConnection)}
		}
		pools = append(pools, makePool(id+":primary", members, options))
		options.Mode = "url-test"
		if policy.BackupMode == "priority" {
			options.Mode = "fallback"
		}
		pools = append(pools, makePool(id+":backup", backup, options),
			makePool(id, []string{id + ":primary", id + ":backup"}, connectioncatalog.PoolOptions{Dialect: "xroute", Mode: connectioncatalog.StandbyPoolMode}))
	}
	if missing {
		pools = append(pools, connectioncatalog.Target{
			Source: connectioncatalog.LocalSource,
			Graph:  connectiongraph.Target{ID: inactiveGraphMember, Kind: connectiongraph.Block},
		})
	}
	return pools, nil
}

func graphCascades(cascades []settings.Cascade, candidates []connectioncatalog.Target) ([]connectioncatalog.Target, error) {
	if len(cascades) == 0 {
		return nil, nil
	}
	locations := make(map[string]connectioncatalog.Target, len(candidates))
	for _, target := range candidates {
		if target.Node.SelectionIdentity == "" {
			continue
		}
		key := "location:" + target.Node.SelectionIdentity
		if _, exists := locations[key]; exists {
			// Do not guess which subscription supplied an ambiguous identity.
			locations[key] = connectioncatalog.Target{}
		} else {
			locations[key] = target
		}
	}
	pending := make(map[string]bool, len(cascades))
	entryPools := make(map[string][]connectioncatalog.Target)
	for _, cascade := range cascades {
		exit, found := locations[cascade.Exit]
		if found && exit.Base == "" {
			return nil, fmt.Errorf("cascade %q needs an unambiguous standalone exit", cascade.Name)
		}
		entry, foundEntry := locations[cascade.Transit]
		if foundEntry && (entry.Graph.ID == "" || entry.Graph.ID == exit.Graph.ID) {
			return nil, fmt.Errorf("cascade %q needs a distinct unambiguous entry", cascade.Name)
		}
		// Retain the saved selection but block its path until the user
		// chooses a compatible exit. Its own transport cannot use this entry.
		pending[cascade.ID] = !found || exit.Graph.Transit != "" || exit.CascadeExitUnsupported ||
			strings.HasPrefix(cascade.Transit, "location:") && !foundEntry
		if source, pooled := strings.CutPrefix(cascade.Transit, settings.CascadeSubscriptionPrefix); pooled && !pending[cascade.ID] {
			if exit.Node.Protocol == "wireguard" {
				return nil, fmt.Errorf("cascade %q cannot use the same WireGuard identity across independently monitored entries", cascade.Name)
			}
			entries := cascadeEntryChoices(cascade, source, candidates, locations)
			for _, entry := range entries {
				path, compatible := connectiongraph.ThroughStandalone(exit.Graph, entry.Graph)
				if !compatible {
					continue
				}
				path.ID = graphLocalTarget(cascade.ID) + ":via:" + entry.Node.SelectionIdentity
				entryPools[cascade.ID] = append(entryPools[cascade.ID], connectioncatalog.Target{
					Source: connectioncatalog.LocalSource, Label: entry.Label + " → " + exit.Label,
					Base: exit.Base, BaseSource: exit.Source, Graph: path,
				})
			}
			pending[cascade.ID] = len(entryPools[cascade.ID]) == 0
		}
	}
	// A restored config can refer to nodes which have not loaded yet. A
	// dependent cascade must wait as well, rather than binding another exit.
	for range cascades {
		for _, cascade := range cascades {
			pending[cascade.ID] = pending[cascade.ID] || pending[cascade.Transit]
		}
	}
	result := make([]connectioncatalog.Target, 0, len(cascades))
	for _, cascade := range cascades {
		if pending[cascade.ID] {
			result = append(result, connectioncatalog.Target{
				Source: connectioncatalog.LocalSource, Label: cascade.Name,
				Graph: connectiongraph.Target{ID: graphLocalTarget(cascade.ID), Kind: connectiongraph.Block},
			})
			continue
		}
		if paths := entryPools[cascade.ID]; len(paths) != 0 {
			members := make([]string, 0, len(paths))
			for _, path := range paths {
				members = append(members, path.Graph.ID)
			}
			mode := "url-test"
			if cascade.TransitMode == "priority" {
				mode = "fallback"
			}
			result = append(result, paths...)
			result = append(result, connectioncatalog.Target{Source: connectioncatalog.LocalSource, Label: cascade.Name,
				Graph: connectiongraph.Target{ID: graphLocalTarget(cascade.ID), Kind: connectiongraph.Pool, Members: members},
				Pool:  &connectioncatalog.PoolOptions{Dialect: "xroute", Mode: mode}})
			continue
		}
		exit := locations[cascade.Exit]
		entry := graphLocalTarget(cascade.Transit)
		if t, ok := locations[cascade.Transit]; ok {
			entry = t.Graph.ID
		}
		path := exit.Graph
		path.ID, path.Transit = graphLocalTarget(cascade.ID), entry
		result = append(result, connectioncatalog.Target{
			Source: connectioncatalog.LocalSource, Label: cascade.Name,
			Base: exit.Base, BaseSource: exit.Source, Graph: path,
		})
	}
	return result, nil
}

func cascadeEntryChoices(cascade settings.Cascade, source string, candidates []connectioncatalog.Target, locations map[string]connectioncatalog.Target) []connectioncatalog.Target {
	var entries []connectioncatalog.Target
	if len(cascade.TransitOrder) != 0 {
		for _, id := range cascade.TransitOrder {
			if node := locations[id]; node.Source == source && node.Node != nil {
				entries = append(entries, node)
			}
		}
		return entries
	}
	for _, node := range candidates {
		if node.Source == source && locations["location:"+node.Node.SelectionIdentity].Graph.ID == node.Graph.ID {
			entries = append(entries, node)
		}
	}
	return entries
}

func bindGraphPolicyPools(base xray.BaseConfig, bindings connectioncatalog.Bindings) (map[xray.GraphRouteKey]string, error) {
	byAlias := make(map[string]string, len(bindings))
	for logical, alias := range bindings {
		byAlias[alias] = logical
	}
	targets := make(map[xray.GraphRouteKey]string)
	for _, policy := range base.Policies {
		if policy.EgressPool {
			continue
		}
		id := byAlias[graphPolicyPool(policy.ID)]
		if id == "" {
			return nil, generation.ErrInvalidState
		}
		targets[xray.GraphRouteKey{Policy: policy.ID}] = id
		for _, rule := range policy.RulesWithDefaultPool() {
			if rule.Action != "proxy" {
				continue
			}
			target := id
			if rule.PoolID != "" {
				target = byAlias[graphPolicyPool(rule.PoolID)]
			}
			if target == "" {
				return nil, generation.ErrInvalidState
			}
			targets[xray.GraphRouteKey{Policy: policy.ID, Rule: rule.ID}] = target
		}
	}
	return targets, nil
}
