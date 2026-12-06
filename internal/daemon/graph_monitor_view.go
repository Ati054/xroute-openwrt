package daemon

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/agentport"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/healthcontract"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

const graphMonitorFile = "graph-monitor.json"

type graphProbeDNS struct {
	mode, proxy, direct string
	port, routePort     int
}

func graphProbeDNSFor(config settings.Config) graphProbeDNS {
	return graphProbeDNS{config.DNSMode, config.DNSProxyURL, config.DNSDirectURL, config.DNSPort, config.Base.DNSPolicyBasePort}
}

type graphMonitorView struct {
	token             string
	generation        string
	routes            []generation.StateRoute
	bindings          connectioncatalog.Bindings
	labels            map[string]string
	choices           map[string]string
	byAlias           map[string]string
	pools             map[string]connectioncatalog.PoolSelection
	targets           map[string]connectiongraph.Target
	fingerprints      map[string]string
	dns               graphProbeDNS
	measurements      map[string]graphPoolHealth
	observationsDirty bool
}

func (v *graphMonitorView) load(ctx context.Context, store generation.Store) error {
	head, state, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return err
	}
	defer state.Close()
	manifest, err := state.Manifest()
	if err != nil {
		return err
	}
	var applied settings.Config
	if json.Unmarshal(manifest.Applied, &applied) != nil {
		return generation.ErrInvalidState
	}
	configured := configuredGraphPolicyPools(applied.Policies)
	intervals := graphCascadeProbeIntervals(applied)
	graph := state.Connections()
	targets, selected, err := graph.ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil {
		return err
	}
	pools, err := graph.Pools(manifest.Bindings)
	if err != nil {
		return err
	}
	next := graphMonitorView{token: head.Token(), generation: graph.Ref().Generation, routes: manifest.Routes,
		bindings: manifest.Bindings, targets: targets, choices: selected, labels: state.ConnectionLabels(),
		pools: make(map[string]connectioncatalog.PoolSelection, len(pools)), byAlias: make(map[string]string, len(targets)),
		dns: graphProbeDNSFor(applied), fingerprints: make(map[string]string, len(targets)), measurements: make(map[string]graphPoolHealth),
		observationsDirty: v.observationsDirty}
	for logical, alias := range next.bindings {
		next.byAlias[alias] = logical
	}
	for _, pool := range pools {
		if !dormantGraphPolicyPool(pool, manifest.Bindings, configured) {
			next.pools[pool.ID] = withCascadeProbeInterval(pool, manifest.Bindings[pool.ID], intervals)
			for _, member := range pool.Members {
				if _, exists := next.fingerprints[member]; !exists {
					fingerprint, err := graph.Fingerprint(manifest.Bindings[member])
					if err != nil {
						return err
					}
					next.fingerprints[member] = fingerprint
				}
			}
		}
	}
	next.carryMeasurements(v, time.Now())
	*v = next
	return nil
}

func (v *graphMonitorView) matchesMeasurement(member string, observation graphMeasurement) bool {
	if observation.fingerprint == "" || v.fingerprints[member] != observation.fingerprint {
		return false
	}
	for pool, selected := range observation.choices {
		if v.choices[pool] != selected {
			return false
		}
	}
	return true
}

// Keep recent display observations when an unrelated edit publishes a new
// graph. The health scheduler and failover still start from the new epoch.
func (v *graphMonitorView) carryMeasurements(previous *graphMonitorView, now time.Time) {
	if v.dns != previous.dns {
		return
	}
	for id, pool := range v.pools {
		old, exists := previous.measurements[id]
		if !exists || graphObservationOptions(previous.pools[id].Options) != graphObservationOptions(pool.Options) {
			continue
		}
		retained := make(map[string]graphMeasurement)
		for _, member := range pool.Members {
			observation := old.measured[member]
			if recentGraphObservation(now, observation.at) && v.matchesMeasurement(member, observation) {
				// An interface may have rebound since this sample. Its result is
				// useful history but requires a fresh probe to count as available.
				observation.historyOnly = observation.historyOnly || observation.usesInterface
				retained[member] = observation
			}
		}
		if len(retained) != 0 {
			v.measurements[id] = graphPoolHealth{measured: retained}
		}
	}
}

func (v *graphMonitorView) mergeMeasurements(monitor *graphPoolMonitor, epoch uint64) {
	if monitor.generation != v.generation || monitor.epoch != epoch || monitor.dns != v.dns {
		return
	}
	for id, health := range monitor.pools {
		if _, exists := v.pools[id]; !exists {
			continue
		}
		current := v.measurements[id].measured
		for member, observation := range health.measured {
			previous := current[member]
			if !observation.at.After(previous.at) || !v.matchesMeasurement(member, observation) {
				continue
			}
			// The first observation after an epoch change has no predecessor
			// in the scheduler. It can still follow a valid display sample.
			if !observation.available {
				lastSuccess, lastDelay := previous.lastSuccess()
				if lastSuccess.After(observation.previousSuccess) {
					observation.previousSuccess, observation.previousDelay = lastSuccess, lastDelay
					observation.historyOnly = previous.historyOnly && !observation.repeatedFailure
				}
			}
			if current == nil {
				current = make(map[string]graphMeasurement)
			}
			current[member] = observation
			v.observationsDirty = true
		}
		if current != nil {
			v.measurements[id] = graphPoolHealth{measured: current}
		}
	}
}

func (v *graphMonitorView) publish(ctx context.Context, store generation.Store, scope *xray.CoreScope, monitor *graphPoolMonitor, epoch uint64, path string) error {
	head, err := store.CaptureStateHead()
	if err != nil {
		return err
	}
	if head.Token() != v.token || v.token == "" {
		first := v.token == ""
		if err := v.load(ctx, store); err != nil {
			return err
		}
		if first {
			v.restoreObservations(filepath.Join(filepath.Dir(path), graphObservationsFile), time.Now())
		}
	}
	v.mergeMeasurements(monitor, epoch)
	snapshot := v.snapshot(time.Now(), v.measurements, func(selector string) (xray.OwnedSelectionState, error) {
		return scope.ConfirmedSelection(ctx, selector)
	})
	current, err := store.CaptureStateHead()
	if err != nil {
		return err
	}
	if current.Token() != v.token || scope.Err() != nil || ctx.Err() != nil {
		return ctx.Err()
	}
	if err := agentport.WriteGraphMonitor(path, snapshot); err != nil {
		return err
	}
	if v.observationsDirty && v.saveObservations(filepath.Join(filepath.Dir(path), graphObservationsFile), time.Now()) == nil {
		v.observationsDirty = false
	}
	return nil
}

func (v *graphMonitorView) snapshot(now time.Time, measurements map[string]graphPoolHealth,
	selection func(string) (xray.OwnedSelectionState, error),
) agentport.MonitorSnapshot {
	result := agentport.MonitorSnapshot{
		RuntimeSnapshot: healthcontract.RuntimeSnapshot{UpdatedAt: now.UTC(), UpdatedUptimeSeconds: resources.BootSeconds(),
			DisplayLeaseSeconds: 50, Policies: make(map[string]healthcontract.RuntimePolicy)},
		Health: make([]agentport.MonitorPolicy, 0),
	}
	shared := make(map[string]generation.StateRoute)
	for _, route := range v.routes {
		if route.Rule == "" {
			shared[route.Policy] = route
		}
	}
	for _, route := range v.routes {
		key := xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}
		id := key.Policy
		if key.Rule != "" {
			base := shared[key.Policy]
			if v.bindings[route.Target] == graphPolicyPool(key.Policy) && route.Outage == base.Outage && route.FallbackTarget == base.FallbackTarget {
				continue
			}
			id += ":" + key.Rule
		}
		name := "resproxy-" + id
		if _, exists := result.Policies[name]; exists {
			continue
		}
		actual, err := selection(key.Selector(connectiongraph.TCPFlow))
		state := healthcontract.RuntimePolicy{Outage: route.Outage}
		entry := agentport.MonitorPolicy{ID: id, LatestObservationOnly: true, Nodes: make([]agentport.MonitorNode, 0)}
		pool := route.Target
		if err == nil && !actual.Pending {
			switch actual.Tag {
			case "block", "direct-wan":
				state.RuntimeSelected, state.RuntimeConfirmed = "block", true
				state.WANFallbackActive = actual.Tag == "direct-wan"
				if state.WANFallbackActive && route.Outage == "block" {
					state.RuntimeError = "selector is using WAN without fallback permission"
				}
			default:
				if actual.Tag != "" && (actual.Node == route.Target || actual.Node == route.FallbackTarget && actual.Node != "") {
					pool = actual.Node
					if member := v.selectedLeaf(pool); member != "" {
						state.RuntimeSelected, state.RuntimeConfirmed = member, true
					}
				}
			}
		}
		entry.Mode = v.pools[pool].Options.Mode
		entry.Selected = state.RuntimeSelected
		state.Selected = state.RuntimeSelected
		v.addNodes(&entry, &state, pool, measurements, now)
		result.Policies[name] = state
		result.Health = append(result.Health, entry)
	}
	return result
}

func (v *graphMonitorView) selectedLeaf(root string) string {
	for v.targets[root].Kind == connectiongraph.Pool {
		root = v.byAlias[v.choices[v.targets[root].ID]]
	}
	switch v.targets[root].Kind {
	case connectiongraph.Node, connectiongraph.Interface:
		return root
	default:
		return ""
	}
}

func (v *graphMonitorView) addNodes(entry *agentport.MonitorPolicy, state *healthcontract.RuntimePolicy, root string,
	measurements map[string]graphPoolHealth, now time.Time,
) {
	const displayLimit = 50
	type candidate struct {
		id          string
		observation graphMeasurement
		freshness   time.Duration
	}
	candidates := make([]candidate, 0)
	positions := make(map[string]int)
	var walk func(string, string, candidate)
	walk = func(pool, selected string, inherited candidate) {
		freshness := 2 * graphPoolProbeInterval(v.pools[pool].Options)
		for _, member := range v.pools[pool].Members {
			current := candidate{id: member, observation: measurements[pool].measured[member], freshness: freshness}
			switch v.targets[member].Kind {
			case connectiongraph.Pool:
				// The parent probe may have measured the complete selected
				// path before the child pool probed its members separately.
				leaf := v.selectedLeaf(member)
				if leaf != "" && leaf == selected && inherited.observation.at.After(current.observation.at) {
					current = inherited
				}
				walk(member, leaf, current)
			case connectiongraph.Node, connectiongraph.Interface:
				if member == selected && inherited.observation.at.After(current.observation.at) {
					current = inherited
					current.id = member
				}
				if index, seen := positions[member]; seen {
					if current.observation.at.After(candidates[index].observation.at) {
						candidates[index] = current
					}
				} else {
					positions[member] = len(candidates)
					candidates = append(candidates, current)
				}
			}
		}
	}
	walk(root, "", candidate{})
	entry.CandidateCount = len(candidates)
	state.NoCandidates = v.targets[root].Kind == connectiongraph.Pool && len(candidates) == 0
	for i, member := range candidates {
		label := v.labels[v.bindings[member.id]]
		observation, freshness := member.observation, member.freshness
		lastGoodAt, lastGoodDelay := observation.lastSuccess()
		// A lone failed sample does not replace a still-fresh success in
		// the overview. The scheduler has already processed the real failure.
		if !observation.available && !observation.repeatedFailure && now.Sub(observation.at) <= freshness {
			observation.at = time.Time{}
			if recentGraphObservation(now, lastGoodAt) {
				observation.at, observation.delay, observation.available = observation.previousSuccess, observation.previousDelay, true
			}
		}
		observed := !observation.at.IsZero()
		fresh := observed && !observation.historyOnly && now.Sub(observation.at) <= freshness
		stale := observed && !fresh
		selected := state.RuntimeConfirmed && state.RuntimeSelected == member.id
		if fresh && observation.available && !selected {
			entry.HealthyReserves++
		}
		if stale && !selected {
			entry.StaleReserves++
		}
		if i >= displayLimit && !selected {
			continue
		}
		node := agentport.MonitorNode{ID: member.id, Label: label, Selected: selected, Available: selected || fresh && observation.available,
			ObservationStale: stale}
		order := i
		node.Order = &order
		if observed {
			node.LastProbeAt = float64(observation.at.Unix())
		}
		if fresh && observation.available {
			delay := int(observation.delay.Milliseconds())
			node.LatestDelayMS = &delay
			node.LatestQualityAt = node.LastProbeAt
		} else if recentGraphObservation(now, lastGoodAt) {
			delay := int(lastGoodDelay.Milliseconds())
			node.LastGoodAt = float64(lastGoodAt.Unix())
			node.HistoricalDelayMS = &delay
		}
		if selected {
			state.Node = &healthcontract.RuntimeNode{Label: label, Available: node.Available, LatestDelayMS: node.LatestDelayMS,
				LatestQualityAt: node.LatestQualityAt}
			if fresh {
				state.CheckedAt = observation.at.UTC().Format(time.RFC3339)
				entry.CheckedAt = state.CheckedAt
			}
		}
		entry.Nodes = append(entry.Nodes, node)
	}
}
