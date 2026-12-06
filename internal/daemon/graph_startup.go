package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

var errGraphRouteConfigurationChanged = errors.New("saved graph does not match the requested route configuration")

// graphStartup uses the authorized routing image from the same state as its
// outbounds. UCI source edits may be fetched later, but a different routing
// policy requires its own publication.
func graphStartup(ctx context.Context, store generation.Store, config settings.Config, recovering bool) (*generation.StateSnapshot, settings.Config, xray.BaseConfig, error) {
	var base xray.BaseConfig
	head, state, err := store.CurrentState(ctx, validateGraphNetworkState)
	if errors.Is(err, os.ErrNotExist) && head.StateID() == "" {
		return nil, config, base, nil
	}
	if err != nil {
		return nil, config, base, err
	}
	m, err := state.Manifest()
	var applied settings.Config
	if err != nil || json.Unmarshal(m.Applied, &applied) != nil || json.Unmarshal(m.Resolved, &base) != nil || m.Nodes != nil || !completeGraphRoutes(base) {
		state.Close()
		return nil, config, base, generation.ErrInvalidState
	}
	desired := retainGraphPolicySlots(applied, config)
	desired.Base.GraphRoutes = applied.Base.GraphRoutes
	compare := desired
	if recovering {
		if !reflect.DeepEqual(compare.Base, base) {
			state.Close()
			return nil, config, base, generation.ErrInvalidState
		}
		compare.Base = applied.Base
	}
	if !graphRoutingSettingsEqual(compare, applied) {
		state.Close()
		return nil, config, base, errGraphRouteConfigurationChanged
	}
	return state, desired, base, nil
}

// Stage structural local edits during a protected restart. Do not publish the
// new routing contract until Xray, managed DNS and capture are all ready.
func prepareGraphStartup(ctx context.Context, store generation.Store, config settings.Config, paths Paths) (*generation.StateSnapshot, settings.Config, xray.BaseConfig, *generation.StatePublication, error) {
	current, applied, base, err := graphStartup(ctx, store, config, paths.recoveringConfiguration)
	if err == nil && current == nil && config.Enabled && config.RouteEnabled && !paths.recoveringConfiguration {
		m, staged, err := store.OpenOfflineCatalog(ctx)
		if err != nil {
			return nil, config, base, nil, err
		}
		if staged != nil {
			defer staged.Close()
			for _, source := range config.Subscriptions {
				if slices.Contains(m.Sources, source.ID) {
					return prepareStoredGraphStartup(ctx, store, config, paths, m, staged)
				}
			}
		}
	}
	if !errors.Is(err, errGraphRouteConfigurationChanged) || paths.recoveringConfiguration {
		return current, applied, base, nil, err
	}
	head, previous, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return nil, config, base, nil, err
	}
	defer previous.Close()
	old, err := previous.Manifest()
	if err != nil {
		return nil, config, base, nil, err
	}
	config.Base.GraphRoutes = nil
	base, err = runtimeRoutingBase(config, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"), false)
	if err != nil {
		return nil, config, base, nil, err
	}
	candidate, err := store.PrepareReconfiguredGraph(ctx, previous, configuredProviderIDs(config.Subscriptions), xray.AdmitOwnOutbound, deriveGraphPolicyPools(config), nil,
		func(bindings connectioncatalog.Bindings, choices map[string]string) (generation.StateManifest, error) {
			targets, err := bindGraphPolicyPools(base, bindings)
			if err != nil {
				return generation.StateManifest{}, err
			}
			layout, routes, err := graphRouteLayout(base, targets)
			if err != nil {
				return generation.StateManifest{}, err
			}
			config.Base.GraphRoutes, base.GraphRoutes = layout, layout
			return graphNetworkManifest(config, base, routes, choices, old.Assets)
		}, validateGraphNetworkState)
	if err != nil {
		return nil, config, base, nil, err
	}
	publication, err := store.NewStatePublication(head, candidate)
	if err != nil {
		candidate.Close()
		return nil, config, base, nil, err
	}
	return candidate, config, base, publication, nil
}

func prepareStoredGraphStartup(ctx context.Context, store generation.Store, config settings.Config, paths Paths,
	m generation.OfflineCatalog, staged *connectioncatalog.Snapshot,
) (*generation.StateSnapshot, settings.Config, xray.BaseConfig, *generation.StatePublication, error) {
	base, err := runtimeRoutingBase(config, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"), false)
	if err != nil {
		return nil, config, base, nil, err
	}
	service := refresh.Service{Store: store, AllowedProviders: configuredProviderIDs(config.Subscriptions), GraphTargets: deriveGraphPolicyPools(config)}
	head, candidate, err := service.PrepareStoredGraph(ctx, staged, m.Bindings,
		func(_ *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings) (generation.StateManifest, error) {
			targets, err := bindGraphPolicyPools(base, bindings)
			if err != nil {
				return generation.StateManifest{}, err
			}
			layout, routes, err := graphRouteLayout(base, targets)
			if err != nil {
				return generation.StateManifest{}, err
			}
			config.Base.GraphRoutes, base.GraphRoutes = layout, layout
			return graphNetworkManifest(config, base, routes, nil, json.RawMessage(`{}`))
		}, validateGraphNetworkState)
	if err != nil {
		return nil, config, base, nil, err
	}
	publication, err := store.NewStatePublication(head, candidate)
	if err != nil {
		candidate.Close()
		return nil, config, base, nil, err
	}
	return candidate, config, base, publication, nil
}

func completeGraphRoutes(base xray.BaseConfig) bool {
	bound := make(map[xray.GraphRouteKey]bool, len(base.GraphRoutes))
	for _, key := range base.GraphRoutes {
		bound[key] = true
	}
	for _, key := range graphProxyKeys(base) {
		if !bound[key] {
			return false
		}
	}
	return len(bound) != 0
}

func graphProxyKeys(base xray.BaseConfig) []xray.GraphRouteKey {
	var keys []xray.GraphRouteKey
	for _, policy := range base.Policies {
		if policy.EgressPool {
			continue
		}
		keys = append(keys, xray.GraphRouteKey{Policy: policy.ID})
		for _, rule := range policy.RulesWithDefaultPool() {
			if rule.Action == "proxy" {
				keys = append(keys, xray.GraphRouteKey{Policy: policy.ID, Rule: rule.ID})
			}
		}
	}
	return keys
}

func graphRoutingSettingsEqual(a, b settings.Config) bool {
	if !slices.Equal(graphSourceIDs(a), graphSourceIDs(b)) {
		return false
	}
	if !slices.EqualFunc(a.SystemVPNs, b.SystemVPNs, func(a, b settings.SystemVPN) bool {
		// Older in-memory settings can hold an empty slice. Saving the
		// manifest omits it, and both forms use OpenWrt's DNS settings.
		if !slices.Equal(a.DNS, b.DNS) {
			return false
		}
		a.DNS, b.DNS = nil, nil
		return reflect.DeepEqual(a, b)
	}) {
		return false
	}
	a.SystemVPNs, b.SystemVPNs = nil, nil
	// These values describe input acquisition and the discovered interface
	// inventory, rather than authorization to send traffic through a route.
	a.Subscriptions, b.Subscriptions = nil, nil
	a.SubscriptionURL, b.SubscriptionURL = "", ""
	a.Capture.Automatic, b.Capture.Automatic = capture.Inventory{}, capture.Inventory{}
	return reflect.DeepEqual(a, b)
}

func graphSourceIDs(config settings.Config) []string {
	ids := make([]string, 0, len(config.Subscriptions))
	for _, source := range config.Subscriptions {
		ids = append(ids, source.ID)
	}
	return ids
}

func graphInventory(ctx context.Context, store generation.Store, config settings.Config) ([]catalog.Node, error) {
	_, state, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return nil, err
	}
	defer state.Close()
	return state.SelectionNodes(graphSourceIDs(config))
}

// CatalogInventory feeds both LuCI status and its node selector from the
// acknowledged catalog. It never falls back when a graph head is invalid.
func CatalogInventory(ctx context.Context, paths Paths) ([]catalog.Node, error) {
	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}
	m, offline, err := store.OpenOfflineCatalog(ctx)
	if err != nil {
		return nil, err
	}
	if offline != nil {
		defer offline.Close()
		return offline.SelectionNodes(m.Bindings, m.Sources)
	}
	_, nodes, err := store.CurrentMetadata()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if !errors.Is(err, generation.ErrStateManaged) {
		return nodes, err
	}
	_, state, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return nil, err
	}
	defer state.Close()
	manifest, err := state.Manifest()
	if err != nil {
		return nil, err
	}
	var applied settings.Config
	if json.Unmarshal(manifest.Applied, &applied) != nil {
		return nil, generation.ErrInvalidState
	}
	return state.SelectionNodes(graphSourceIDs(applied))
}

func restoreGraphRoutes(ctx context.Context, scope *xray.CoreScope, state *generation.StateSnapshot, defaultPolicy string) (map[string]string, error) {
	batch, err := refresh.StageGraphRoutes(ctx, scope, state, 1, nil, defaultPolicy)
	if err != nil {
		if batch != nil {
			err = errors.Join(err, batch.Rollback())
		}
		return nil, err
	}
	if err := batch.BeforePublish(); err != nil {
		return nil, errors.Join(err, batch.Rollback())
	}
	if err := batch.Commit(); err != nil {
		return nil, errors.Join(err, batch.Rollback())
	}
	return batch.CommittedTags(), nil
}

// Confirm an explicitly configured backup or package route before the service
// reports readiness. An already resolved route does not wait for a probe.
func prepareStartupGraphPaths(ctx context.Context, store generation.Store, config settings.Config, state *generation.StateSnapshot,
	scope *xray.CoreScope, probe graphMemberProbe,
) (*generation.StateSnapshot, *generation.StatePublication, error) {
	_, packageRouted := config.Base.PackageGraphRoute()
	hasStandby := slices.ContainsFunc(config.Policies, func(policy settings.Policy) bool {
		return policy.BackupConnection != ""
	})
	if !config.RouteEnabled || config.Base.ProbeBudget < 1 || !packageRouted && !hasStandby {
		return nil, nil, nil
	}
	manifest, err := state.Manifest()
	if err != nil {
		return nil, nil, err
	}
	graph := state.Connections()
	_, selected, err := graph.ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil {
		return nil, nil, err
	}
	focus := startupGraphProbeFocus(config, manifest, selected)
	if len(focus) == 0 {
		return nil, nil, nil
	}
	probes, cancel := context.WithTimeout(ctx, 15*time.Second)
	cursor := graphProbeCursor{firstReady: true, policyPools: configuredGraphHealthPools(config), onlyAliases: focus}
	probeWithPathBudget := func(ctx context.Context, scope *xray.CoreScope, port int, plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
		// Use the normal transport deadline, with time to prepare its owned
		// path. A failed ordinary probe must leave budget for other policies.
		attempt, done := context.WithTimeout(ctx, graphPathProbeTimeout(plan, options)+time.Second)
		defer done()
		delay, err := probe(attempt, scope, port, plan, options)
		if err == nil {
			err = attempt.Err()
		}
		return delay, err
	}
	err = initializeGraphChoices(probes, scope, config.Base.DNSPolicyBasePort, min(config.Base.ProbeBudget, 3),
		graph, manifest.Bindings, manifest.PoolChoices, probeWithPathBudget, &cursor)
	cancel()
	if err != nil && (!errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || scope.Err() != nil) {
		return nil, nil, err
	}
	_, selected, err = graph.ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil {
		return nil, nil, err
	}
	confirmed := false
	for alias := range focus {
		confirmed = confirmed || selected[alias] != ""
	}
	if !confirmed {
		return nil, nil, nil
	}
	head, err := store.CaptureStateHead()
	if err != nil {
		return nil, nil, err
	}
	if state.Ref().Generation != head.StateID() && manifest.Previous != head.StateID() {
		return nil, nil, generation.ErrStateConflict
	}
	manifest.Previous = head.StateID()
	candidate, err := store.PrepareState(ctx, manifest, validateGraphNetworkState)
	if err != nil {
		return nil, nil, err
	}
	publication, err := store.NewStatePublication(head, candidate)
	if err != nil {
		candidate.Close()
		return nil, nil, err
	}
	return candidate, publication, nil
}

func startupGraphProbeFocus(config settings.Config, manifest generation.StateManifest, selected map[string]string) map[string]bool {
	active := activeGraphPoolAliases(manifest)
	focus := make(map[string]bool)
	for _, policy := range config.Policies {
		alias := graphPolicyPool(policy.ID)
		if policy.BackupConnection != "" && active[alias] && selected[alias] == "" {
			focus[alias+":backup"] = true
		}
	}
	if packages, ok := config.Base.PackageGraphRoute(); ok {
		for _, route := range manifest.Routes {
			if route.Policy == packages.Policy && route.Rule == packages.Rule {
				alias := manifest.Bindings[route.Target]
				if alias != "" && selected[alias] == "" && !focus[alias+":backup"] {
					focus[alias] = true
				}
				break
			}
		}
	}
	return focus
}
