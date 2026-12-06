package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type graphImportInput struct {
	source settings.Subscription
	body   []byte
	cause  error
}

func (input *graphImportInput) Error() string { return input.cause.Error() }
func (input *graphImportInput) Unwrap() error { return input.cause }

type graphEnrollment struct {
	base  xray.BaseConfig
	nodes []catalog.Node
}

var errGraphReplacementUnconfirmed = errors.New("graph is preserving the active proxy while its replacement is unconfirmed")

// enrollSourceGraph is called by normal subscription refresh after a flat
// import identifies a graph. It binds every applied proxy route and leaves
// the live catalog alone until exact Xray readback and durable publication.
func enrollSourceGraph(ctx context.Context, supervisor *supervisedCore, manager *xray.Manager, control *subscriptionControl,
	service *refresh.Service, paths Paths, config settings.Config, input *graphImportInput, proxyAvailable bool, epoch uint64,
	updateDNS func([]dnsproxy.Policy) error, onCommit func(graphEnrollment), probe graphMemberProbe, preserveLegacy bool,
) (published bool, err error) {
	release, err := resources.BeginUpdate(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	// The daemon owns the catalog writer lock, and BeginUpdate fences other
	// catalog work. Prune after releasing the candidate and publication leases.
	defer func() {
		if !published {
			pruneAcknowledgedGraph(ctx, service.Store)
		}
	}()
	if !reflect.DeepEqual(config, control.snapshot()) {
		return false, errSubscriptionSettingsChanged
	}
	base, err := runtimeRoutingBase(config, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"), false)
	if err != nil {
		return false, err
	}
	scope, err := supervisor.pathScope()
	if err != nil {
		return false, err
	}
	service.GraphTargets = deriveGraphPolicyPools(config)
	service.InitialGraphChoices = func(ctx context.Context, graph *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings, choices map[string]string) error {
		probes, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		cursor := graphProbeCursor{firstReady: true, policyPools: configuredGraphHealthPools(config)}
		if proxyAvailable {
			cursor.preferred = preferredLegacyGraphMembers(probes, scope, service.Store, graph, bindings, graphSourceIDs(config))
		}
		err := initializeGraphChoices(probes, scope, base.DNSPolicyBasePort, base.ProbeBudget, graph, bindings, choices, probe, &cursor)
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && scope.Err() == nil {
			// Health selection can continue after publication. Active legacy
			// paths must still pass the continuity check below.
			return nil
		}
		return err
	}
	defer func() { service.InitialGraphChoices = nil }()
	bind := func(_ *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings) (map[xray.GraphRouteKey]string, map[string]string, error) {
		routes, err := bindGraphPolicyPools(base, bindings)
		return routes, nil, err
	}
	head, candidate, err := prepareAppliedGraph(ctx, config, base, paths, proxyAvailable, service, connectioncatalog.Draft{}, bind, json.RawMessage(`{}`), input)
	if err != nil {
		return false, err
	}
	defer candidate.Close()
	// Downloads and probes leave both configuration apply and core recovery
	// free to proceed. Recheck the settings and the measured core after
	// taking the locks that serialize the short publication.
	unlock := control.lockRoutingApply()
	defer unlock()
	if !reflect.DeepEqual(config, control.snapshot()) {
		return false, errSubscriptionSettingsChanged
	}
	if err := scope.Err(); err != nil {
		return false, err
	}
	m, err := candidate.Manifest()
	if err != nil {
		return false, err
	}
	var next xray.BaseConfig
	if json.Unmarshal(m.Resolved, &next) != nil || !completeGraphRoutes(next) {
		return false, generation.ErrInvalidState
	}
	nodes, err := candidate.SelectionNodes(graphSourceIDs(config))
	if err != nil {
		return false, err
	}
	for _, key := range next.GraphRoutes {
		selector := key.Selector(connectiongraph.TCPFlow)
		if !supervisor.routes.HasSelector(selector) {
			return false, errors.New("graph route layout changed since service startup")
		}
	}
	if err := retainGeoIPAssets(paths, base, next); err != nil {
		return false, err
	}
	if preserveLegacy {
		if err := protectReadyGraphRoutes(ctx, scope, base, config.Policies, candidate, epoch); err != nil {
			return false, err
		}
	}
	stillCurrent := func() bool { return scope.Err() == nil && reflect.DeepEqual(config, control.snapshot()) }
	result, err := service.CommitGraph(ctx, head, nil, candidate, func(ctx context.Context, state *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		return supervisor.stageFirstGraph(ctx, manager, base, state, epoch, nil, stillCurrent)
	})
	if err != nil {
		if result.StateID() != "" {
			return true, err
		}
		actual, readErr := service.Store.CaptureStateHead()
		return actual.StateID() != "" || readErr != nil, errors.Join(err, readErr)
	}
	if updateDNS != nil {
		if err := updateDNS(dnsPoliciesFromBase(next)); err != nil {
			return true, err
		}
	}
	config.Base.GraphRoutes = next.GraphRoutes
	control.mu.Lock()
	control.config = config
	control.poolNodes = nil
	control.mu.Unlock()
	onCommit(graphEnrollment{next, nodes})
	return true, nil
}

// Try the currently selected node before other candidates in a migrated pool.
// Pinning the selection to its source and location avoids guessing by name.
func preferredLegacyGraphMembers(ctx context.Context, scope *xray.CoreScope, store generation.Store, graph *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings, sources []string) map[string]string {
	_, legacy, err := store.CurrentMetadata()
	if err != nil {
		return nil
	}
	nodes, err := graph.SelectionNodes(bindings, sources)
	if err != nil {
		return nil
	}
	byID := make(map[string]catalog.Node, len(legacy))
	for _, node := range legacy {
		byID[node.ID] = node
	}
	type location struct{ source, identity string }
	byLocation := make(map[location]string, len(nodes))
	for _, node := range nodes {
		key := location{node.ProviderID, node.SelectionIdentity}
		if _, exists := byLocation[key]; exists {
			byLocation[key] = ""
		} else {
			byLocation[key] = node.ID
		}
	}
	preferred := make(map[string]string)
	for logical, alias := range bindings {
		policy, ok := strings.CutPrefix(alias, routePoolPrefix+"policy:")
		if !ok || strings.Contains(policy, ":") {
			continue
		}
		selected, err := scope.ConfirmedSelection(ctx, "resproxy-"+policy)
		node, exists := byID[selected.Node]
		if err == nil && exists && node.SelectionIdentity != "" {
			preferred[logical] = byLocation[location{node.ProviderID, node.SelectionIdentity}]
		}
	}
	return preferred
}

// A complete source import may still have no usable exit in the probe
// budget. Keep serving the acknowledged proxy until a new route is ready.
func protectReadyGraphRoutes(ctx context.Context, scope *xray.CoreScope, base xray.BaseConfig, policies []settings.Policy, candidate *generation.StateSnapshot, epoch uint64) error {
	explicit := make(map[string]bool, len(policies))
	for _, policy := range policies {
		explicit[policy.ID] = policy.ConnectionTarget != ""
	}
	selectors := make(map[xray.GraphRouteKey]string)
	for _, policy := range base.Policies {
		if policy.EgressPool {
			continue
		}
		if !explicit[policy.ID] {
			selectors[xray.GraphRouteKey{Policy: policy.ID}] = "resproxy-" + policy.ID
		}
		for _, rule := range policy.RulesWithDefaultPool() {
			if rule.Action != "proxy" {
				continue
			}
			id := rule.PoolID
			if id == "" {
				id = policy.ID
			}
			if !explicit[id] {
				selectors[xray.GraphRouteKey{Policy: policy.ID, Rule: rule.ID}] = "resproxy-" + id
			}
		}
	}
	return refresh.VisitGraphRoutePlans(ctx, candidate, epoch, nil, func(plan refresh.GraphRoutePlan) error {
		if plan.Flow != connectiongraph.TCPFlow || plan.StaticTag == "" {
			return nil
		}
		key := xray.GraphRouteKey{Policy: plan.Route.Policy, Rule: plan.Route.Rule}
		selector := selectors[key]
		if selector == "" {
			return nil
		}
		current, err := scope.ConfirmedSelection(ctx, selector)
		if err != nil {
			return err
		}
		if current.Fingerprint != "" {
			return errGraphReplacementUnconfirmed
		}
		return nil
	})
}
