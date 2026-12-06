package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func graphDeviceAddition(previous, next settings.Config) map[string]bool {
	if !previous.Enabled || !previous.RouteEnabled || len(previous.Base.GraphRoutes) == 0 ||
		len(previous.Base.Policies) >= len(next.Base.Policies) ||
		!reflect.DeepEqual(previous.Subscriptions, next.Subscriptions) || previous.SubscriptionURL != next.SubscriptionURL {
		return nil
	}
	known := make(map[string]bool, len(previous.Base.Policies))
	for _, p := range previous.Base.Policies {
		known[p.ID] = true
	}
	added := make(map[string]bool)
	devices := 0
	for _, p := range next.Base.Policies {
		if known[p.ID] {
			continue
		}
		if p.PackageOnly || !p.Scoped() && !p.EgressPool {
			return nil
		}
		if p.Scoped() {
			devices++
		}
		added[p.ID] = true
	}
	projected := next
	projected.Base.Policies = slices.DeleteFunc(slices.Clone(next.Base.Policies), func(p xray.BasePolicy) bool { return added[p.ID] })
	projected.Policies = slices.DeleteFunc(slices.Clone(next.Policies), func(p settings.Policy) bool { return added[p.ID] })
	projected.Base.PolicySlots, projected.Base.GraphRoutes = previous.Base.PolicySlots, previous.Base.GraphRoutes
	projected.Base.ForceScopedProfiles = previous.Base.ForceScopedProfiles
	projected.Capture.SourceScopes = previous.Capture.SourceScopes
	projected.Capture.RetiredPorts = previous.Capture.RetiredPorts
	projected.RuleGroups, projected.RuleFeeds = previous.RuleGroups, previous.RuleFeeds
	if devices == 0 || !graphRoutingSettingsEqual(projected, previous) {
		return nil
	}
	return added
}

func reserveAddedProfileSlots(previous, next settings.Config, live map[string][]int) (settings.Config, error) {
	old := make(map[string]int, len(previous.Base.Policies))
	busy := map[int]bool{next.DNSPort: true, next.Base.APIPort: true, xray.PackageProxyPort: true}
	for _, ports := range live {
		for _, port := range ports {
			busy[port] = true
		}
	}
	protected := make(map[int]capture.ProfilePorts)
	for _, pair := range previous.Capture.RetiredPorts {
		protected[pair.TrafficPort], protected[pair.DNSPort] = pair, pair
	}
	scopeAvailable := func(port int) bool {
		pair := capture.ProfilePorts{TrafficPort: port + 16, DNSPort: port + 32}
		if busy[pair.TrafficPort] || busy[pair.DNSPort] {
			return false
		}
		// A stale conntrack REDIRECT must remain fenced. A previously
		// protected pair can be reused as a whole under the new source guard.
		traffic, hasTraffic := protected[pair.TrafficPort]
		dns, hasDNS := protected[pair.DNSPort]
		return !hasTraffic && !hasDNS || traffic == pair && dns == pair
	}
	for _, scope := range previous.Capture.SourceScopes {
		busy[scope.TrafficPort], busy[scope.DNSPort] = true, true
	}
	for i, p := range previous.Base.Policies {
		port := previous.Base.PolicyDNSPort(i)
		old[p.ID], busy[port] = port, true
	}
	next.Base.ForceScopedProfiles = previous.Base.ForceScopedProfiles ||
		len(previous.Base.SourceProfileScopes()) != 0 && !slices.ContainsFunc(next.Base.Policies, func(p xray.BasePolicy) bool { return len(p.SourceMACs) != 0 })
	scoped := len(next.Base.SourceProfileScopes()) != 0
	previousScopes := make(map[int]bool)
	for _, scope := range previous.Capture.SourceScopes {
		previousScopes[scope.DNSPort] = true
	}
	if scoped {
		for _, p := range next.Base.Policies {
			if port, exists := old[p.ID]; exists && p.Scoped() && !p.EgressPool && !previousScopes[port+32] {
				if !scopeAvailable(port) {
					return next, ErrRestartRequired
				}
				busy[port+16], busy[port+32] = true, true
			}
		}
	}
	slots := make(map[string]int, len(next.Base.Policies))
	compact := true
	for i, p := range next.Base.Policies {
		port, exists := old[p.ID]
		if !exists {
			if _, retired := live["resproxy-dns-"+p.ID]; retired {
				return next, ErrRestartRequired
			}
			dedicated := scoped && p.Scoped() && !p.EgressPool
			// Prefer a guarded hole so repeated edits do not accumulate
			// firewall exceptions or run into the eight-scope limit.
			if dedicated {
				for _, pair := range previous.Capture.RetiredPorts {
					candidate := pair.TrafficPort - 16
					if candidate >= next.Base.DNSPolicyBasePort && candidate <= next.Base.DNSPolicyBasePort+8+xray.MaxEgressPools &&
						!busy[candidate] && protected[candidate].DNSPort == 0 && scopeAvailable(candidate) {
						port = candidate
						break
					}
				}
			}
			for slot := 0; port == 0 && slot <= 8+xray.MaxEgressPools; slot++ {
				candidate := next.Base.DNSPolicyBasePort + slot
				if busy[candidate] || protected[candidate].DNSPort != 0 || dedicated && !scopeAvailable(candidate) {
					continue
				}
				port = candidate
			}
			if port != 0 {
				busy[port] = true
				if dedicated {
					busy[port+16], busy[port+32] = true, true
				}
			}
		}
		if port == 0 {
			return next, ErrRestartRequired
		}
		slots[p.ID] = port - next.Base.DNSPolicyBasePort
		compact = compact && slots[p.ID] == i
	}
	next.Base.PolicySlots = nil
	if !compact {
		next.Base.PolicySlots = slots
	}
	next.Capture.SourceScopes = next.Base.SourceProfileScopes()
	next.Capture.RetiredPorts = slices.Clone(previous.Capture.RetiredPorts)
	next.Capture.RetiredPorts = slices.DeleteFunc(next.Capture.RetiredPorts, func(pair capture.ProfilePorts) bool {
		return slices.ContainsFunc(next.Capture.SourceScopes, func(scope capture.SourceScope) bool {
			return pair.DNSPort == scope.DNSPort && pair.TrafficPort == scope.TrafficPort
		})
	})
	if len(next.Capture.SourceScopes)+len(next.Capture.RetiredPorts) > 8 || next.Base.Validate() != nil {
		return next, ErrRestartRequired
	}
	return next, nil
}

type graphProfileDNS struct {
	policies func([]dnsproxy.Policy) error
	stage    func(context.Context, map[string]int, map[int]string) (func(), error)
	retire   func(map[string]int, map[int]string)
}

func (s *supervisedCore) applyGraphDeviceAddition(ctx context.Context, service *refresh.Service, manager *xray.Manager,
	paths Paths, desired settings.Config, epoch uint64, dns graphProfileDNS, probe graphMemberProbe,
	publish func(settings.Config, xray.BaseConfig),
) (resultHead generation.StateHead, applyErr error) {
	staging := false
	defer func() {
		if !staging && applyErr != nil {
			applyErr = &routeApplyPreviousVerified{err: applyErr}
		}
	}()
	var empty generation.StateHead
	head, previous, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return empty, fmt.Errorf("read acknowledged device profile graph: %w", err)
	}
	defer previous.Close()
	old, err := previous.Manifest()
	var applied settings.Config
	var before xray.BaseConfig
	if err != nil || json.Unmarshal(old.Applied, &applied) != nil || json.Unmarshal(old.Resolved, &before) != nil {
		return empty, generation.ErrInvalidState
	}
	// UCI values are compared to an acknowledged JSON snapshot. Optional
	// zero-length collections must use the same representation on both sides.
	added := graphDeviceAddition(applied, desired)
	if len(added) == 0 {
		normalized, err := normalizeAppliedRouteSettings(desired)
		if err != nil {
			return empty, fmt.Errorf("normalize desired device profile settings: %w", generation.ErrInvalidState)
		}
		added = graphDeviceAddition(applied, normalized)
		if len(added) == 0 {
			return empty, fmt.Errorf("device addition differs from the acknowledged profile layout: %w", generation.ErrInvalidState)
		}
		desired = normalized
	}
	if StartupFailed(paths) || ProtectionActive(paths) || CrashFallbackActive(paths) {
		return empty, errCoreRecovering
	}
	scope, _, err := s.captureGraphCore()
	if err != nil {
		return empty, err
	}
	local := xray.NewManager(manager.Binary, manager.Server, manager.TempDir)
	local.Run = scope.Command
	local.CoreScope = func() (*xray.CoreScope, error) { return scope, scope.Err() }
	live, err := local.InboundPorts(ctx)
	if err != nil {
		return empty, err
	}
	next, err := reserveAddedProfileSlots(applied, desired, live)
	if err != nil {
		return empty, err
	}
	next.Base.GraphRoutes = nil
	after, err := runtimeRoutingBase(next, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"), false)
	if err != nil {
		return empty, err
	}
	existing := make(map[xray.GraphRouteKey]generation.StateRoute, len(old.Routes))
	for _, route := range old.Routes {
		existing[xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}] = route
	}
	newRoutes := make(map[xray.GraphRouteKey]bool)
	focus := make(map[string]bool)
	candidate, err := service.Store.PrepareReconfiguredGraph(ctx, previous, configuredProviderIDs(next.Subscriptions), xray.AdmitOwnOutbound, deriveGraphPolicyPools(next),
		func(ctx context.Context, graph *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings, choices map[string]string) error {
			probes, stop := context.WithTimeout(ctx, 15*time.Second)
			defer stop()
			cursor := graphProbeCursor{firstReady: true, policyPools: configuredGraphHealthPools(next), onlyAliases: focus}
			err := initializeGraphChoices(probes, scope, next.Base.DNSPolicyBasePort, next.Base.ProbeBudget, graph, bindings, choices, probe, &cursor)
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && scope.Err() == nil {
				err = nil // New routes use their configured outage policy until health is known.
			}
			for key, selected := range old.PoolChoices {
				if !addedPoolAlias(bindings[key], added) && choices[key] != selected {
					return errors.New("profile addition changed an existing pool selection")
				}
			}
			return err
		},
		func(bindings connectioncatalog.Bindings, choices map[string]string) (generation.StateManifest, error) {
			targets, err := bindGraphPolicyPools(after, bindings)
			if err != nil {
				return generation.StateManifest{}, err
			}
			layout, routes, err := graphRouteLayout(after, targets)
			if err != nil {
				return generation.StateManifest{}, err
			}
			for _, route := range routes {
				key := xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}
				if added[key.Policy] {
					newRoutes[key] = true
					addGraphProfileProbeTargets(focus, bindings, route)
				} else if existing[key] != route {
					return generation.StateManifest{}, generation.ErrInvalidState
				} else {
					delete(existing, key)
				}
			}
			if len(existing) != 0 {
				return generation.StateManifest{}, generation.ErrInvalidState
			}
			next.Base.GraphRoutes, after.GraphRoutes = layout, layout
			return graphNetworkManifest(next, after, routes, choices, old.Assets)
		}, validateGraphNetworkState)
	if err != nil {
		return empty, fmt.Errorf("prepare new device profile: %w", err)
	}
	defer candidate.Close()
	if err := retainGeoIPAssets(paths, before, after); err != nil {
		return empty, err
	}
	body, err := xray.RenderBase(after)
	if err != nil {
		return empty, err
	}
	result, err := service.CommitGraphInteractive(ctx, head, previous, candidate, func(ctx context.Context, _ *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		runtime, err := s.stageGraphDeviceAddition(ctx, local, scope, paths, applied, next, before, after, added, newRoutes, candidate, epoch, dns, body, publish)
		staging = runtime != nil
		return runtime, err
	})
	if errors.Is(err, refresh.ErrGraphActivationRejected) {
		err = &routeApplyPreviousVerified{err: err}
	}
	return result, err
}

func normalizeAppliedRouteSettings(config settings.Config) (settings.Config, error) {
	var normalized settings.Config
	body, err := json.Marshal(config)
	if err != nil {
		return normalized, err
	}
	err = json.Unmarshal(body, &normalized)
	return normalized, err
}

func addGraphProfileProbeTargets(focus map[string]bool, bindings connectioncatalog.Bindings, route generation.StateRoute) {
	// Manifests use logical IDs, while the probe planner walks the aliases
	// in the resolved graph. This also reaches both arms of a standby pool.
	if alias := bindings[route.Target]; alias != "" {
		focus[alias] = true
	}
	if alias := bindings[route.FallbackTarget]; alias != "" {
		focus[alias] = true
	}
}

func addedPoolAlias(alias string, added map[string]bool) bool {
	for id := range added {
		pool := graphPolicyPool(id)
		if alias == pool || alias == pool+":primary" || alias == pool+":backup" {
			return true
		}
	}
	return false
}

func (s *supervisedCore) stageGraphDeviceAddition(ctx context.Context, manager *xray.Manager, scope *xray.CoreScope, paths Paths,
	applied, next settings.Config, before, after xray.BaseConfig, added map[string]bool, newRoutes map[xray.GraphRouteKey]bool,
	candidate *generation.StateSnapshot, epoch uint64, dns graphProfileDNS, body []byte, publish func(settings.Config, xray.BaseConfig),
) (refresh.GraphRuntimePublication, error) {
	if err := verifyExpectedRouteApply(ctx); err != nil {
		return nil, err
	}
	if err := scope.Err(); err != nil {
		return nil, err
	}
	runtimePath := filepath.Join(paths.RunRoot, "xray.json")
	oldBody, err := os.ReadFile(runtimePath)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	identity, core := s.routeCore, s.current
	s.mu.RUnlock()
	if identity.Incarnation != scope.ID || core == nil {
		return nil, errCoreRecovering
	}
	var newDNS []string
	for key := range newRoutes {
		newDNS = append(newDNS, key.Selector(connectiongraph.TCPFlow))
	}
	slices.Sort(newDNS)
	publishDNS := s.routes.LayoutPublisher(identity, newDNS, nil)
	var handlers *xray.ProfileHandlers
	var layout *xray.GraphLayout
	var choices *xray.OwnedRouteBatch
	var restoreDNS func()
	var restoreRecovery func(context.Context) error
	var firewallGuarded, firewallActivated, wroteFile, fencedDNS bool
	oldDNS, finalDNS := dnsPoliciesFromBase(before), dnsPoliciesFromBase(after)
	guarded := applied
	captureChanged := !reflect.DeepEqual(applied.Capture.SourceScopes, next.Capture.SourceScopes)
	guarded.Capture.RetiredPorts = slices.Clone(guarded.Capture.RetiredPorts)
	for _, fresh := range next.Capture.SourceScopes {
		if !slices.ContainsFunc(applied.Capture.SourceScopes, func(existing capture.SourceScope) bool { return fresh.DNSPort == existing.DNSPort }) {
			pair := capture.ProfilePorts{TrafficPort: fresh.TrafficPort, DNSPort: fresh.DNSPort}
			if !slices.Contains(guarded.Capture.RetiredPorts, pair) {
				guarded.Capture.RetiredPorts = append(guarded.Capture.RetiredPorts, pair)
			}
		}
	}
	publication := &deviceRemovalPublication{scope: scope, exit: core.lifetime.Done(), ctx: ctx}
	publication.rollback = func() error {
		rollback, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*xray.RoutingTimeout(before)+15*time.Second)
		defer stop()
		if firewallActivated {
			if err := RestoreFirewall(rollback, guarded, paths); err != nil {
				return err
			}
			firewallActivated = false
		}
		if layout != nil {
			if err := layout.Rollback(rollback, choices); err != nil {
				return err
			}
			layout = nil
		}
		if fencedDNS {
			if err := dns.policies(oldDNS); err != nil {
				return err
			}
			fencedDNS = false
		}
		if handlers != nil && scope.Err() == nil {
			if err := handlers.Rollback(rollback); err != nil {
				return err
			}
			handlers = nil
		}
		if restoreDNS != nil {
			restoreDNS()
			restoreDNS = nil
		}
		if firewallGuarded {
			if err := RestoreFirewall(rollback, applied, paths); err != nil {
				return err
			}
			firewallGuarded = false
		}
		if wroteFile {
			if err := replaceRuntimeValue(runtimePath, oldBody); err != nil {
				return err
			}
			wroteFile = false
		}
		if restoreRecovery != nil {
			if err := restoreRecovery(rollback); err != nil {
				return err
			}
			restoreRecovery = nil
		}
		return nil
	}
	publication.commit = func() error {
		recover, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer stop()
		if err := withCaptureLifecycle(recover, paths, func() error { return saveAppliedNetwork(paths, next, after) }); err != nil {
			return err
		}
		if choices != nil {
			if err := choices.Commit(); err != nil {
				return err
			}
		}
		if err := layout.Commit(); err != nil {
			return err
		}
		if choices == nil {
			publishDNS(nil)
		} else {
			publishDNS(choices.CommittedTags())
		}
		if dns.policies != nil {
			if err := dns.policies(finalDNS); err != nil {
				return err
			}
		}
		publish(next, after)
		return nil
	}
	restoreRecovery, err = protectAddedProfileRecovery(ctx, paths, applied, next, added)
	if err != nil {
		return publication, err
	}
	stage := func() error {
		if len(guarded.Capture.RetiredPorts) != len(applied.Capture.RetiredPorts) {
			firewallGuarded = true
			if err := restoreFirewall(ctx, guarded, paths); err != nil {
				return err
			}
		}
		handlers, err = manager.StageProfileHandlers(ctx, before, after)
		if err != nil {
			return err
		}
		if dns.stage != nil {
			restoreDNS, err = dns.stage(ctx, dnsProxyPortsFromBase(after), after.SourceProfileDNSPorts())
			if err != nil {
				return err
			}
		}
		wroteFile, err = writeSyncedMarker(runtimePath, body, syncMarkerDirectory)
		if err != nil {
			return routeApplyRuntimeWriteError{err}
		}
		layout, err = manager.BeginGraphProfileLayout(ctx, before, after)
		if err != nil {
			return err
		}
		if len(newRoutes) != 0 {
			choices, err = refresh.StageAddedGraphRoutes(ctx, scope, candidate, epoch, next.Base.DefaultPolicy, newRoutes)
			if err != nil {
				return err
			}
		}
		if err := verifyExpectedRouteApply(ctx); err != nil {
			return err
		}
		if dns.policies != nil {
			if err := dns.policies(dnsproxy.SuspendPolicySources(finalDNS, added)); err != nil {
				return err
			}
			fencedDNS = true
		}
		if err := layout.Activate(ctx, choices); err != nil {
			return err
		}
		if captureChanged {
			firewallActivated = true
			return restoreFirewall(ctx, next, paths)
		}
		return nil
	}
	if captureChanged {
		return publication, withCaptureLifecycle(ctx, paths, stage)
	}
	return publication, stage()
}

func protectAddedProfileRecovery(ctx context.Context, paths Paths, before, after settings.Config, added map[string]bool) (func(context.Context) error, error) {
	previous, err := EmergencyPolicies(before)
	if err != nil || !slices.ContainsFunc(previous, func(scope capture.EmergencyPolicy) bool { return scope.AllowWAN }) {
		return nil, err
	}
	var strict []capture.EmergencyPolicy
	for _, p := range after.Base.Policies {
		if added[p.ID] && p.Scoped() && !p.EgressPool {
			strict = append(strict, capture.EmergencyPolicy{SourceCIDRs: p.SourceCIDRs, SourceMACs: p.SourceMACs})
		}
	}
	var restore func(context.Context) error
	err = withCaptureLifecycle(ctx, paths, func() error {
		old, err := readNetworkRecovery(paths)
		if err != nil || !slices.EqualFunc(old.Capture.Scopes, previous, sameEmergencyProfile) {
			return fmt.Errorf("verify capture recovery before adding a device: %w", errors.Join(err, generation.ErrInvalidState))
		}
		protected := old
		protected.Capture.Scopes = append(strict, previous...)
		restore = func(rollback context.Context) error {
			return withCaptureLifecycle(rollback, paths, func() error { return writeNetworkRecovery(paths, old) })
		}
		return writeNetworkRecovery(paths, protected)
	})
	return restore, err
}

func sameEmergencyProfile(left, right capture.EmergencyPolicy) bool {
	return left.AllowWAN == right.AllowWAN && slices.Equal(left.SourceCIDRs, right.SourceCIDRs) && slices.Equal(left.SourceMACs, right.SourceMACs)
}
