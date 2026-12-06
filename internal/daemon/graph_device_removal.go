package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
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

func retainGraphPolicySlots(previous, next settings.Config) settings.Config {
	base, ok := next.Base.RetainPolicySlots(previous.Base)
	if ok {
		next.Base = base
		next.Capture.SourceScopes = base.SourceProfileScopes()
		next.Capture.RetiredPorts = slices.Clone(previous.Capture.RetiredPorts)
		for _, oldScope := range previous.Capture.SourceScopes {
			if !slices.ContainsFunc(next.Capture.SourceScopes, func(scope capture.SourceScope) bool { return scope.DNSPort == oldScope.DNSPort }) {
				next.Capture.RetiredPorts = append(next.Capture.RetiredPorts, capture.ProfilePorts{TrafficPort: oldScope.TrafficPort, DNSPort: oldScope.DNSPort})
			}
		}
	}
	return next
}

// Only deleting device policies and their unused egress pools is a supported
// topology change. The common route and every surviving rule stay identical.
func graphDeviceRemoval(previous, next settings.Config) (settings.Config, map[string]bool) {
	if !previous.Enabled || !previous.RouteEnabled || len(previous.Base.GraphRoutes) == 0 ||
		len(next.Base.Policies) >= len(previous.Base.Policies) || !reflect.DeepEqual(previous.Subscriptions, next.Subscriptions) ||
		previous.SubscriptionURL != next.SubscriptionURL {
		return next, nil
	}
	if _, ok := next.Base.CommonPolicy(); !ok {
		return next, nil
	}
	active := make(map[string]bool, len(next.Base.Policies))
	for _, p := range next.Base.Policies {
		active[p.ID] = true
	}
	removed := make(map[string]bool)
	devices := 0
	for _, policy := range previous.Base.Policies {
		if active[policy.ID] {
			continue
		}
		if policy.PackageOnly || !policy.Scoped() && !policy.EgressPool {
			return next, nil
		}
		if policy.Scoped() {
			devices++
		}
		removed[policy.ID] = true
	}
	next = retainGraphPolicySlots(previous, next)
	next.Base.GraphRoutes = slices.DeleteFunc(slices.Clone(previous.Base.GraphRoutes), func(key xray.GraphRouteKey) bool { return removed[key.Policy] })
	projected := previous
	projected.Base = deviceRemovalBase(previous.Base, next.Base, removed)
	projected.Policies = slices.DeleteFunc(slices.Clone(previous.Policies), func(p settings.Policy) bool { return removed[p.ID] })
	projected.Capture.SourceScopes, projected.Capture.RetiredPorts = next.Capture.SourceScopes, next.Capture.RetiredPorts
	if devices == 0 || !graphRoutingSettingsEqual(projected, next) || next.Base.Validate() != nil {
		return next, nil
	}
	return next, removed
}

func deviceRemovalBase(previous, next xray.BaseConfig, removed map[string]bool) xray.BaseConfig {
	previous.Policies = slices.DeleteFunc(slices.Clone(previous.Policies), func(p xray.BasePolicy) bool { return removed[p.ID] })
	previous.PolicySlots, previous.GraphRoutes = next.PolicySlots, next.GraphRoutes
	previous.ForceScopedProfiles = next.ForceScopedProfiles
	return previous
}

// Between the two durable publications a process may still use the old
// emergency snapshot. It must never grant WAN to a newly strict client.
func oldEmergencyProtectsRemoval(previous, next settings.Config, removed map[string]bool) bool {
	old, err := EmergencyPolicies(previous)
	if err != nil {
		return false
	}
	current, err := EmergencyPolicies(next)
	if err != nil {
		return false
	}
	index := 0
	for _, policy := range previous.Base.Policies {
		if !policy.Scoped() || policy.EgressPool {
			continue
		}
		allowWAN := old[index].AllowWAN
		index++
		if !removed[policy.ID] || !allowWAN {
			continue
		}
		for _, scope := range current {
			if scope.AllowWAN {
				continue
			}
			if len(scope.SourceCIDRs) == 0 || len(policy.SourceMACs)+len(scope.SourceMACs) != 0 {
				return false
			}
			for _, a := range scope.SourceCIDRs {
				first, err := netip.ParsePrefix(a)
				if err != nil {
					return false
				}
				for _, b := range policy.SourceCIDRs {
					second, err := netip.ParsePrefix(b)
					if err != nil || first.Overlaps(second) {
						return false
					}
				}
			}
		}
	}
	return true
}

func (s *supervisedCore) applyGraphDeviceRemoval(ctx context.Context, service *refresh.Service, manager *xray.Manager,
	paths Paths, desired settings.Config, dns graphProfileDNS, publish func(xray.BaseConfig), fatal func(error),
) (resultHead generation.StateHead, applyErr error) {
	start := time.Now()
	phase := "read acknowledged graph"
	phaseStarted := start
	var timing []string
	markPhase := func(name string) {
		now := time.Now()
		timing = append(timing, phase+" "+now.Sub(phaseStarted).Round(time.Millisecond).String())
		phase, phaseStarted = name, now
	}
	started := false
	var restored atomic.Bool
	defer func() {
		timing = append(timing, phase+" "+time.Since(phaseStarted).Round(time.Millisecond).String())
		log.Printf("resproxy: device route apply timing (%s)", strings.Join(timing, ", "))
		if applyErr != nil {
			log.Printf("resproxy: device route apply stopped during %s after %s (phase %s, cause: %s)",
				phase, time.Since(start).Round(time.Millisecond), time.Since(phaseStarted).Round(time.Millisecond),
				deviceRouteApplyFailureCause(applyErr))
		}
		if applyErr != nil && resultHead.StateID() == "" && (!started || restored.Load()) {
			applyErr = &routeApplyPreviousVerified{err: applyErr}
		}
	}()
	var empty generation.StateHead
	head, previous, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return empty, fmt.Errorf("read applied routing graph: %w", err)
	}
	defer previous.Close()
	manifest, err := previous.Manifest()
	if err != nil {
		return empty, err
	}
	var applied settings.Config
	var before xray.BaseConfig
	if json.Unmarshal(manifest.Applied, &applied) != nil || json.Unmarshal(manifest.Resolved, &before) != nil {
		return empty, generation.ErrInvalidState
	}
	next, removed := graphDeviceRemoval(applied, desired)
	if len(removed) == 0 {
		// The acknowledged graph has round-tripped through the manifest.
		// An optional empty UCI list can be nil in that representation.
		normalized, err := normalizeAppliedRouteSettings(desired)
		if err != nil {
			return empty, fmt.Errorf("normalize device removal settings: %w", generation.ErrInvalidState)
		}
		next, removed = graphDeviceRemoval(applied, normalized)
		if len(removed) == 0 {
			return empty, fmt.Errorf("device removal differs from the acknowledged profile layout: %w", generation.ErrInvalidState)
		}
	}
	captureChanged := !reflect.DeepEqual(applied.Capture.SourceScopes, next.Capture.SourceScopes)
	if StartupFailed(paths) || ProtectionActive(paths) || CrashFallbackActive(paths) {
		return empty, errCoreRecovering
	}
	after := deviceRemovalBase(before, next.Base, removed)
	routingBody, err := xray.RenderBase(after)
	if err != nil {
		return empty, err
	}
	markPhase("prepare replacement graph")
	wantRoutes := slices.DeleteFunc(slices.Clone(manifest.Routes), func(r generation.StateRoute) bool { return removed[r.Policy] })
	retirable := map[string]bool{inactiveGraphMember: true}
	dormant, err := dormantGraphPolicyPools(previous.Connections(), manifest.Bindings, configuredGraphPolicyPools(applied.Policies))
	if err != nil {
		return empty, err
	}
	for logical := range dormant {
		retirable[manifest.Bindings[logical]] = true
	}
	for id := range removed {
		pool := graphPolicyPool(id)
		retirable[pool], retirable[pool+":primary"], retirable[pool+":backup"] = true, true, true
	}
	admissions := 0
	admit := func(ctx context.Context, definition json.RawMessage) (connectiongraph.Transport, error) {
		admissions++
		return xray.AdmitOwnOutbound(ctx, definition)
	}
	candidate, err := service.Store.PrepareRetiredDerivedGraph(ctx, previous, configuredProviderIDs(next.Subscriptions), retirable, admit, deriveGraphPolicyPools(next),
		func(bindings connectioncatalog.Bindings, choices map[string]string) (generation.StateManifest, error) {
			targets, err := bindGraphPolicyPools(after, bindings)
			if err != nil {
				return generation.StateManifest{}, err
			}
			_, routes, err := graphRouteLayout(after, targets)
			if err != nil || !reflect.DeepEqual(wantRoutes, routes) {
				return generation.StateManifest{}, errors.Join(err, generation.ErrInvalidState)
			}
			for pool, member := range choices {
				if manifest.PoolChoices[pool] != member && (member != "" || !retirable[bindings[pool]]) {
					return generation.StateManifest{}, generation.ErrInvalidState
				}
			}
			return graphNetworkManifest(next, after, routes, choices, manifest.Assets)
		}, validateGraphNetworkState)
	if err != nil {
		return empty, fmt.Errorf("prepare routing graph after device removal: %w", err)
	}
	log.Printf("resproxy: device route graph prepared in %s (outbound admissions: %d, reused catalog: %t)",
		time.Since(phaseStarted).Round(time.Millisecond), admissions, candidate.Connections().Ref() == manifest.Connections)
	defer candidate.Close()
	markPhase("admit graph publication")
	appliedHead, err := service.CommitGraphInteractive(ctx, head, previous, candidate, func(ctx context.Context, _ *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		if err := verifyExpectedRouteApply(ctx); err != nil {
			return nil, err
		}
		runtimePath := filepath.Join(paths.RunRoot, "xray.json")
		oldRuntimeBody, readErr := os.ReadFile(runtimePath)
		runtimeExisted := readErr == nil
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
		s.mu.RLock()
		core, admission, identity, ready := s.current, s.generation, s.routeCore, s.ready && !s.closed
		s.mu.RUnlock()
		if !ready || core == nil || core.lifetime == nil {
			return nil, errCoreRecovering
		}
		scope, err := core.pathScope(admission)
		if err != nil {
			return nil, err
		}
		local := &xray.Manager{Binary: manager.Binary, Server: manager.Server, TempDir: manager.TempDir, Run: scope.Command,
			CoreScope: func() (*xray.CoreScope, error) { return scope, scope.Err() }}
		oldDNS := dnsPoliciesFromBase(before)
		fencedDNS := dnsproxy.SuspendPolicySources(oldDNS, removed)
		var removedDNS []string
		var retiredTags []string
		for _, route := range before.GraphRoutes {
			if removed[route.Policy] {
				removedDNS = append(removedDNS, route.Selector(connectiongraph.TCPFlow))
				for _, flow := range []connectiongraph.FlowClass{connectiongraph.TCPFlow, connectiongraph.UDPFlow, connectiongraph.UDP443Flow} {
					retiredTags = append(retiredTags, route.Selector(flow))
				}
			}
		}
		publishDNS := s.routes.LayoutPublisher(identity, nil, removedDNS)
		var retiredPaths *xray.OwnedRouteBatch
		updateDNS := dns.policies
		dnsStaged, dnsFinal, routesStaged, captureStaged, fileStaged := false, false, false, false, false
		var restoreRecovery func() error
		started = true
		publication := &deviceRemovalPublication{scope: scope, exit: core.lifetime.Done(), ctx: ctx, commit: func() error {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if err := withCaptureLifecycle(recovery, paths, func() error { return saveAppliedNetwork(paths, next, after) }); err != nil {
				return err
			}
			if retiredPaths != nil {
				if err := retiredPaths.Commit(); err != nil {
					return err
				}
			}
			publishDNS(nil)
			if dns.retire != nil {
				dns.retire(dnsProxyPortsFromBase(after), after.SourceProfileDNSPorts())
			}
			if err := local.RetireProfileHandlers(recovery, before, after); err != nil {
				return err
			}
			publish(after)
			return nil
		}, rollback: func() error {
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), xray.RoutingTimeout(before)+15*time.Second)
			defer cancel()
			if retiredPaths != nil && scope.Err() == nil {
				if err := retiredPaths.Rollback(); err != nil {
					fatal(err)
					return err
				}
			}
			if dnsFinal {
				if err := updateDNS(fencedDNS); err != nil {
					fatal(err)
					return err
				}
				dnsFinal = false
			}
			if captureStaged {
				if err := RestoreFirewall(rollback, applied, paths); err != nil {
					fatal(err)
					return err
				}
				captureStaged = false
			}
			if routesStaged {
				if err := local.PublishRoutingRemoval(rollback, before, after, false); err != nil {
					fatal(err)
					return err
				}
				routesStaged = false
			}
			if dnsStaged {
				if err := updateDNS(oldDNS); err != nil {
					fatal(err)
					return err
				}
				dnsStaged = false
			}
			if fileStaged {
				var err error
				if runtimeExisted {
					_, err = writeSyncedMarker(runtimePath, oldRuntimeBody, syncMarkerDirectory)
				} else if err = os.Remove(runtimePath); errors.Is(err, os.ErrNotExist) {
					err = nil
				}
				if err != nil {
					fatal(err)
					return err
				}
				fileStaged = false
			}
			if restoreRecovery != nil {
				if err := withCaptureLifecycle(rollback, paths, restoreRecovery); err != nil {
					fatal(err)
					return err
				}
				restoreRecovery = nil
			}
			restored.Store(true)
			return nil
		}}
		// Prove that the restart input can be replaced before touching live
		// traffic. The graph head still authorizes the old configuration, and
		// this publication owns restoring its previous file on rollback.
		markPhase("write updated Xray configuration")
		fileStaged, err = writeSyncedMarker(runtimePath, routingBody, syncMarkerDirectory)
		if err != nil {
			return publication, fmt.Errorf("write updated Xray configuration: %w", routeApplyRuntimeWriteError{err})
		}
		markPhase("protect recovery capture and suspend DNS")
		if !oldEmergencyProtectsRemoval(applied, next, removed) {
			err = withCaptureLifecycle(ctx, paths, func() error {
				old, readErr := readNetworkRecovery(paths)
				if readErr != nil {
					return readErr
				}
				protected := old
				protected.Capture.Scopes, readErr = EmergencyPolicies(applied)
				if readErr != nil || !reflect.DeepEqual(protected.Capture.Scopes, old.Capture.Scopes) {
					return errors.Join(readErr, generation.ErrInvalidState)
				}
				index := 0
				for _, p := range applied.Base.Policies {
					if p.Scoped() && !p.EgressPool {
						if removed[p.ID] {
							protected.Capture.Scopes[index].AllowWAN = false
						}
						index++
					}
				}
				restoreRecovery = func() error { return writeNetworkRecovery(paths, old) }
				return writeNetworkRecovery(paths, protected)
			})
			if err != nil {
				return publication, err
			}
		}
		if updateDNS != nil {
			if err := updateDNS(fencedDNS); err != nil {
				return publication, fmt.Errorf("suspend DNS for removed devices: %w", err)
			}
			dnsStaged = true
		}
		markPhase("switch Xray routes")
		if err := verifyExpectedRouteApply(ctx); err != nil {
			return publication, err
		}
		routesStaged = true
		if err := local.PublishRoutingRemoval(ctx, before, after, true); err != nil {
			return publication, fmt.Errorf("update Xray routes after device removal: %w", err)
		}
		if captureChanged {
			captureStaged = true
			markPhase("update traffic capture")
			if err := RestoreFirewall(ctx, next, paths); err != nil {
				return publication, fmt.Errorf("update traffic capture after device removal: %w", err)
			}
		}
		if dnsStaged {
			markPhase("publish DNS policies")
			if err := updateDNS(dnsPoliciesFromBase(after)); err != nil {
				return publication, fmt.Errorf("publish DNS policies after device removal: %w", err)
			}
			dnsFinal = true
		}
		if len(retiredTags) > 0 {
			retiredPaths, err = scope.BeginOwnedRouteBatch(ctx, func(stage func(xray.OwnedRouteChoice) error) error {
				for _, tag := range retiredTags {
					if err := stage(xray.OwnedRouteChoice{Selector: tag, StaticTag: "block"}); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return publication, err
			}
		}
		markPhase("commit acknowledged graph")
		return publication, nil
	})
	if err != nil {
		return appliedHead, fmt.Errorf("apply device removal: %w", err)
	}
	return appliedHead, nil
}

func deviceRouteApplyFailureCause(err error) string {
	switch {
	case errors.Is(err, generation.ErrStateBusy):
		return "graph store busy"
	case errors.Is(err, generation.ErrStateConflict):
		return "graph changed"
	case errors.Is(err, refresh.ErrRetirementDeliveryPending):
		return "previous graph cleanup pending"
	case errors.Is(err, ErrRouteApplySuperseded):
		return "committed settings changed"
	case errors.Is(err, errCoreRecovering):
		return "core recovering"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case definitiveRouteWriteFailure(err):
		return "runtime configuration write failed"
	default:
		return "operation failed"
	}
}

type deviceRemovalPublication struct {
	scope    *xray.CoreScope
	exit     <-chan struct{}
	ctx      context.Context
	commit   func() error
	rollback func() error
}

func (p *deviceRemovalPublication) BeforePublish() error {
	if err := p.scope.Err(); err != nil {
		return err
	}
	return verifyExpectedRouteApply(p.ctx)
}
func (p *deviceRemovalPublication) Commit() error               { return p.commit() }
func (p *deviceRemovalPublication) Rollback() error             { return p.rollback() }
func (p *deviceRemovalPublication) CoreExited() <-chan struct{} { return p.exit }
