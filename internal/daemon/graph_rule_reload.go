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

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func graphRoutingRequiresRestart(previous, next settings.Config) bool {
	return !graphRoutingSettingsEqual(next, previous) && !graphDerivedSettingsOnly(previous, next) &&
		!graphResolverSettingsOnly(previous, next) && !graphRulesOnly(previous, next)
}

func graphRulesOnly(previous, next settings.Config) bool {
	if reflect.DeepEqual(previous, next) || len(previous.Policies) != len(next.Policies) ||
		len(previous.Base.Policies) != len(next.Base.Policies) {
		return false
	}
	previous.Policies = slices.Clone(previous.Policies)
	previous.Base.Policies = slices.Clone(previous.Base.Policies)
	previous.RuleGroups = next.RuleGroups
	previous.RuleFeeds = next.RuleFeeds
	for i := range previous.Policies {
		previous.Policies[i].RuleRefs = next.Policies[i].RuleRefs
		previous.Policies[i].WANFallback = next.Policies[i].WANFallback
	}
	for i := range previous.Base.Policies {
		before, after := previous.Base.Policies[i], next.Base.Policies[i]
		outage, err := before.ProxyOutageBehavior()
		if err != nil {
			return false
		}
		priorExits := make(map[string]xray.RouteRule)
		for _, rule := range before.RulesWithDefaultPool() {
			if rule.Action == "proxy" {
				priorExits[rule.ID] = rule
			}
		}
		for _, rule := range after.RulesWithDefaultPool() {
			if old, exists := priorExits[rule.ID]; exists && rule.Action == "proxy" &&
				(old.PoolID != rule.PoolID || old.FallbackToList != rule.FallbackToList ||
					graphRuleOutage(outage, old) != graphRuleOutage(outage, rule)) {
				return false
			}
		}
		previous.Base.Policies[i].Rules = next.Base.Policies[i].Rules
		previous.Base.Policies[i].PoolWAN = next.Base.Policies[i].PoolWAN
	}
	previous.Base.GraphRoutes = next.Base.GraphRoutes
	return reflect.DeepEqual(previous, next)
}

type graphRuleReload struct {
	layout   *xray.GraphLayout
	before   func() error
	commit   func() error
	rollback func() error
}

func (p *graphRuleReload) CoreExited() <-chan struct{} { return p.layout.CoreExited() }
func (p *graphRuleReload) BeforePublish() error        { return p.before() }
func (p *graphRuleReload) Commit() error               { return p.commit() }
func (p *graphRuleReload) Rollback() error             { return p.rollback() }

func (s *supervisedCore) applyGraphRuleEdit(ctx context.Context, service *refresh.Service, manager *xray.Manager,
	paths Paths, next settings.Config, epoch uint64, updateDNS func([]dnsproxy.Policy) error,
	publish func(settings.Config, xray.BaseConfig),
) (generation.StateHead, error) {
	var empty generation.StateHead
	head, previous, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return empty, err
	}
	defer previous.Close()
	old, err := previous.Manifest()
	var last settings.Config
	var before xray.BaseConfig
	if err != nil || json.Unmarshal(old.Applied, &last) != nil || json.Unmarshal(old.Resolved, &before) != nil ||
		!graphRulesOnly(last, next) {
		return empty, generation.ErrInvalidState
	}
	next.Base.GraphRoutes = nil
	after, err := runtimeRoutingBase(next, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"), false)
	if err != nil {
		return empty, err
	}
	targets, err := bindGraphPolicyPools(after, old.Bindings)
	if err != nil {
		return empty, err
	}
	layout, routes, err := graphRouteLayout(after, targets)
	if err != nil {
		return empty, err
	}
	next.Base.GraphRoutes, after.GraphRoutes = layout, layout
	prior := make(map[xray.GraphRouteKey]generation.StateRoute, len(old.Routes))
	for _, route := range old.Routes {
		prior[xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}] = route
	}
	added := make(map[xray.GraphRouteKey]bool)
	var addedDNS, removedDNS, retired []string
	for _, route := range routes {
		key := xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}
		if oldRoute, exists := prior[key]; exists {
			if oldRoute != route {
				return empty, &routeApplyPreviousVerified{err: errors.Join(ErrRouteApplyRejected, errors.New("the edit also changes an active rule exit"))}
			}
			delete(prior, key)
			continue
		}
		added[key] = true
		addedDNS = append(addedDNS, key.Selector(connectiongraph.TCPFlow))
	}
	for key := range prior {
		removedDNS = append(removedDNS, key.Selector(connectiongraph.TCPFlow))
		for _, flow := range []connectiongraph.FlowClass{connectiongraph.TCPFlow, connectiongraph.UDPFlow, connectiongraph.UDP443Flow} {
			retired = append(retired, key.Selector(flow))
		}
	}
	slices.Sort(retired)
	manifest, err := graphNetworkManifest(next, after, routes, old.PoolChoices, old.Assets)
	if err != nil {
		return empty, err
	}
	manifest.Bindings, manifest.Connections, manifest.Previous = old.Bindings, old.Connections, head.StateID()
	candidate, err := service.Store.PrepareState(ctx, manifest, validateGraphNetworkState)
	if err != nil {
		return empty, err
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
		if err := verifyExpectedRouteApply(ctx); err != nil {
			return nil, err
		}
		scope, _, err := s.captureGraphCore()
		if err != nil {
			return nil, err
		}
		s.mu.RLock()
		identity := s.routeCore
		s.mu.RUnlock()
		if identity.Incarnation != scope.ID {
			return nil, errCoreRecovering
		}
		publishDNS := s.routes.LayoutPublisher(identity, addedDNS, removedDNS)
		runtimePath := filepath.Join(paths.RunRoot, "xray.json")
		oldBody, err := os.ReadFile(runtimePath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		local := xray.NewManager(manager.Binary, manager.Server, manager.TempDir)
		local.CoreScope = func() (*xray.CoreScope, error) { return scope, scope.Err() }
		staged, err := local.BeginGraphRuleLayout(ctx, before, after)
		if staged == nil {
			return nil, err
		}
		var newPaths, oldPaths *xray.OwnedRouteBatch
		dnsChanged, runtimeChanged := false, false
		publication := &graphRuleReload{layout: staged}
		publication.rollback = func() error {
			recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*xray.RoutingTimeout(before)+15*time.Second)
			defer cancel()
			if oldPaths != nil && scope.Err() == nil {
				if err := oldPaths.Rollback(); err != nil {
					return err
				}
			}
			if err := staged.Rollback(recover, newPaths); err != nil {
				return err
			}
			if dnsChanged {
				if err := updateDNS(dnsPoliciesFromBase(before)); err != nil {
					return err
				}
			}
			if runtimeChanged {
				return replaceRuntimeValue(runtimePath, oldBody)
			}
			return nil
		}
		if err != nil {
			return publication, err
		}
		if len(added) != 0 {
			newPaths, err = refresh.StageAddedGraphRoutes(ctx, scope, candidate, epoch, after.DefaultPolicy, added)
			if err != nil {
				return publication, err
			}
		}
		publication.before = func() error {
			if err := verifyExpectedRouteApply(ctx); err != nil {
				return err
			}
			if err := staged.Activate(ctx, newPaths); err != nil {
				return err
			}
			if len(retired) != 0 {
				oldPaths, err = scope.BeginOwnedRouteBatch(ctx, func(stage func(xray.OwnedRouteChoice) error) error {
					for _, tag := range retired {
						if err := stage(xray.OwnedRouteChoice{Selector: tag, StaticTag: "block"}); err != nil {
							return err
						}
					}
					return nil
				})
				if err != nil {
					return err
				}
			}
			if updateDNS != nil {
				dnsChanged = true
				if err := updateDNS(dnsPoliciesFromBase(after)); err != nil {
					return err
				}
			}
			if err := replaceRuntimeValue(runtimePath, body); err != nil {
				return routeApplyRuntimeWriteError{err: err}
			}
			runtimeChanged = true
			return verifyExpectedRouteApply(ctx)
		}
		publication.commit = func() error {
			for _, batch := range []*xray.OwnedRouteBatch{newPaths, oldPaths} {
				if batch != nil {
					if err := batch.Commit(); err != nil {
						return err
					}
				}
			}
			if err := staged.Commit(); err != nil {
				return err
			}
			if newPaths == nil {
				publishDNS(nil)
			} else {
				publishDNS(newPaths.CommittedTags())
			}
			recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if err := withCaptureLifecycle(recover, paths, func() error { return saveAppliedNetwork(paths, next, after) }); err != nil {
				return err
			}
			publish(next, after)
			return nil
		}
		return publication, nil
	})
	if errors.Is(err, refresh.ErrGraphActivationRejected) {
		err = &routeApplyPreviousVerified{err: err}
	}
	return result, err
}
