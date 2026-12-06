package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// A stable selector layout allows changes to the controller's local paths
// without replacing Xray or changing the capture and DNS policy for clients.
func graphDerivedSettingsOnly(previous, next settings.Config) bool {
	sameSources := slices.Equal(graphSourceIDs(previous), graphSourceIDs(next))
	packagePathChanged := graphPackagePathChanged(previous.Base, next.Base)
	if sameSources && !packagePathChanged && reflect.DeepEqual(previous.Cascades, next.Cascades) && reflect.DeepEqual(previous.SystemVPNs, next.SystemVPNs) && reflect.DeepEqual(previous.Policies, next.Policies) {
		return false
	}
	if !sameSources {
		previous.Subscriptions, previous.SubscriptionURL = next.Subscriptions, next.SubscriptionURL
		previous.ProviderID = next.ProviderID
	}
	previous.Cascades, previous.Policies = next.Cascades, next.Policies
	previous.SystemVPNs = next.SystemVPNs
	if packagePathChanged {
		previous.Base.PackagePolicy = next.Base.PackagePolicy
	}
	return reflect.DeepEqual(previous, next)
}

func graphPackagePathChanged(previous, next xray.BaseConfig) bool {
	if previous.PackagePolicy == next.PackagePolicy || !strings.HasPrefix(previous.PackagePolicy, "path:") || !strings.HasPrefix(next.PackagePolicy, "path:") {
		return false
	}
	before, ready := previous.PackageGraphRoute()
	after, nextReady := next.PackageGraphRoute()
	return ready && nextReady && before == after
}

func graphTargetsFromState(manifest generation.StateManifest) (*connectioncatalog.DerivedTargets, error) {
	var config settings.Config
	if json.Unmarshal(manifest.Applied, &config) != nil {
		return nil, generation.ErrInvalidState
	}
	return deriveGraphPolicyPools(config), nil
}

// A settings transaction may rebuild a catalog containing many unconfirmed
// endpoints. Probe only selections changed on an active route. The background
// health worker checks all other pools after the settings are acknowledged.
func activeGraphPoolAliases(manifest generation.StateManifest) map[string]bool {
	active := make(map[string]bool, len(manifest.Routes))
	for _, route := range manifest.Routes {
		active[manifest.Bindings[route.Target]] = true
		active[manifest.Bindings[route.FallbackTarget]] = true
	}
	return active
}

func graphSettingsProbePools(manifest generation.StateManifest, last, next settings.Config) (map[string]bool, map[string]bool) {
	active := activeGraphPoolAliases(manifest)
	previous := make(map[string]settings.Policy, len(last.Policies))
	for _, policy := range last.Policies {
		previous[policy.ID] = policy
	}
	changedPaths := changedGraphSettingsPaths(last, next)
	focus, required := map[string]bool{}, map[string]bool{}
	for _, policy := range next.Policies {
		alias := graphPolicyPool(policy.ID)
		old := previous[policy.ID]
		if !active[alias] {
			continue
		}
		if policy.ConnectionTarget != "" && (policy.ConnectionTarget != old.ConnectionTarget || changedPaths[policy.ConnectionTarget]) {
			required[alias] = true
		}
		if policy.ConnectionTarget == old.ConnectionTarget && policy.BackupConnection == old.BackupConnection &&
			slices.Equal(policy.BackupSelectionOrder, old.BackupSelectionOrder) &&
			policy.BackupMode == old.BackupMode && reflect.DeepEqual(policy.BackupNodeFilter, old.BackupNodeFilter) &&
			policy.Mode == old.Mode && slices.Equal(policy.SelectionOrder, old.SelectionOrder) &&
			reflect.DeepEqual(policy.NodeFilter, old.NodeFilter) &&
			!changedPaths[policy.ConnectionTarget] && !changedPaths[policy.BackupConnection] {
			continue
		}
		focus[alias] = true
		if policy.BackupConnection != "" {
			focus[alias+":primary"], focus[alias+":backup"] = true, true
		}
	}
	return focus, required
}

func changedGraphSettingsPaths(last, next settings.Config) map[string]bool {
	oldCascades := make(map[string]settings.Cascade, len(last.Cascades))
	oldVPNs := make(map[string]settings.SystemVPN, len(last.SystemVPNs))
	for _, cascade := range last.Cascades {
		oldCascades[cascade.ID] = cascade
	}
	for _, vpn := range last.SystemVPNs {
		oldVPNs[vpn.ID] = vpn
	}
	changed := make(map[string]bool, len(next.Cascades)+len(next.SystemVPNs))
	for _, tunnel := range next.SystemVPNs {
		old := oldVPNs[tunnel.ID]
		changed[tunnel.ID] = tunnel.Network != old.Network || !slices.Equal(tunnel.DNS, old.DNS)
	}
	for _, cascade := range next.Cascades {
		old := oldCascades[cascade.ID]
		changed[cascade.ID] = cascade.Transit != old.Transit || cascade.Exit != old.Exit ||
			cascade.TransitMode != old.TransitMode || !slices.Equal(cascade.TransitOrder, old.TransitOrder)
	}
	for range next.Cascades {
		for _, cascade := range next.Cascades {
			changed[cascade.ID] = changed[cascade.ID] || changed[cascade.Transit]
		}
	}
	return changed
}

func (s *supervisedCore) applyGraphDerivedSettings(ctx context.Context, service *refresh.Service, next settings.Config, epoch uint64, current func() bool, probe graphMemberProbe) (generation.StateHead, error) {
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
	var last settings.Config
	if json.Unmarshal(manifest.Applied, &last) != nil {
		return empty, generation.ErrInvalidState
	}
	focus, required := graphSettingsProbePools(manifest, last, next)
	body, err := json.Marshal(next)
	if err != nil {
		return empty, err
	}
	var resolved json.RawMessage
	if graphPackagePathChanged(last.Base, next.Base) {
		var base xray.BaseConfig
		if json.Unmarshal(manifest.Resolved, &base) != nil {
			return empty, generation.ErrInvalidState
		}
		base.PackagePolicy = next.Base.PackagePolicy
		resolved, err = json.Marshal(base)
		if err != nil {
			return empty, err
		}
	}
	scope, err := s.pathScope()
	if err != nil {
		return empty, err
	}
	candidate, err := service.Store.PrepareDerivedGraph(ctx, previous, body, resolved, configuredProviderIDs(next.Subscriptions), xray.AdmitOwnOutbound, deriveGraphPolicyPools(next),
		func(ctx context.Context, graph *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings, choices map[string]string) error {
			if len(focus) == 0 {
				return nil
			}
			probes, stop := context.WithTimeout(ctx, 15*time.Second)
			defer stop()
			cursor := graphProbeCursor{firstReady: true, policyPools: configuredGraphHealthPools(next), onlyAliases: focus}
			if err := initializeGraphChoices(probes, scope, next.Base.DNSPolicyBasePort, next.Base.ProbeBudget, graph, bindings, choices, probe, &cursor); err != nil {
				if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || scope.Err() != nil {
					return fmt.Errorf("check candidate connections: %w", err)
				}
			}
			if len(required) == 0 {
				return nil
			}
			_, resolved, err := graph.ResolveBindings(bindings, choices)
			if err != nil {
				return err
			}
			for alias := range required {
				if resolved[alias] == "" {
					return fmt.Errorf("%w: the selected connection did not pass its HTTPS check", ErrRouteApplyRejected)
				}
			}
			return nil
		}, validateGraphNetworkState)
	if err != nil {
		return empty, &routeApplyPreviousVerified{err: fmt.Errorf("prepare changed route connections: %w", err)}
	}
	defer candidate.Close()
	nextHead, err := service.CommitGraph(ctx, head, previous, candidate, func(ctx context.Context, state *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		return s.stageGraphRuntime(ctx, previous, state, epoch, nil, func() bool { return current() && scope.Err() == nil })
	})
	if errors.Is(err, refresh.ErrGraphActivationRejected) {
		err = &routeApplyPreviousVerified{err: err}
	}
	return nextHead, err
}
