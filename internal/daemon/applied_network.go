package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func configurationRecoveryPath(paths Paths) string {
	return filepath.Join(paths.RunRoot, "configuration-recovery.json")
}
func ConfigurationRecovered(paths Paths) bool {
	_, err := os.Stat(configurationRecoveryPath(paths))
	return err == nil
}

// A recovery run serves the durable catalog without downloading subscriptions.
// Source IDs remain intact so recovery cannot prune that catalog accidentally.
func saveAppliedNetwork(paths Paths, config settings.Config, resolved ...xray.BaseConfig) error {
	if !config.Enabled || !config.RouteEnabled {
		return nil
	}
	body, err := EncodeCaptureRestore(config)
	if err != nil {
		return err
	}
	input, err := DecodeCaptureRestore(bytes.NewReader(body))
	if err != nil {
		return err
	}
	base := config.Base
	if len(resolved) > 0 {
		base = resolved[0]
	} else if previous, err := readNetworkRecovery(paths); err == nil && previous.Applied != nil && previous.Resolved != nil &&
		(reflect.DeepEqual(previous.Applied.Base, config.Base) || reflect.DeepEqual(*previous.Resolved, config.Base)) {
		base = *previous.Resolved
		config.Base = previous.Applied.Base
	}
	if err := base.Validate(); err != nil {
		return err
	}
	if !sameRecoveredRoutingIntent(config.Base, base) {
		return errors.New("resolved routes differ from the applied configuration")
	}
	config.Capture.Automatic = input.Policy.Automatic
	config = withoutSubscriptionUpdates(config)
	return writeNetworkRecovery(paths, networkRecovery{Version: 1, Capture: input, Applied: &config, Resolved: &base})
}

func withoutSubscriptionUpdates(config settings.Config) settings.Config {
	config.SubscriptionURL = ""
	config.RuleFeeds = nil
	config.Subscriptions = append([]settings.Subscription(nil), config.Subscriptions...)
	for i := range config.Subscriptions {
		config.Subscriptions[i].URL = ""
		config.Subscriptions[i].InputRef = ""
		config.Subscriptions[i].UpdateMode = "manual"
	}
	return config
}

func readAppliedNetwork(paths Paths) (settings.Config, error) {
	state, err := readNetworkRecovery(paths)
	if err != nil {
		return settings.Config{}, err
	}
	if state.Applied == nil {
		return settings.Config{}, errors.New("no confirmed network configuration")
	}
	config := *state.Applied
	if !config.Enabled || !config.RouteEnabled {
		return config, errors.New("invalid applied network state")
	}
	if err := config.Base.Validate(); err != nil {
		return config, err
	}
	if config.SubscriptionURL != "" {
		return config, errors.New("recovery must use the durable catalog")
	}
	for _, source := range config.Subscriptions {
		if source.URL != "" || source.InputRef != "" || source.UpdateMode != "manual" {
			return config, errors.New("recovery must not download subscriptions")
		}
	}
	input, err := EncodeCaptureRestore(config)
	if err != nil {
		return config, err
	}
	expected, err := json.Marshal(state.Capture)
	if err != nil || !bytes.Equal(input, expected) {
		return config, errors.New("applied network and capture generations differ")
	}
	if state.Resolved == nil {
		return config, errors.New("resolved recovery routing unavailable")
	}
	if !sameRecoveredRoutingIntent(config.Base, *state.Resolved) {
		return config, errors.New("resolved routes differ from the applied configuration")
	}
	config.Base = *state.Resolved
	if err := config.Base.Validate(); err != nil {
		return config, err
	}
	resolvedCapture, err := EncodeCaptureRestore(config)
	if err != nil || !bytes.Equal(resolvedCapture, expected) {
		return config, errors.New("resolved recovery policy differs from capture")
	}
	return config, nil
}

// The graph head includes its acknowledged network configuration. A graph
// can become durable before the separate capture recovery file is updated.
func readResumeNetwork(ctx context.Context, paths Paths) (settings.Config, error) {
	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}
	head, state, err := store.CurrentState(ctx, validateGraphNetworkState)
	if errors.Is(err, os.ErrNotExist) && head.StateID() == "" {
		return readAppliedNetwork(paths)
	}
	var config settings.Config
	if err != nil {
		return config, err
	}
	defer state.Close()
	m, err := state.Manifest()
	if err != nil {
		return config, err
	}
	var resolved xray.BaseConfig
	if json.Unmarshal(m.Applied, &config) != nil || json.Unmarshal(m.Resolved, &resolved) != nil || m.Nodes != nil || !completeGraphRoutes(resolved) {
		return settings.Config{}, generation.ErrInvalidState
	}
	input, err := DecodeCaptureRestore(bytes.NewReader(m.Capture))
	if err != nil {
		return settings.Config{}, err
	}
	config.Base = resolved
	config.Capture.Automatic = input.Policy.Automatic
	return withoutSubscriptionUpdates(config), nil
}

// Only the selected rule databases may expand a saved rule. A recovery
// snapshot with the same kernel scopes can still carry a different rule order,
// egress pool or forwarding permission and must fail validation.
func sameRecoveredRoutingIntent(applied, resolved xray.BaseConfig) bool {
	if len(applied.Policies) != len(resolved.Policies) {
		return false
	}
	catalog, err := resolved.ServiceNetworkProof.CatalogWithSources(resolved.ServiceNetworkSources)
	if err != nil {
		return false
	}
	if applied.ServiceNetworkProof != nil && !reflect.DeepEqual(applied.ServiceNetworkProof, resolved.ServiceNetworkProof) {
		return false
	}
	if len(applied.ServiceNetworkSources) != 0 && !reflect.DeepEqual(applied.ServiceNetworkSources, resolved.ServiceNetworkSources) {
		return false
	}
	verifyNetworkExpansion := (applied.ServiceNetworkProof == nil && resolved.ServiceNetworkProof != nil) ||
		(len(applied.ServiceNetworkSources) == 0 && len(resolved.ServiceNetworkSources) != 0)
	projected := resolved
	projected.ServiceNetworkProof = applied.ServiceNetworkProof
	projected.ServiceNetworkSources = applied.ServiceNetworkSources
	projected.Policies = slices.Clone(resolved.Policies)
	for i, policy := range resolved.Policies {
		wanted := applied.Policies[i].Rules
		if len(policy.Rules) != len(wanted) {
			return false
		}
		if len(wanted) == 0 {
			projected.Policies[i].Rules = wanted
			continue
		}
		projected.Policies[i].Rules = slices.Clone(policy.Rules)
		for j, rule := range policy.Rules {
			original := wanted[j]
			if original.ExternalKey != "" {
				rule.ExternalDomains, rule.ExternalCIDRs = original.ExternalDomains, original.ExternalCIDRs
			}
			if original.UseGeosite {
				rule.CountryDomains = original.CountryDomains
			}
			if original.UseGeoIP {
				rule.CountryGeoIP, rule.CountryCIDRs = original.CountryGeoIP, original.CountryCIDRs
			}
			if len(original.ServicePacks) > 0 {
				rule.ServiceDomains = original.ServiceDomains
				if verifyNetworkExpansion || !slices.Equal(original.ServiceUDPCIDRs, rule.ServiceUDPCIDRs) {
					networks, err := rulesets.ServiceUDPCIDRs(original.ServicePacks, catalog)
					if err != nil || !slices.Equal(rule.ServiceUDPCIDRs, networks) {
						return false
					}
				}
				rule.ServiceUDPCIDRs = original.ServiceUDPCIDRs
				if verifyNetworkExpansion || !reflect.DeepEqual(original.ServicePortMatches, rule.ServicePortMatches) {
					matches, err := rulesets.ServicePortMatches(original.ServicePacks, catalog)
					if err != nil || !reflect.DeepEqual(matches, rule.ServicePortMatches) {
						return false
					}
					rule.ServicePortMatches = original.ServicePortMatches
				}
				if verifyNetworkExpansion || !slices.Equal(original.CIDRs, rule.CIDRs) {
					if len(rule.CIDRs) < len(original.CIDRs) || !slices.Equal(rule.CIDRs[:len(original.CIDRs)], original.CIDRs) {
						return false
					}
					serviceIPs, err := rulesets.ServiceCIDRs(original.ServicePacks, catalog)
					if err != nil || !slices.Equal(rule.CIDRs[len(original.CIDRs):], serviceIPs) {
						return false
					}
				}
				rule.CIDRs = original.CIDRs
			} else if slices.Equal(original.CIDRs, rule.CIDRs) {
				rule.CIDRs = original.CIDRs
			}
			projected.Policies[i].Rules[j] = rule
		}
	}
	return reflect.DeepEqual(applied, projected)
}

func refreshResolvedNetwork(ctx context.Context, paths Paths, expected xray.BaseConfig) error {
	return withCaptureLifecycle(ctx, paths, func() error {
		state, err := readNetworkRecovery(paths)
		if err != nil {
			return err
		}
		if state.Applied == nil || !reflect.DeepEqual(state.Applied.Base, expected) {
			return nil
		}
		// The ruleset snapshot is persisted only after the core and DNS have
		// accepted it. Resolve that committed generation inside our own lock.
		base, err := withRulesets(state.Applied.Base, state.Applied.Policies, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"))
		if err != nil {
			return err
		}
		return saveAppliedNetwork(paths, *state.Applied, base)
	})
}

func acknowledgeConfiguration(paths Paths) {
	if err := os.Remove(configurationRecoveryPath(paths)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("resproxy: could not clear configuration recovery status: %v", err)
		return
	}
	if err := markServiceRecovered(paths); err != nil {
		log.Printf("resproxy: could not save recovered incident status: %v", err)
	}
}

// Run has completely unwound and released its controller lock before this is
// called. Recovery uses the same single-core lifecycle and exact route graph.
func ResumeAppliedNetwork(ctx context.Context, paths Paths, cause error) error {
	if ctx.Err() != nil || plannedStop(paths) {
		return cause
	}
	flags, err := settings.ReadProtectionSystemUCI(ctx)
	if err != nil || !flags.Enabled || !flags.RouteEnabled {
		return errors.Join(cause, err)
	}
	config, err := readResumeNetwork(ctx, paths)
	if err != nil {
		return errors.Join(cause, err)
	}
	log.Printf("resproxy: new configuration unavailable; restoring last applied network settings")
	paths.recoveringConfiguration = true
	return errors.Join(cause, Run(ctx, config, paths))
}
