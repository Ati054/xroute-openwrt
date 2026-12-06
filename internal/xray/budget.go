package xray

import (
	"slices"
	"strings"
	"time"
)

// RoutingTimeout gives large CIDR tables a bounded compilation window. Small
// rules retain the ordinary deadline. This is an upper budget, not a delay.
func RoutingTimeout(config BaseConfig) time.Duration {
	count := 0
	usesAssets := false
	assetReference := func(value string) bool { return strings.HasPrefix(value, "ext:") }
	for _, policy := range config.Policies {
		for _, group := range policy.Rules {
			count += len(group.CIDRs) + len(group.CountryCIDRs) + len(group.ExternalCIDRs) + len(group.ServiceUDPCIDRs)
			for _, match := range group.ServicePortMatches {
				count += len(match.CIDRs)
			}
			usesAssets = usesAssets || group.CountryGeoIP != "" ||
				slices.ContainsFunc(group.CountryDomains, assetReference) ||
				slices.ContainsFunc(group.ServiceDomains, assetReference)
		}
	}
	if count > 4096 {
		return 330 * time.Second
	}
	// Compact references still expand into full matchers in Xray. On slower
	// routers their cost is higher than the serialized rules suggest.
	if usesAssets {
		return 90 * time.Second
	}
	return 30 * time.Second
}

func StartupTimeout(config BaseConfig) time.Duration {
	if routing := RoutingTimeout(config); routing > 30*time.Second {
		return routing
	}
	return 20 * time.Second
}
