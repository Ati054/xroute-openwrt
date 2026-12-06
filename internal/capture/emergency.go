package capture

import (
	"errors"
	"fmt"
	"strings"
)

// EmergencyPolicy authorizes WAN for an entire source policy. Per-match legacy
// fallback cannot be reproduced without a live core and therefore stays closed.
type EmergencyPolicy struct {
	SourceCIDRs []string
	SourceMACs  []string `json:",omitempty"`
	AllowWAN    bool
}

// RenderEmergency preserves source-policy precedence and the ordinary capture
// exceptions. It never removes capture globally or authorizes a strict source.
func RenderEmergency(iface string, port int, policy Policy, policies []EmergencyPolicy) (string, error) {
	if len(policies) == 0 || len(policies) > 128 {
		return "", errors.New("invalid emergency source policies")
	}
	ordered := make([]EmergencyPolicy, 0, len(policies))
	var common *EmergencyPolicy
	for _, p := range policies {
		if len(p.SourceCIDRs)+len(p.SourceMACs) == 0 {
			if common != nil {
				return "", errors.New("multiple emergency default policies")
			}
			copy := p
			common = &copy
			continue
		}
		if len(p.SourceCIDRs) > 256 {
			return "", errors.New("too many emergency source prefixes")
		}
		scope, err := normalizeScope(SourceScope{SourceCIDRs: p.SourceCIDRs, SourceMACs: p.SourceMACs}, policy.IPv6Mode)
		if err != nil {
			return "", err
		}
		ordered = append(ordered, EmergencyPolicy{SourceCIDRs: scope.SourceCIDRs, SourceMACs: scope.SourceMACs, AllowWAN: p.AllowWAN})
	}
	// No common policy means fail closed for every unmatched source.
	if common == nil {
		common = &EmergencyPolicy{}
	}
	ordered = append(ordered, *common)
	return render(iface, port, 0, policy, ordered)
}

func emergencyDNSGuard(b *strings.Builder, iface, family string, policies []EmergencyPolicy) {
	for _, p := range policies {
		scope := SourceScope{SourceCIDRs: p.SourceCIDRs, SourceMACs: p.SourceMACs}
		action := "counter drop"
		if p.AllowWAN {
			action = "return"
		}
		for _, match := range scope.matches(iface, family) {
			fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th dport 53 %s\n", match, action)
		}
	}
}

func emergencyRules(b *strings.Builder, iface, family string, policies []EmergencyPolicy, dns bool, localOnly bool) {
	for _, p := range policies {
		scope := SourceScope{SourceCIDRs: p.SourceCIDRs, SourceMACs: p.SourceMACs}
		action := "counter drop"
		if p.AllowWAN {
			action = "return"
		}
		if dns {
			action = "return"
			if p.AllowWAN {
				action = "redirect to :53"
			}
		}
		for _, match := range scope.matches(iface, family) {
			if localOnly {
				match += " fib daddr type local"
			}
			if dns {
				match += " meta l4proto { tcp, udp } th dport 53"
			} else {
				match += " meta l4proto { tcp, udp }"
			}
			fmt.Fprintf(b, "%s %s\n", match, action)
		}
	}
}
