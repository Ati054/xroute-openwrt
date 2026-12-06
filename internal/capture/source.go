package capture

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

type SourceScope struct {
	SourceCIDRs []string
	SourceMACs  []string
	TrafficPort int
	DNSPort     int
}

func NormalizeSourceMAC(value string) (string, error) {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return "", errors.New("invalid client MAC address")
	}
	return mac.String(), nil
}

func (scope SourceScope) matches(iface, family string) []string {
	match := fmt.Sprintf("\t\tiifname %q", iface)
	if len(scope.SourceCIDRs)+len(scope.SourceMACs) == 0 {
		return []string{match}
	}
	var prefixes, matches []string
	for _, prefix := range scope.SourceCIDRs {
		if strings.Contains(prefix, ":") == (family == "ip6") {
			prefixes = append(prefixes, prefix)
		}
	}
	if len(prefixes) != 0 {
		matches = append(matches, match+fmt.Sprintf(" %s saddr { %s }", family, strings.Join(prefixes, ", ")))
	}
	if len(scope.SourceMACs) != 0 {
		matches = append(matches, match+fmt.Sprintf(" ether saddr { %s }", strings.Join(scope.SourceMACs, ", ")))
	}
	return matches
}

func normalizeScope(scope SourceScope, mode string) (SourceScope, error) {
	p, err := normalizeCombined(Policy{IPv6Mode: mode, DirectIPs: scope.SourceCIDRs})
	if err != nil {
		return SourceScope{}, err
	}
	if len(scope.SourceMACs) > 256 {
		return SourceScope{}, errors.New("too many client MAC addresses")
	}
	next := scope
	next.SourceCIDRs, next.SourceMACs = p.DirectIPs, nil
	for _, mac := range scope.SourceMACs {
		mac, err = NormalizeSourceMAC(mac)
		if err != nil {
			return SourceScope{}, err
		}
		next.SourceMACs = append(next.SourceMACs, mac)
	}
	return next, nil
}
