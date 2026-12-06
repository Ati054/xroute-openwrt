package xray

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	dnsproto "github.com/xtls/xray-core/common/protocol/dns"
)

func (r RouteRule) hasConditions() bool {
	return r.Network != "" || len(r.Protocols)+len(r.Inbounds) > 0 || r.Ports != ""
}

// Inputs have been validated by BaseConfig. An empty result drops the match.
func intersectServicePorts(user, service string) string {
	if user == "" {
		return service
	}
	rangeOf := func(span string) (int, int) {
		first, last, ranged := strings.Cut(span, "-")
		low, _ := strconv.Atoi(first)
		if !ranged {
			return low, low
		}
		high, _ := strconv.Atoi(last)
		return low, high
	}
	var result []string
	for span := range strings.SplitSeq(user, ",") {
		low, high := rangeOf(span)
		for allowed := range strings.SplitSeq(service, ",") {
			first, last := rangeOf(allowed)
			start, end := max(low, first), min(high, last)
			if start == end {
				result = append(result, strconv.Itoa(start))
			} else if start < end {
				result = append(result, strconv.Itoa(start)+"-"+strconv.Itoa(end))
			}
		}
	}
	return strings.Join(result, ",")
}
func (r RouteRule) validateConditions() error {
	if !utf8.ValidString(r.Name) || utf8.RuneCountInString(r.Name) > 120 || strings.IndexFunc(r.Name, unicode.IsControl) >= 0 {
		return fmt.Errorf("invalid rule name %q", r.ID)
	}
	if r.Network != "" && r.Network != "tcp" && r.Network != "udp" && r.Network != "tcp,udp" {
		return fmt.Errorf("invalid network in rule %q", r.ID)
	}
	if !rulesets.ValidPorts(r.Ports) {
		return fmt.Errorf("invalid ports in rule %q", r.ID)
	}
	for _, protocol := range r.Protocols {
		if protocol != "http" && protocol != "tls" && protocol != "quic" && protocol != "bittorrent" {
			return fmt.Errorf("invalid protocol in rule %q", r.ID)
		}
	}
	for _, inbound := range r.Inbounds {
		if inbound != "transparent" && inbound != "socks" {
			return fmt.Errorf("invalid inbound in rule %q", r.ID)
		}
	}
	if len(r.Protocols) > 4 || len(r.Inbounds) > 2 {
		return fmt.Errorf("too many conditions in rule %q", r.ID)
	}
	return nil
}

func applyRuleConditions(target map[string]any, r RouteRule, inbounds []string) bool {
	selected := inbounds
	if len(r.Inbounds) > 0 {
		selected = nil
		for _, tag := range inbounds {
			for _, kind := range r.Inbounds {
				if kind == "transparent" && (strings.HasPrefix(tag, "resproxy-transparent") || dnsproto.IsManagedInbound(tag)) || kind == "socks" && tag == "resproxy-socks" {
					selected = append(selected, tag)
					break
				}
			}
		}
	}
	if len(selected) == 0 {
		return false
	}
	target["inboundTag"] = selected
	if r.Network != "" {
		target["network"] = r.Network
	}
	if len(r.Protocols) > 0 {
		target["protocol"] = r.Protocols
	}
	if r.Ports != "" {
		target["port"] = r.Ports
	}

	return true
}
