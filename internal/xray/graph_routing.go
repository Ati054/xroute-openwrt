package xray

import (
	"errors"
	"maps"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

type GraphRouteKey struct {
	Policy string `json:"policy"`
	Rule   string `json:"rule,omitempty"`
}

func (key GraphRouteKey) Selector(flow connectiongraph.FlowClass) string {
	tag := "resproxy-graph:" + key.Policy + ":"
	if key.Rule == "" {
		return tag + "default:" + string(flow)
	}
	return tag + "rule:" + key.Rule + ":" + string(flow)
}

func (key GraphRouteKey) selectors() []string {
	return []string{key.Selector(connectiongraph.TCPFlow), key.Selector(connectiongraph.UDPFlow), key.Selector(connectiongraph.UDP443Flow)}
}

// GraphProxyOnlySelector serves internal requests such as subscription fetches
// specified as proxy-only. A LAN route's authorized WAN fallback is separate.
func GraphProxyOnlySelector(policy string) string {
	return "resproxy-graph:" + policy + ":proxy-only"
}

// PackageGraphSelector is strictly proxy-only even when the LAN route also
// allows WAN fallback. Its loopback HTTP listener only carries TCP.
const PackageGraphSelector = "resproxy-graph:packages:package-only"

func (c BaseConfig) PackageGraphRoute() (GraphRouteKey, bool) {
	policy, ok := c.packageRoute()
	if !ok {
		return GraphRouteKey{}, false
	}
	key := GraphRouteKey{Policy: policy.ID}
	if policy.DefaultPool != "" {
		key.Rule = DefaultPoolRouteID
	}
	for _, route := range c.GraphRoutes {
		if route == key {
			return key, true
		}
	}
	return GraphRouteKey{}, false
}

// PackageProxySelector identifies the route actually used by the package HTTP
// listener. An unresolved local path has no selector until graph enrollment.
func (c BaseConfig) PackageProxySelector() string {
	if _, graph := c.PackageGraphRoute(); graph {
		return PackageGraphSelector
	}
	policy, ok := c.packageRoute()
	if !ok || policy.PackageOnly && !strings.HasPrefix(c.PackagePolicy, "path:subscription:") {
		return ""
	}
	if policy.DefaultPool != "" {
		return "resproxy-" + policy.DefaultPool
	}
	return "resproxy-" + policy.ID
}

func (c BaseConfig) packageRoute() (BasePolicy, bool) {
	if c.PackagePolicy != "" {
		for _, policy := range c.Policies {
			if policy.ID == c.packagePolicyID() {
				return policy, true
			}
		}
	}
	return BasePolicy{}, false
}

func validateGraphRoutes(policies map[string]BasePolicy, keys []GraphRouteKey) error {
	seen := make(map[GraphRouteKey]bool, len(keys))
	for _, key := range keys {
		policy, ok := policies[key.Policy]
		if !ok || policy.EgressPool || seen[key] {
			return errors.New("invalid graph route list")
		}
		seen[key] = true
		if key.Rule == "" {
			continue
		}
		matches := 0
		for _, rule := range policy.RulesWithDefaultPool() {
			if rule.ID == key.Rule && rule.Action == "proxy" {
				matches++
			}
		}
		if matches != 1 {
			return errors.New("graph rule must name one applied proxy rule")
		}
	}
	return nil
}

func appendGraphMatch(rules []any, match map[string]any, key GraphRouteKey, graph map[GraphRouteKey]bool) []any {
	if !graph[key] {
		return append(rules, match)
	}
	baseNetwork, _ := match["network"].(string)
	ports, _ := match["port"].(string)
	appendFlow := func(class connectiongraph.FlowClass, network string) {
		rule := maps.Clone(match)
		rule["network"] = network
		delete(rule, "outboundTag")
		delete(rule, "fallbackBalancerTags")
		rule["balancerTag"] = key.Selector(class)
		if class == connectiongraph.UDP443Flow {
			rule["port"] = "443"
		}
		rules = append(rules, rule)
	}
	if baseNetwork != "udp" {
		appendFlow(connectiongraph.TCPFlow, "tcp")
	}
	if baseNetwork != "tcp" {
		// Keep the narrow UDP rule first. It must still respect the original
		// port filter so it never steals a flow from the next applied rule.
		if matches443(ports) {
			appendFlow(connectiongraph.UDP443Flow, "udp")
		}
		appendFlow(connectiongraph.UDPFlow, "udp")
	}
	return rules
}

func matches443(ports string) bool {
	if ports == "" {
		return true
	}
	for _, span := range strings.Split(ports, ",") {
		first, last, ranged := strings.Cut(span, "-")
		low, _ := strconv.Atoi(first)
		if !ranged {
			if low == 443 {
				return true
			}
			continue
		}
		high, _ := strconv.Atoi(last)
		if low <= 443 && 443 <= high {
			return true
		}
	}
	return false
}
