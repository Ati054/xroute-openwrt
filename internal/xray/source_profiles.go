package xray

import (
	"fmt"
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/capture"
)

func (p BasePolicy) Scoped() bool {
	return len(p.SourceCIDRs)+len(p.SourceMACs) != 0
}

func (c BaseConfig) CommonPolicy() (BasePolicy, bool) {
	for _, policy := range c.Policies {
		if policy.ID == c.DefaultPolicy && !policy.Scoped() && !policy.EgressPool && !policy.PackageOnly {
			return policy, true
		}
	}
	return BasePolicy{}, false
}

func (c BaseConfig) SourceProfileScopes() []capture.SourceScope {
	if !c.ForceScopedProfiles && !slices.ContainsFunc(c.Policies, func(p BasePolicy) bool { return len(p.SourceMACs) != 0 }) {
		return nil
	}
	var scopes []capture.SourceScope
	for i, p := range c.Policies {
		if p.Scoped() && !p.EgressPool {
			scopes = append(scopes, c.sourceScope(i))
		}
	}
	return scopes
}

func (c BaseConfig) sourceScope(i int) capture.SourceScope {
	p := c.Policies[i]
	port := c.PolicyDNSPort(i)
	return capture.SourceScope{
		SourceCIDRs: p.SourceCIDRs, SourceMACs: p.SourceMACs,
		TrafficPort: port + 16, DNSPort: port + 32,
	}
}

func (c BaseConfig) PolicyDNSPort(index int) int {
	if c.PolicySlots != nil {
		return c.DNSPolicyBasePort + c.PolicySlots[c.Policies[index].ID]
	}
	return c.DNSPolicyBasePort + index
}

// RetainPolicySlots carries known live listener assignments into the desired
// policy list. A new ID needs ordinary topology preparation before serving.
func (c BaseConfig) RetainPolicySlots(previous BaseConfig) (BaseConfig, bool) {
	if c.DNSPolicyBasePort != previous.DNSPolicyBasePort || len(c.Policies) > len(previous.Policies) {
		return c, false
	}
	old := make(map[string]int, len(previous.Policies))
	for i, policy := range previous.Policies {
		old[policy.ID] = previous.PolicyDNSPort(i) - previous.DNSPolicyBasePort
	}
	slots := make(map[string]int, len(c.Policies))
	compact := true
	for i, policy := range c.Policies {
		slot, ok := old[policy.ID]
		if !ok {
			return c, false
		}
		slots[policy.ID] = slot
		compact = compact && slot == i
	}
	c.PolicySlots = nil
	if !compact {
		c.PolicySlots = slots
	}
	c.ForceScopedProfiles = len(previous.SourceProfileScopes()) != 0 &&
		!slices.ContainsFunc(c.Policies, func(p BasePolicy) bool { return len(p.SourceMACs) != 0 }) &&
		slices.ContainsFunc(c.Policies, func(p BasePolicy) bool { return len(p.SourceCIDRs) != 0 })
	return c, true
}

func (c BaseConfig) SourceProfileDNSPorts() map[int]string {
	if len(c.SourceProfileScopes()) == 0 {
		return nil
	}
	ports := make(map[int]string)
	for i, p := range c.Policies {
		if p.Scoped() && !p.EgressPool {
			ports[c.sourceScope(i).DNSPort] = p.ID
		}
	}
	return ports
}

func profileInbounds(id string, port int, managedDNS bool) ([]any, []string, []string) {
	var inbounds []any
	var tags, dns []string
	addresses := []string{"127.0.0.1", "::1"}
	if managedDNS {
		addresses = append(addresses, "127.0.0.2", "::2")
	}
	for i, address := range addresses {
		tag := fmt.Sprintf("resproxy-transparent-scope-%d-%s", i, id)
		if i >= 2 {
			tag = fmt.Sprintf("resproxy-dns-transparent-scope-%d-%s", i, id)
			dns = append(dns, tag)
		}
		tags = append(tags, tag)
		inbounds = append(inbounds, map[string]any{
			"tag": tag, "listen": address, "port": port,
			"protocol": "dokodemo-door", "settings": map[string]any{"network": "tcp,udp", "followRedirect": true},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy", "V6Only": i%2 == 1}},
			"sniffing":       map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
		})
	}
	return inbounds, tags, dns
}
