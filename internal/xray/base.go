package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/geoipasset"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/xtls/xray-core/proxy/freedom"
)

// One active-path lane plus up to ten independent emergency/background lanes.
// The configured batch size still determines how many lanes actually run.
const ProbeLanes = 11
const RefreshProbeTag = "resproxy-refresh-probe"
const PackageProxyPort = 19079
const MaxEgressPools = 32
const packageInbound = freedom.XRoutePackageInbound

var policyIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type BaseConfig struct {
	APIPort               int
	TransparentPort       int
	HTTPPort              int
	SocksPort             int
	ProbeBudget           int
	ProbeBasePort         int
	DNSPolicyBasePort     int
	ManagedDNSPort        int // Local DNS backend; external DNS is classified by the core.
	Policies              []BasePolicy
	DefaultPolicy         string
	DomainStrategy        string // AsIs or IPOnDemand; routing DNS is always proxied.
	RoutingDNSURL         string
	GraphRoutes           []GraphRouteKey                  `json:",omitzero"` // Applied per-flow selector bindings.
	PackagePolicy         string                           `json:",omitempty"`
	PolicySlots           map[string]int                   `json:",omitempty"` // Preserve listener ports for surviving policies after live deletion.
	ForceScopedProfiles   bool                             `json:",omitempty"` // Keep scoped listeners already bound when the last MAC scope is removed.
	ServiceNetworkProof   *rulesets.ServiceNetworkDocument `json:",omitempty"` // Persisted with the applied graph, never emitted to Xray.
	ServiceNetworkSources map[string][]string              `json:",omitempty"`
}

type BasePolicy struct {
	ID             string
	SourceCIDRs    []string    // Optional transparent-client source selection.
	SourceMACs     []string    `json:",omitempty"`
	Rules          []RouteRule // Ordered reusable groups; first match wins.
	UnmatchedWAN   bool        `json:",omitzero"` // Direct WAN after the ordered rules.
	DeviceRules    bool        `json:",omitzero"` // Apply common rules to other traffic from these devices.
	DefaultPool    string      `json:",omitzero"` // Dedicated exit after the ordered rules.
	DefaultPoolWAN bool        `json:",omitzero"` // Permit WAN when the default pool fails.
	ProxyFailure   string      `json:",omitzero"` // Explicit policy choice, or inherit legacy rules.
	EgressPool     bool        `json:",omitzero"` // Own selector and DNS inbound, never a client list.
	PoolWAN        bool        `json:",omitzero"` // An attached rule permits WAN during a pool outage.
	PackageOnly    bool        `json:",omitzero"` // A dedicated connection for the package manager.
}

type RouteRule struct {
	ID                 string
	Name               string // User-facing label; ID remains the stable reference.
	Network            string // Empty means TCP and UDP.
	Protocols          []string
	Inbounds           []string // transparent and/or socks; empty means both.
	Ports              string   // Destination ports/ranges.
	Action             string   // direct, proxy, or block
	OutageAction       string   // Legacy per-match outage setting.
	ProxyOutageAction  string   // Rule-database choice for all proxy traffic of referencing lists.
	PoolID             string   `json:",omitzero"` // Set on a rule reference inside a client list.
	FallbackToList     bool     `json:",omitzero"` // Try the route list proxy during a dedicated pool outage.
	Domains            []string
	CIDRs              []string
	ExternalKey        string   `json:",omitzero"`
	ExternalDomains    []string `json:",omitzero"`
	ExternalCIDRs      []string `json:",omitzero"`
	ServicePacks       []string // Optional reviewed domain catalog groups.
	Country            string   // ru, cn, ir, or empty
	UseGeosite         bool
	UseGeoIP           bool
	CountryDomains     []string             // Compiled selected GeoSite entries.
	CountryGeoIP       string               // Immutable content-addressed Xray ext reference.
	CountryCIDRs       []string             // Compiled selected GeoIP entries.
	ServiceDomains     []string             // Compiled selected domain catalog entries.
	ServiceUDPCIDRs    []string             `json:",omitzero"` // Compiled raw UDP destinations for selected services.
	ServicePortMatches []rulesets.PortMatch `json:",omitzero"`
}

func DefaultBaseConfig() BaseConfig {
	return BaseConfig{
		APIPort: 10085, TransparentPort: 12345, HTTPPort: 19080, SocksPort: 19081,
		ProbeBasePort: 19082, DNSPolicyBasePort: 19100,
		Policies: []BasePolicy{{ID: "main"}}, DefaultPolicy: "main",
		DomainStrategy: "AsIs", RoutingDNSURL: "https://1.1.1.1/dns-query",
	}
}

func (c BaseConfig) ProbeLaneCount() int {
	budget := c.ProbeBudget
	if budget <= 0 {
		budget = 10
	}
	return min(budget, 64) + 1
}

func (c BaseConfig) Validate() error {
	if c.ProbeBudget < 0 || c.ProbeBudget > 64 {
		return errors.New("invalid probe concurrency")
	}
	if c.ManagedDNSPort != 0 && (c.ManagedDNSPort < 1024 || c.ManagedDNSPort > 65535) {
		return errors.New("invalid managed DNS backend port")
	}
	if c.DomainStrategy != "AsIs" && c.DomainStrategy != "IPOnDemand" {
		return errors.New("invalid Xray domain strategy")
	}
	if c.DomainStrategy == "IPOnDemand" {
		endpoint, err := url.Parse(c.RoutingDNSURL)
		if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Host == "" ||
			endpoint.Path == "" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
			return errors.New("invalid routing DoH endpoint")
		}
		if _, err := netip.ParseAddr(endpoint.Hostname()); err != nil {
			return errors.New("routing DoH must use an IP address to avoid bootstrap DNS loops")
		}
		if endpoint.Port() != "" {
			port, err := strconv.Atoi(endpoint.Port())
			if err != nil || port < 1 || port > 65535 {
				return errors.New("invalid routing DoH port")
			}
		}
	}
	if len(c.Policies) == 0 || len(c.Policies) > 8+MaxEgressPools+1 {
		return errors.New("invalid number of route lists and egress pools")
	}
	if c.ForceScopedProfiles && !slices.ContainsFunc(c.Policies, func(p BasePolicy) bool { return len(p.SourceCIDRs) != 0 }) {
		return errors.New("scoped listeners require a remaining client address")
	}
	ports := map[int]bool{}
	allPorts := []int{c.APIPort, c.TransparentPort, c.HTTPPort, c.SocksPort}
	if c.PackagePolicy != "" {
		if c.ManagedDNSPort == PackageProxyPort {
			return errors.New("system package proxy port overlaps managed DNS")
		}
		allPorts = append(allPorts, PackageProxyPort)
	}
	for lane := 0; lane <= c.ProbeLaneCount(); lane++ {
		allPorts = append(allPorts, c.ProbeBasePort+lane)
	}
	if c.PolicySlots != nil && len(c.PolicySlots) != len(c.Policies) {
		return errors.New("invalid policy listener slots")
	}
	for index, p := range c.Policies {
		if c.PolicySlots != nil {
			slot, ok := c.PolicySlots[p.ID]
			if !ok || slot < 0 || slot > 8+MaxEgressPools {
				return errors.New("invalid policy listener slot")
			}
		}
		allPorts = append(allPorts, c.PolicyDNSPort(index))
	}
	for _, scope := range c.SourceProfileScopes() {
		if scope.TrafficPort == c.ManagedDNSPort || scope.DNSPort == c.ManagedDNSPort {
			return errors.New("client profile port overlaps managed DNS")
		}
		allPorts = append(allPorts, scope.TrafficPort, scope.DNSPort)
	}
	for _, port := range allPorts {
		if port < 1024 || port > 65535 || ports[port] {
			return errors.New("invalid or overlapping Xray ports")
		}
		ports[port] = true
	}
	ids := make(map[string]BasePolicy, len(c.Policies))
	poolCount, packageCount := 0, 0
	for _, policy := range c.Policies {
		if _, exists := ids[policy.ID]; !policyIDPattern.MatchString(policy.ID) || exists {
			return errors.New("invalid or duplicate policy ID")
		}
		ids[policy.ID] = policy
		if policy.DeviceRules && (!policy.Scoped() || policy.EgressPool || policy.PackageOnly) {
			return errors.New("device rules need a client address")
		}
		if policy.PackageOnly {
			packageCount++
			if policy.ID == c.DefaultPolicy || policy.Scoped() || len(policy.Rules) != 0 ||
				policy.EgressPool || policy.UnmatchedWAN || policy.DefaultPool != "" || policy.ProxyFailure != "block" {
				return errors.New("a dedicated package connection cannot route client traffic")
			}
		}
		if policy.EgressPool {
			poolCount++
			if policy.ID == c.DefaultPolicy || policy.Scoped() || len(policy.Rules) != 0 || policy.UnmatchedWAN || policy.DefaultPool != "" || policy.ProxyFailure != "" {
				return errors.New("egress pool cannot assign clients or contain rules")
			}
		} else if policy.PoolWAN {
			return errors.New("pool outage flag on a route list")
		}
		for _, raw := range policy.SourceCIDRs {
			if _, err := netip.ParsePrefix(raw); err != nil {
				return fmt.Errorf("invalid source CIDR for policy %q", policy.ID)
			}
		}
		if len(policy.SourceMACs) > 256 {
			return errors.New("too many client MAC addresses")
		}
		for _, raw := range policy.SourceMACs {
			if _, err := capture.NormalizeSourceMAC(raw); err != nil {
				return err
			}
		}
		if _, err := policy.ProxyOutageBehavior(); err != nil {
			return err
		}
		for _, rule := range policy.Rules {
			if policy.DefaultPool != "" && rule.ID == DefaultPoolRouteID {
				return errors.New("default pool selector conflicts with a routing rule")
			}
			if err := rule.Validate(); err != nil {
				return fmt.Errorf("policy %q: %w", policy.ID, err)
			}
		}

	}
	if _, ok := ids[c.DefaultPolicy]; !ok {
		return errors.New("default policy is not defined")
	}
	packageTarget, directPackageConnection := strings.CutPrefix(c.PackagePolicy, "path:")
	if directPackageConnection && (packageTarget == "" || packageCount != 1) || !directPackageConnection && packageCount != 0 {
		return errors.New("system packages reference an unknown connection path")
	}
	if p, ok := ids[c.packagePolicyID()]; c.PackagePolicy != "" && (!ok || p.EgressPool) {
		return errors.New("system packages reference an unknown routing profile")
	}
	if poolCount > MaxEgressPools || len(c.Policies)-poolCount-packageCount > 8 {
		return errors.New("too many route lists or egress pools")
	}
	poolRefs := make(map[string]bool, poolCount)
	for _, policy := range c.Policies {
		if policy.DefaultPoolWAN && policy.DefaultPool == "" {
			return errors.New("a default pool is required for its WAN fallback")
		}
		if policy.DefaultPool != "" && policy.UnmatchedWAN {
			return errors.New("WAN and a proxy group cannot both be the default exit")
		}
		for _, rule := range policy.RulesWithDefaultPool() {
			if rule.PoolID == "" {
				continue
			}
			if !ids[rule.PoolID].EgressPool {
				return fmt.Errorf("rule %q references an unknown egress pool", rule.ID)
			}
			poolRefs[rule.PoolID] = poolRefs[rule.PoolID] || rule.AllowsPoolWAN()
		}
	}
	for _, policy := range c.Policies {
		if wan, used := poolRefs[policy.ID]; policy.EgressPool && (!used || wan != policy.PoolWAN) {
			return errors.New("egress pool use or WAN outage policy is inconsistent")
		}
	}
	return validateGraphRoutes(ids, c.GraphRoutes)
}

func (rule RouteRule) Validate() error {
	if err := rule.validateConditions(); err != nil {
		return err
	}
	if !policyIDPattern.MatchString(rule.ID) || (rule.Action != "direct" && rule.Action != "proxy" && rule.Action != "block") {
		return errors.New("invalid rule group ID or action")
	}
	if rule.FallbackToList && rule.PoolID == "" || rule.PoolID != "" && (rule.Action != "proxy" || !policyIDPattern.MatchString(rule.PoolID)) {
		return errors.New("invalid rule egress pool")
	}
	if rule.ProxyOutageAction != "" && rule.ProxyOutageAction != "block" && rule.ProxyOutageAction != "wan" {
		return errors.New("invalid proxy traffic outage action")
	}
	if rule.OutageAction != "" && rule.OutageAction != "block" && rule.OutageAction != "wan" {
		return errors.New("invalid proxy outage action")
	}
	if rule.Country != "" && rule.Country != "ru" && rule.Country != "cn" && rule.Country != "ir" {
		return fmt.Errorf("invalid country in rule group %q", rule.ID)
	}
	if (rule.UseGeosite || rule.UseGeoIP) && rule.Country == "" {
		return fmt.Errorf("country is required in rule group %q", rule.ID)
	}
	if len(rule.Domains)+len(rule.CIDRs) > 4096 ||
		(len(rule.Domains)+len(rule.CIDRs)+len(rule.ServicePacks) == 0 && rule.ExternalKey == "" && !rule.UseGeosite && !rule.UseGeoIP && !rule.hasConditions()) {
		return fmt.Errorf("empty or oversized rule group %q", rule.ID)
	}
	for _, raw := range slices.Concat(rule.Domains, rule.ExternalDomains) {
		if !validRuleDomain(raw) {
			return fmt.Errorf("invalid domain in rule group %q", rule.ID)
		}
	}
	for _, raw := range rule.CountryDomains {
		if !validCountryDomain(raw) {
			return fmt.Errorf("invalid GeoSite domain in rule group %q", rule.ID)
		}
	}
	for _, raw := range rule.ServiceDomains {
		if !validCountryDomain(raw) {
			return fmt.Errorf("invalid catalog domain in rule group %q", rule.ID)
		}
	}
	for _, raw := range slices.Concat(rule.CIDRs, rule.ExternalCIDRs, rule.ServiceUDPCIDRs) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Bits() == 0 {
			return fmt.Errorf("invalid IP network in rule group %q", rule.ID)
		}
	}
	for _, match := range rule.ServicePortMatches {
		if (match.Network != "tcp" && match.Network != "udp") || match.Ports == "" || !rulesets.ValidPorts(match.Ports) || len(match.CIDRs) == 0 {
			return fmt.Errorf("invalid catalog transport in rule group %q", rule.ID)
		}
		for _, raw := range match.CIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || raw != prefix.Masked().String() || prefix.Bits() == 0 {
				return fmt.Errorf("invalid catalog transport IP network in rule group %q", rule.ID)
			}
		}
	}
	if rule.CountryGeoIP != "" {
		if _, ok := geoipasset.ReferenceName(rule.CountryGeoIP); !ok {
			return errors.New("invalid GeoIP reference")
		}
	}
	for _, raw := range rule.CountryCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Bits() == 0 {
			return fmt.Errorf("invalid GeoIP network in rule group %q", rule.ID)
		}
	}
	return nil
}

var domainLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validDirectDomain(value string) bool {
	if value == "" || len(value) > 253 || value != strings.ToLower(value) || strings.Trim(value, ".") != value || !strings.Contains(value, ".") {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !domainLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func validRuleDomain(value string) bool {
	if len(value) > 1032 {
		return false
	}
	if strings.HasPrefix(value, "regexp:") {
		pattern := strings.TrimPrefix(value, "regexp:")
		if pattern == "" {
			return false
		}
		_, err := regexp.Compile(pattern)
		return err == nil
	}
	for _, prefix := range []string{"domain:", "full:"} {
		if strings.HasPrefix(value, prefix) {
			name := strings.TrimPrefix(value, prefix)
			if prefix == "domain:" && domainLabelPattern.MatchString(name) {
				return true // Explicit top-level zone, e.g. domain:ru.
			}
			return validDirectDomain(name)
		}
	}
	if strings.HasPrefix(value, "keyword:") {
		key := strings.TrimPrefix(value, "keyword:")
		if key == "" {
			return false
		}
		for _, r := range key {
			if r < 32 || r >= 127 {
				return false
			}
		}
		return true
	}
	return validDirectDomain(value)
}

func validCountryDomain(value string) bool {
	if _, ok := geoipasset.DomainReferenceName(value); ok {
		return true
	}

	if validRuleDomain(value) {
		return true
	}
	// Reviewed GeoSite country lists include top-level domains such as
	// domain:ru and domain:cn. Do not allow this shortcut in custom rules.
	if strings.HasPrefix(value, "domain:") {
		label := strings.TrimPrefix(value, "domain:")
		return domainLabelPattern.MatchString(label)
	}
	return false
}

// RenderBase starts Xray with fail-closed balancers. Live subscription updates
// add candidate outbounds via the API; this static config is not rewritten by
// a routine refresh. Port numbers and tags are stable across generations.
func RenderBase(c BaseConfig) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(renderBase(c, routingBalancers(c, nil)), "", "  ")
}

func renderBase(c BaseConfig, balancers []any) map[string]any {
	apiTag := "resproxy-api"
	inbounds := []any{
		map[string]any{"tag": "resproxy-transparent", "listen": "127.0.0.1", "port": c.TransparentPort,
			"protocol": "dokodemo-door", "settings": map[string]any{"network": "tcp,udp", "followRedirect": true},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy"}},
			"sniffing":       map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}},
		map[string]any{"tag": "resproxy-transparent6", "listen": "::1", "port": c.TransparentPort,
			"protocol": "dokodemo-door", "settings": map[string]any{"network": "tcp,udp", "followRedirect": true},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy", "V6Only": true}},
			"sniffing":       map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}},
		map[string]any{"tag": "resproxy-socks", "listen": "127.0.0.1", "port": c.SocksPort,
			"protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": true},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}},
		map[string]any{"tag": "resproxy-http", "listen": "127.0.0.1", "port": c.HTTPPort,
			"protocol": "http", "settings": map[string]any{"allowTransparent": false}},
	}
	transparentTags := []string{"resproxy-transparent", "resproxy-transparent6"}
	if c.PackagePolicy != "" {
		inbounds = append(inbounds, map[string]any{
			"tag": packageInbound, "listen": "127.0.0.1", "port": PackageProxyPort,
			"protocol": "http", "settings": map[string]any{"allowTransparent": false},
		})
	}
	if c.ManagedDNSPort != 0 {
		for _, gateway := range []struct{ tag, address string }{{"resproxy-dns-transparent", "127.0.0.2"}, {"resproxy-dns-transparent6", "::2"}} {
			transparentTags = append(transparentTags, gateway.tag)
			inbounds = append(inbounds, map[string]any{"tag": gateway.tag, "listen": gateway.address, "port": c.TransparentPort,
				"protocol": "dokodemo-door", "settings": map[string]any{"network": "tcp,udp", "followRedirect": true},
				"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy", "V6Only": gateway.address == "::2"}},
				"sniffing":       map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}})
		}
	}
	dnsTags := make([]string, 0, len(c.Policies))
	for index, policy := range c.Policies {
		tag := "resproxy-dns-" + policy.ID
		dnsTags = append(dnsTags, tag)
		inbounds = append(inbounds, map[string]any{
			"tag": tag, "listen": "127.0.0.1", "port": c.PolicyDNSPort(index),
			"protocol": "http", "settings": map[string]any{"allowTransparent": false},
		})
	}
	rules := []any{}
	scopedClients := len(c.SourceProfileScopes()) != 0
	scopedTags := make(map[string][]string)
	var scopedDNSOutbounds []any
	if scopedClients {
		for i, p := range c.Policies {
			if !p.Scoped() || p.EgressPool {
				continue
			}
			scope := c.sourceScope(i)
			extra, tags, dns := profileInbounds(p.ID, scope.TrafficPort, c.ManagedDNSPort != 0)
			inbounds = append(inbounds, extra...)
			scopedTags[p.ID] = tags
			if len(dns) != 0 {
				tag := "resproxy-local-dns-scope-" + p.ID
				rules = append(rules, map[string]any{"type": "field", "inboundTag": dns, "protocol": []string{"dns"}, "outboundTag": tag})
				scopedDNSOutbounds = append(scopedDNSOutbounds, managedDNSOutbound(tag, scope.DNSPort))
			}
		}
	}
	internalProxyTag := "resproxy-" + c.DefaultPolicy
	for _, key := range c.GraphRoutes {
		if key.Policy == c.DefaultPolicy && key.Rule == "" {
			internalProxyTag = GraphProxyOnlySelector(c.DefaultPolicy)
			break
		}
	}
	if c.ManagedDNSPort != 0 {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"resproxy-dns-transparent", "resproxy-dns-transparent6"}, "protocol": []string{"dns"}, "outboundTag": "resproxy-local-dns"})
	}
	if c.DomainStrategy == "IPOnDemand" {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"resproxy-routing-dns"},
			"balancerTag": internalProxyTag})
	}
	graph := make(map[GraphRouteKey]bool, len(c.GraphRoutes))
	for _, route := range c.GraphRoutes {
		graph[route] = true
	}
	for _, policy := range c.Policies {
		if len(policy.SourceCIDRs) > 0 {
			rules = c.appendClientRoutes(rules, policy, transparentTags, graph)
		}
		if tags := scopedTags[policy.ID]; len(tags) > 0 {
			scoped := policy
			scoped.SourceCIDRs = nil // nftables already assigned the source profile.
			rules = c.appendClientRoutes(rules, scoped, tags, graph)
		}
	}
	probeTags := HealthProbeTags(c)
	for lane, tag := range probeTags {
		inbounds = append(inbounds, map[string]any{"tag": tag, "listen": "127.0.0.1", "port": c.ProbeBasePort + lane,
			"protocol": "http", "settings": map[string]any{"allowTransparent": false}})
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{tag}, "balancerTag": tag})
	}
	inbounds = append(inbounds, map[string]any{"tag": RefreshProbeTag, "listen": "127.0.0.1", "port": c.ProbeBasePort + c.ProbeLaneCount(),
		"protocol": "http", "settings": map[string]any{"allowTransparent": false}})
	rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{RefreshProbeTag}, "balancerTag": RefreshProbeTag})
	for _, policy := range c.Policies {
		if policy.ID == c.DefaultPolicy {
			fallback := policy
			fallback.SourceCIDRs = nil
			// The HTTP inbound is also used for subscription fetching. Never let
			// a user's direct-WAN group divert that internal proxy-only path.
			rules = appendPolicyExceptions(rules, fallback, append(append([]string(nil), transparentTags...), "resproxy-socks"), graph)
			break
		}
	}
	protectedInbounds := append(append(append([]string(nil), transparentTags...), "resproxy-socks", "resproxy-http"), dnsTags...)
	if c.PackagePolicy != "" {
		protectedInbounds = append(protectedInbounds, packageInbound)
	}
	rules = append(rules,
		map[string]any{"type": "field", "inboundTag": protectedInbounds,
			"ip": []string{"127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"}, "outboundTag": "block"},
	)
	if policy, configured := c.packageRoute(); configured {
		policy.SourceCIDRs = nil
		tags := []string{packageInbound}
		// Package downloads use the selected exit. Keep explicit blocks
		// without letting client service exceptions redirect downloads.
		blocks := policy
		blocks.Rules = slices.DeleteFunc(slices.Clone(policy.Rules), func(rule RouteRule) bool {
			return rule.Action != "block"
		})
		rules = appendPolicyExceptions(rules, blocks, tags, graph)
		match := map[string]any{"type": "field", "inboundTag": tags}
		if selector := c.PackageProxySelector(); selector == "" {
			match["outboundTag"] = "block"
		} else {
			match["balancerTag"] = selector
		}
		rules = append(rules, match)
	}
	for _, policy := range c.Policies {
		rules = append(rules, map[string]any{"type": "field",
			"inboundTag":  []string{"resproxy-dns-" + policy.ID},
			"balancerTag": "resproxy-" + policy.ID})
	}
	rules = append(rules, map[string]any{"type": "field",
		"inboundTag": []string{"resproxy-http"}, "balancerTag": internalProxyTag})
	for _, policy := range c.Policies {
		if policy.ID == c.DefaultPolicy {
			rules = appendPolicyDefault(rules, map[string]any{"type": "field",
				"inboundTag": append(append([]string(nil), transparentTags...), "resproxy-socks")}, policy, graph)
			break
		}
	}
	for index, raw := range rules {
		rule := raw.(map[string]any)
		if tag, ok := rule["ruleTag"].(string); ok {
			rule["ruleTag"] = fmt.Sprintf("%s/%d", tag, index)
		}
	}
	config := map[string]any{
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"connIdle": 120, "uplinkOnly": 2, "downlinkOnly": 5}}},
		"log":    map[string]any{"access": "none", "loglevel": "warning"},
		// A dedicated loopback listener keeps control RPCs outside proxy
		// dispatch, routing replacement and data-plane connection policy.
		"api":      map[string]any{"tag": apiTag, "listen": fmt.Sprintf("127.0.0.1:%d", c.APIPort), "services": []string{"RoutingService", "HandlerService", "StatsService"}},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{"tag": "block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "direct-wan", "protocol": "freedom", "settings": map[string]any{}},
		},
		"stats":   map[string]any{},
		"routing": map[string]any{"domainStrategy": c.DomainStrategy, "rules": rules, "balancers": balancers},
	}
	if c.DomainStrategy == "IPOnDemand" {
		config["dns"] = map[string]any{"servers": []string{c.RoutingDNSURL},
			"tag": "resproxy-routing-dns", "queryStrategy": "UseIPv4"}
	}
	if c.ManagedDNSPort != 0 {
		config["outbounds"] = append(append(config["outbounds"].([]any), managedDNSOutbound("resproxy-local-dns", c.ManagedDNSPort)), scopedDNSOutbounds...)
		// The backend has a five-second lookup budget. Keep the relay alive
		// beyond that deadline so a timeout can return SERVFAIL to the client.
		config["policy"].(map[string]any)["levels"].(map[string]any)["1"] = map[string]any{"connIdle": 10, "uplinkOnly": 1, "downlinkOnly": 1}
		if config["dns"] == nil {
			config["dns"] = map[string]any{"servers": []string{"localhost"}}
		}
	}
	return config
}

func managedDNSOutbound(tag string, port int) map[string]any {
	return map[string]any{"tag": tag, "protocol": "dns",
		"settings": map[string]any{"rewriteNetwork": "udp", "rewriteAddress": "127.0.0.1", "rewritePort": port, "userLevel": 1}}
}

func (c BaseConfig) packagePolicyID() string {
	if strings.HasPrefix(c.PackagePolicy, "path:") {
		for _, policy := range c.Policies {
			if policy.PackageOnly {
				return policy.ID
			}
		}
	}
	return c.PackagePolicy
}

func WANFallbackTag(policyID string) string { return dnsroute.WANFallbackSelector(policyID) }

func (rule RouteRule) AllowsPoolWAN() bool {
	return rule.OutageAction == "wan" || rule.OutageAction == "" && rule.ProxyOutageAction == "wan"
}

// All explicitly configured database rules used by one list must agree.
// Unconfigured older rules inherit the list's database choice.
func (policy BasePolicy) ProxyOutageBehavior() (string, error) {
	if policy.ProxyFailure != "" {
		if policy.ProxyFailure != "wan" && policy.ProxyFailure != "block" {
			return "", fmt.Errorf("policy %q: invalid proxy failure action", policy.ID)
		}
		return policy.ProxyFailure, nil
	}
	behavior := ""
	for _, rule := range policy.Rules {
		if rule.PoolID != "" || rule.ProxyOutageAction == "" {
			continue
		}
		if rule.ProxyOutageAction != "block" && rule.ProxyOutageAction != "wan" {
			return "", fmt.Errorf("policy %q: invalid proxy outage action", policy.ID)
		}
		if behavior != "" && behavior != rule.ProxyOutageAction {
			return "", fmt.Errorf("policy %q: conflicting proxy outage choices in referenced rules", policy.ID)
		}
		behavior = rule.ProxyOutageAction
	}
	if behavior == "" {
		behavior = "block"
	}
	return behavior, nil
}

func (policy BasePolicy) ProxyTrafficTag() string {
	behavior, _ := policy.ProxyOutageBehavior()
	if behavior == "wan" {
		return WANFallbackTag(policy.ID)
	}
	return "resproxy-" + policy.ID
}

const DefaultPoolRouteID = "xroute-default-pool"

// The graph gives the default pool its own selector, separate from the
// profile's shared proxy. This descriptor is not a user rule.
func (policy BasePolicy) RulesWithDefaultPool() []RouteRule {
	if policy.DefaultPool == "" {
		return policy.Rules
	}
	outage := "block"
	if policy.DefaultPoolWAN {
		outage = "wan"
	}
	return slices.Concat(policy.Rules, []RouteRule{{
		ID: DefaultPoolRouteID, Action: "proxy", PoolID: policy.DefaultPool, OutageAction: outage,
	}})
}

func (c BaseConfig) appendClientRoutes(rules []any, policy BasePolicy, tags []string, graph map[GraphRouteKey]bool) []any {
	rules = appendPolicyExceptions(rules, policy, tags, graph)
	sources := policy.SourceCIDRs
	if policy.DeviceRules {
		if common, ok := c.CommonPolicy(); ok {
			// Use the common policy's selectors and outage settings, but only
			// for the same client and after the device rules had a chance to match.
			common.SourceCIDRs = sources
			rules = appendPolicyExceptions(rules, common, tags, graph)
			policy = common
		} else {
			policy.UnmatchedWAN = true
		}
	}
	match := map[string]any{"type": "field", "inboundTag": tags}
	if len(sources) != 0 {
		match["sourceIP"] = sources
	}
	return appendPolicyDefault(rules, match, policy, graph)
}

func appendPolicyDefault(rules []any, match map[string]any, policy BasePolicy, graph map[GraphRouteKey]bool) []any {
	match["ruleTag"] = "xroute/" + policy.ID + "/"
	if policy.UnmatchedWAN {
		if sources, scoped := match["sourceIP"]; scoped {
			rules = append(rules, map[string]any{"type": "field", "inboundTag": match["inboundTag"], "sourceIP": sources,
				"ip": []string{"127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"}, "outboundTag": "block"})
		}
		match["outboundTag"] = "direct-wan"
		return append(rules, match)
	}
	if policy.DefaultPool != "" {
		match["balancerTag"] = "resproxy-" + policy.DefaultPool
		if policy.DefaultPoolWAN {
			match["balancerTag"] = WANFallbackTag(policy.DefaultPool)
		}
		return appendGraphMatch(rules, match, GraphRouteKey{Policy: policy.ID, Rule: DefaultPoolRouteID}, graph)
	}
	match["balancerTag"] = policy.ProxyTrafficTag()
	return appendGraphMatch(rules, match, GraphRouteKey{Policy: policy.ID}, graph)
}

func (policy BasePolicy) HasWANFallback() bool {
	if policy.EgressPool {
		return policy.PoolWAN
	}
	if behavior, _ := policy.ProxyOutageBehavior(); behavior == "wan" {
		return true
	}
	for _, rule := range policy.Rules {
		if rule.PoolID == "" && rule.Action == "proxy" && rule.OutageAction == "wan" {
			return true
		}
	}
	return false
}

func HealthProbeTags(configs ...BaseConfig) []string {
	count := ProbeLanes
	if len(configs) > 0 {
		count = configs[0].ProbeLaneCount()
	}
	tags := []string{"outbound-health-probe", "outbound-health-background"}
	for lane := 2; lane < count; lane++ {
		tags = append(tags, fmt.Sprintf("outbound-health-background-%d", lane))
	}
	return tags
}

func appendPolicyExceptions(rules []any, policy BasePolicy, inbounds []string, graph map[GraphRouteKey]bool) []any {
	base := map[string]any{"type": "field", "inboundTag": inbounds, "outboundTag": "direct-wan"}
	if len(policy.SourceCIDRs) > 0 {
		base["sourceIP"] = policy.SourceCIDRs
	}
	for _, group := range policy.Rules {
		key := GraphRouteKey{Policy: policy.ID, Rule: group.ID}
		groupBase := make(map[string]any, len(base)+1)
		for name, value := range base {
			groupBase[name] = value
		}
		if !applyRuleConditions(groupBase, group, inbounds) {
			continue
		}
		groupBase["ruleTag"] = "xroute/" + policy.ID + "/" + group.ID
		delete(groupBase, "outboundTag")
		if group.Action == "direct" {
			groupBase["outboundTag"] = "direct-wan"
		} else if group.Action == "block" {
			groupBase["outboundTag"] = "block"
		} else if group.PoolID != "" {
			groupBase["balancerTag"] = "resproxy-" + group.PoolID
			if group.FallbackToList {
				fallback := []string{"resproxy-" + policy.ID}
				if group.AllowsPoolWAN() {
					fallback = append(fallback, WANFallbackTag(group.PoolID))
				}
				groupBase["fallbackBalancerTags"] = fallback
			} else if group.AllowsPoolWAN() {
				groupBase["balancerTag"] = WANFallbackTag(group.PoolID)
			}
		} else {
			groupBase["balancerTag"] = policy.ProxyTrafficTag()
			if group.OutageAction == "wan" {
				groupBase["balancerTag"] = WANFallbackTag(policy.ID)
			}
		}
		if len(group.Domains)+len(group.ExternalDomains)+len(group.CountryDomains)+len(group.ServiceDomains) > 0 {
			match := make(map[string]any, len(groupBase)+1)
			for name, value := range groupBase {
				match[name] = value
			}
			values := make([]string, 0, len(group.Domains)+len(group.CountryDomains)+len(group.ServiceDomains))
			for _, value := range slices.Concat(group.Domains, group.ExternalDomains) {
				if !strings.Contains(value, ":") {
					value = "domain:" + value
				}
				values = append(values, value)
			}
			values = append(values, group.CountryDomains...)
			values = append(values, group.ServiceDomains...)
			match["domain"] = values
			rules = appendGraphMatch(rules, match, key, graph)
		}
		if group.CountryGeoIP != "" {
			match := make(map[string]any, len(groupBase)+1)
			for name, value := range groupBase {
				match[name] = value
			}
			match["ip"] = []string{group.CountryGeoIP}
			rules = appendGraphMatch(rules, match, key, graph)
		}
		if len(group.CIDRs)+len(group.ExternalCIDRs)+len(group.CountryCIDRs) > 0 {
			for _, is4 := range []bool{true, false} {
				values := []string{}
				for _, value := range slices.Concat(group.CIDRs, group.ExternalCIDRs, group.CountryCIDRs) {
					if netip.MustParsePrefix(value).Addr().Is4() == is4 {
						values = append(values, value)
					}
				}
				if len(values) > 0 {
					match := make(map[string]any, len(groupBase)+1)
					for name, value := range groupBase {
						match[name] = value
					}
					match["ip"] = values
					rules = appendGraphMatch(rules, match, key, graph)
				}
			}
		}
		if len(group.ServiceUDPCIDRs) > 0 && group.Network != "tcp" {
			match := maps.Clone(groupBase)
			match["network"] = "udp"
			match["ip"] = group.ServiceUDPCIDRs
			rules = appendGraphMatch(rules, match, key, graph)
		}
		for _, service := range group.ServicePortMatches {
			if group.Network != "" && group.Network != "tcp,udp" && group.Network != service.Network {
				continue
			}
			ports := intersectServicePorts(group.Ports, service.Ports)
			if ports == "" {
				continue
			}
			match := maps.Clone(groupBase)
			match["network"], match["port"], match["ip"] = service.Network, ports, service.CIDRs
			rules = appendGraphMatch(rules, match, key, graph)
		}
		if len(group.Domains)+len(group.CountryDomains)+len(group.ServiceDomains)+len(group.CIDRs)+len(group.CountryCIDRs)+len(group.ServiceUDPCIDRs)+len(group.ServicePortMatches) == 0 && group.ExternalKey == "" && !group.UseGeosite && !group.UseGeoIP && len(group.ServicePacks) == 0 {
			rules = appendGraphMatch(rules, groupBase, key, graph)
		}

	}
	return rules
}
