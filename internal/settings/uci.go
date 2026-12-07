package settings

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/health"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type Getter func(context.Context, string) (string, error)

type Config struct {
	URLTestPlanningMode  string
	Enabled              bool
	RouteEnabled         bool
	LANInterface         string
	Capture              capture.Policy
	SubscriptionURL      string
	ProviderID           string
	UpdateMode           string
	UpdateSeconds        int
	MaxNodes             int
	RulesetUpdateMode    string
	RulesetUpdateSeconds int
	DNSMode              string
	DNSHandoffConfirmed  bool
	DNSProxyURL          string
	DNSDirectURL         string
	DNSPort              int
	Subscriptions        []Subscription
	Cascades             []Cascade   `json:",omitempty"`
	SystemVPNs           []SystemVPN `json:",omitempty"`
	RuleGroups           []xray.RouteRule
	RuleFeeds            map[string]string `json:",omitempty"`
	Base                 xray.BaseConfig
	Policies             []Policy
}

type Subscription struct {
	Kind          string
	InputRef      string // Digest only; manual URI/profile bytes stay in private storage.
	UpdateTime    string
	ID            string
	URL           string
	UpdateMode    string
	UpdateSeconds int
	MaxNodes      int
	FetchVia      string
}

type Policy struct {
	ID                   string
	Mode                 string
	ConnectionTarget     string           `json:",omitempty"`
	BackupConnection     string           `json:",omitempty"`
	BackupSelectionOrder []string         `json:",omitempty"`
	BackupNodeFilter     selection.Filter `json:",omitzero"`
	BackupMode           string           `json:",omitempty"`
	SelectionOrder       []string
	NodeFilter           selection.Filter
	RuleRefs             []string
	WANFallback          bool // Derived from referenced rules; no route-list setting.
	EgressPool           bool `json:",omitzero"`
	SourceCIDRs          []string
	SourceMACs           []string `json:",omitempty"`
	Health               health.Policy
}

func UCIGet(ctx context.Context, key string) (string, error) {
	output, err := exec.CommandContext(ctx, "/sbin/uci", "-q", "get", key).Output()
	return strings.TrimSpace(string(output)), err
}

// ReadUCI must never publish a partially read configuration after cancellation.
func ReadUCI(ctx context.Context, get Getter) (Config, error) {
	if get == nil {
		return Config{}, errors.New("UCI getter is required")
	}
	var interrupted error
	config, err := readUCI(ctx, func(ctx context.Context, key string) (string, error) {
		value, readErr := get(ctx, key)
		if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
			interrupted = readErr
		}
		return value, readErr
	})
	if ctx.Err() != nil {
		return Config{}, fmt.Errorf("read UCI configuration: %w", ctx.Err())
	}
	if interrupted != nil {
		return Config{}, fmt.Errorf("read UCI configuration: %w", interrupted)
	}
	return config, err
}

func readUCI(ctx context.Context, get Getter) (Config, error) {
	if get == nil {
		return Config{}, errors.New("UCI getter is required")
	}
	read := func(key string) string {
		value, _ := get(ctx, "resproxy.main."+key)
		return strings.TrimSpace(value)
	}
	config := Config{
		Enabled: read("enabled") == "1", SubscriptionURL: read("subscription_url"),
		RouteEnabled: read("route_enabled") == "1",
		ProviderID:   read("provider_id"), UpdateMode: read("update_mode"), UpdateSeconds: 1800, MaxNodes: 0,
		Base: xray.DefaultBaseConfig(),
	}
	config.URLTestPlanningMode = read("urltest_planning_mode")
	switch config.URLTestPlanningMode {
	case "", "fresh-paired", "isolated-paired", "route-paired":
	default:
		return Config{}, errors.New("urltest_planning_mode must be fresh-paired, route-paired or isolated-paired")
	}
	if config.ProviderID == "" {
		config.ProviderID = "primary"
	}
	if config.UpdateMode == "" {
		config.UpdateMode = "automatic"
	}
	if config.UpdateMode != "automatic" && config.UpdateMode != "manual" {
		return Config{}, errors.New("update mode must be automatic or manual")
	}
	// Use OpenWrt's LAN configuration; this package has no separate device choice.
	if config.RouteEnabled {
		device, err := get(ctx, "network.lan.device")
		if err != nil {
			return Config{}, fmt.Errorf("read OpenWrt LAN device: %w", err)
		}
		config.LANInterface = strings.TrimSpace(device)
		if !regexp.MustCompile("^[A-Za-z0-9_.:-]{1,15}$").MatchString(config.LANInterface) {
			return Config{}, errors.New("invalid OpenWrt LAN device")
		}
	}
	var err error
	config.Capture, err = capture.New(read("ipv6_mode"), strings.Fields(read("bypass_cidrs")))
	if err != nil {
		return Config{}, fmt.Errorf("capture settings: %w", err)
	}
	config.Capture.BlockPing = read("block_ping") == "1"
	if config.UpdateSeconds, err = integer(read("update_interval_seconds"), 1800, 300, 86400); err != nil {
		return Config{}, fmt.Errorf("update interval: %w", err)
	}
	// Historical max_nodes values no longer truncate an imported subscription.
	config.MaxNodes = 0
	// Rules are always refreshed automatically. Legacy manual UCI values must
	// not silently leave selected routing catalogs stale after an upgrade.
	config.RulesetUpdateMode = "automatic"
	if config.RulesetUpdateSeconds, err = integer(read("ruleset_update_interval_seconds"), 86400, 3600, 604800); err != nil {
		return Config{}, fmt.Errorf("ruleset update interval: %w", err)
	}
	config.DNSMode = read("dns_mode")
	if config.DNSMode == "" {
		// Preserve the DNS behavior of older installations that did not have
		// this option. Fresh installs receive an explicit managed-DNS default
		// from files/resproxy.config instead.
		config.DNSMode = "system"
	}
	if config.DNSMode != "proxy-fallback-wan" && config.DNSMode != "proxy-only" && config.DNSMode != "system" {
		return Config{}, errors.New("invalid LAN DNS mode")
	}
	// Legacy global fallback must not override the per-rule outage policy.
	if config.DNSMode == "proxy-fallback-wan" {
		config.DNSMode = "proxy-only"
	}
	handoff := read("dns_handoff_confirmed")
	if handoff != "" && handoff != "0" && handoff != "1" {
		return Config{}, errors.New("invalid DNS handoff confirmation")
	}
	config.DNSHandoffConfirmed = handoff == "1"
	config.DNSProxyURL, err = resolveDNSProvider(read("dns_proxy_protocol"), read("dns_proxy_provider"), read("dns_proxy_url"), false)
	if err != nil {
		return Config{}, fmt.Errorf("dns_proxy_provider: %w", err)
	}
	config.DNSDirectURL, err = resolveDNSProvider(read("dns_direct_protocol"), read("dns_direct_provider"), read("dns_direct_url"), true)
	if err != nil {
		return Config{}, fmt.Errorf("dns_direct_provider: %w", err)
	}
	if config.DNSPort, err = integer(read("dns_port"), 1053, 1024, 65535); err != nil {
		return Config{}, fmt.Errorf("dns_port: %w", err)
	}
	if config.DNSMode != "system" {
		config.Base.ManagedDNSPort = config.DNSPort
		config.Capture.ProtocolDNS = true
	}
	seenSources := map[string]bool{}
	sourceNamePattern := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 _-]{0,31}$`)
	for index := 0; index < 16; index++ {
		section := fmt.Sprintf("resproxy.@subscription[%d].", index)
		id, sectionErr := get(ctx, section+"id")
		if sectionErr != nil {
			break
		}
		readSource := func(key string) string {
			value, _ := get(ctx, section+key)
			return strings.TrimSpace(value)
		}
		source := Subscription{ID: strings.TrimSpace(id), Kind: readSource("kind"), InputRef: readSource("input_ref"), URL: readSource("url"), UpdateMode: readSource("update_mode"), FetchVia: readSource("fetch_via")}
		key := strings.ToLower(source.ID)
		if !sourceNamePattern.MatchString(source.ID) || seenSources[key] {
			return Config{}, fmt.Errorf("subscription %d has invalid or duplicate ID", index+1)
		}
		seenSources[key] = true
		if source.Kind != "" && source.Kind != "subscription" && source.Kind != "manual" {
			return Config{}, fmt.Errorf("source %q has invalid kind", source.ID)
		}
		if source.Kind == "manual" {
			if source.URL != "" || !subscription.InputRef(source.InputRef).Valid() {
				return Config{}, fmt.Errorf("source %q has invalid private input reference", source.ID)
			}
			source.UpdateMode = "manual"
		} else if source.InputRef != "" {
			return Config{}, fmt.Errorf("subscription %q cannot also contain a manual input", source.ID)
		}
		if source.UpdateMode == "" {
			source.UpdateMode = "automatic"
		}
		if source.FetchVia == "" {
			source.FetchVia = "proxy-first"
		}
		if source.UpdateMode != "automatic" && source.UpdateMode != "manual" && source.UpdateMode != "daily" {
			return Config{}, fmt.Errorf("subscription %q has invalid update mode", source.ID)
		}
		if source.UpdateMode == "daily" {
			source.UpdateTime = readSource("update_time")
			if !regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`).MatchString(source.UpdateTime) {
				return Config{}, fmt.Errorf("subscription %q update time must be HH:MM", source.ID)
			}
		}
		if source.FetchVia != "proxy-first" && source.FetchVia != "direct-first" && source.FetchVia != "proxy-only" && source.FetchVia != "direct-only" {
			return Config{}, fmt.Errorf("subscription %q has invalid fetch path", source.ID)
		}
		if source.UpdateSeconds, err = integer(readSource("update_interval_seconds"), 1800, 300, 86400); err != nil {
			return Config{}, fmt.Errorf("subscription %q update interval: %w", source.ID, err)
		}
		source.MaxNodes = 0
		if err := validateSubscriptionURL(source.URL); source.Kind != "manual" && err != nil {
			return Config{}, fmt.Errorf("subscription %q: %w", source.ID, err)
		}
		config.Subscriptions = append(config.Subscriptions, source)
	}
	cascades, err := readCascades(ctx, get)
	if err != nil {
		return Config{}, err
	}
	config.Cascades = cascades
	config.SystemVPNs, err = readSystemVPNs(ctx, get)
	if err != nil {
		return Config{}, err
	}
	for i, c := range config.Cascades {
		if systemVPNID.MatchString(c.Transit) && !knownSystemVPN(c.Transit, config.SystemVPNs) {
			return Config{}, fmt.Errorf("cascade %d references an unknown system VPN", i+1)
		}
		if source, pooled := strings.CutPrefix(c.Transit, CascadeSubscriptionPrefix); pooled &&
			!slices.ContainsFunc(config.Subscriptions, func(sub Subscription) bool { return sub.ID == source }) {
			return Config{}, fmt.Errorf("cascade %d references an unknown entry subscription", i+1)
		}
	}
	if len(config.Subscriptions) == 0 && config.SubscriptionURL != "" {
		config.Subscriptions = []Subscription{{ID: config.ProviderID, URL: config.SubscriptionURL, UpdateMode: config.UpdateMode, UpdateSeconds: config.UpdateSeconds, MaxNodes: config.MaxNodes, FetchVia: "proxy-first"}}
	}
	for _, field := range []struct {
		key string
		to  *int
	}{
		{"api_port", &config.Base.APIPort}, {"transparent_port", &config.Base.TransparentPort},
		{"http_port", &config.Base.HTTPPort}, {"socks_port", &config.Base.SocksPort}, {"probe_base_port", &config.Base.ProbeBasePort},
		{"dns_policy_base_port", &config.Base.DNSPolicyBasePort},
	} {
		if *field.to, err = integer(read(field.key), *field.to, 1024, 65535); err != nil {
			return Config{}, fmt.Errorf("%s: %w", field.key, err)
		}
	}
	config.Base.ProbeBudget, err = integer(read("probe_batch_size"), 10, 0, 64)
	if err != nil {
		return Config{}, fmt.Errorf("probe budget: %w", err)
	}
	if config.Base.ProbeBudget == 0 {
		config.Base.ProbeBudget = 10
	}
	if config.Base.DNSPolicyBasePort == 19100 && config.Base.ProbeBasePort == 19082 && config.Base.ProbeBudget > 16 {
		config.Base.DNSPolicyBasePort = 19200
	}
	servicePorts := []int{config.Base.APIPort, config.Base.TransparentPort, config.Base.HTTPPort, config.Base.SocksPort, 53}
	for lane := 0; lane <= config.Base.ProbeLaneCount(); lane++ {
		servicePorts = append(servicePorts, config.Base.ProbeBasePort+lane)
	}
	for index := 0; index < 8; index++ {
		servicePorts = append(servicePorts, config.Base.DNSPolicyBasePort+index)
	}
	for _, port := range servicePorts {
		if config.DNSPort == port {
			return Config{}, errors.New("LAN DNS port overlaps another service port")
		}
	}
	sharedHistoryLimit, err := integer(read("history_limit_kib"), 2048, 256, 16384)
	if err != nil {
		return Config{}, fmt.Errorf("history RAM budget: %w", err)
	}
	sharedImprovement := read("switch_improvement_ms")
	if _, err := integer(sharedImprovement, 50, 0, 30000); err != nil {
		return Config{}, fmt.Errorf("shared latency improvement: %w", err)
	}
	ruleByID := map[string]xray.RouteRule{}
	inheritRuleOutage := map[string]bool{}
	for index := 0; index < 128; index++ {
		section := fmt.Sprintf("resproxy.@rule[%d].", index)
		id, sectionErr := get(ctx, section+"id")
		if sectionErr != nil {
			break
		}
		readRule := func(key string) string {
			value, _ := get(ctx, section+key)
			return strings.TrimSpace(value)
		}
		rule := xray.RouteRule{ID: strings.TrimSpace(id), Action: readRule("action"), OutageAction: readRule("outage_action"), ProxyOutageAction: readRule("proxy_outage_action"),
			Domains: strings.Fields(readRule("domains")), CIDRs: strings.Fields(readRule("cidrs")),
			Name: readRule("name"), Network: readRule("network"),
			Protocols: strings.Fields(readRule("protocols")), Inbounds: strings.Fields(readRule("inbounds")),
			Ports:   readRule("ports"),
			Country: readRule("country"), ServicePacks: canonicalServicePacks(strings.Fields(readRule("service_packs")))}
		if rule.ProxyOutageAction == "inherit" {
			inheritRuleOutage[rule.ID] = true
			rule.ProxyOutageAction, rule.OutageAction = "", ""
		}
		if address := readRule("list_url"); address != "" {
			key, err := rulesets.ExternalKey(address)
			if err != nil {
				return Config{}, fmt.Errorf("rule group %d: %w", index+1, err)
			}
			if config.RuleFeeds == nil {
				config.RuleFeeds = make(map[string]string)
			}
			config.RuleFeeds[key] = address
			if len(config.RuleFeeds) > rulesets.MaxExternalLists {
				return Config{}, errors.New("too many external rule lists")
			}
			rule.ExternalKey = key
		}
		for i, raw := range rule.Domains {
			value, err := xray.NormalizeRuleDomain(raw)
			if err != nil {
				return Config{}, fmt.Errorf("rule group %d domain: %w", index+1, err)
			}
			rule.Domains[i] = value
		}
		for i, raw := range rule.CIDRs {
			value, err := xray.NormalizeRuleIP(raw)
			if err != nil {
				return Config{}, fmt.Errorf("rule group %d IP: %w", index+1, err)
			}
			rule.CIDRs[i] = value
		}
		geoMode := readRule("geo_mode")
		if rule.Country == "" {
			geoMode = "off" // A hidden LuCI default must not activate Geo rules.
		}
		switch geoMode {
		case "", "off":
		case "geosite":
			rule.UseGeosite = true
		case "geoip":
			rule.UseGeoIP = true
		case "both":
			rule.UseGeosite, rule.UseGeoIP = true, true
		default:
			return Config{}, fmt.Errorf("rule group %d has invalid Geo mode", index+1)
		}
		if err := rule.Validate(); err != nil {
			return Config{}, fmt.Errorf("rule group %d: %w", index+1, err)
		}
		if err := rulesets.ValidateSelection(rule.ServicePacks); err != nil {
			return Config{}, fmt.Errorf("rule group %d service_packs: %w", index+1, err)
		}
		if _, exists := ruleByID[rule.ID]; exists {
			return Config{}, fmt.Errorf("duplicate rule group %q", rule.ID)
		}
		ruleByID[rule.ID] = rule
		config.RuleGroups = append(config.RuleGroups, rule)
	}
	config.Base.Policies = nil
	readSelector := func(section, id string, allowWAN bool) (Policy, error) {
		var err error
		readPolicy := func(key string) string {
			value, _ := get(ctx, section+key)
			return strings.TrimSpace(value)
		}
		policy := Policy{
			ID: strings.TrimSpace(id), Mode: readPolicy("mode"),
			ConnectionTarget: readPolicy("connection_target"),
			SelectionOrder:   strings.Fields(readPolicy("selection_order")),
			NodeFilter: selection.Filter{
				Subscription: readPolicy("selection_source"), Countries: strings.Fields(readPolicy("selection_countries")),
				Protocols: strings.Fields(readPolicy("selection_protocols")), Include: readPolicy("selection_include"), Exclude: readPolicy("selection_exclude"),
			},
			RuleRefs:    strings.Fields(readPolicy("rule_refs")),
			SourceCIDRs: strings.Fields(readPolicy("source_cidrs")),
		}
		for _, raw := range strings.Fields(readPolicy("source_macs")) {
			mac, err := capture.NormalizeSourceMAC(raw)
			if err != nil {
				return Policy{}, fmt.Errorf("policy %q: %w", policy.ID, err)
			}
			policy.SourceMACs = append(policy.SourceMACs, mac)
		}
		if policy.ConnectionTarget != "" && !(allowWAN && policy.ConnectionTarget == "wan") &&
			!knownCascade(policy.ConnectionTarget, config.Cascades) && !knownSystemVPN(policy.ConnectionTarget, config.SystemVPNs) {
			return Policy{}, fmt.Errorf("policy %q references an unknown connection path", policy.ID)
		}
		if err := policy.NodeFilter.Validate(); err != nil {
			return Policy{}, fmt.Errorf("policy %q filter: %w", policy.ID, err)
		}
		if policy.Mode == "" {
			policy.Mode = "best"
		}
		if policy.Mode != "best" && policy.Mode != "priority" {
			return Policy{}, fmt.Errorf("policy %q has invalid mode", policy.ID)
		}
		policy.Health.ActiveLivenessSeconds, err = integer(read("active_liveness_seconds"), 3, 2, 30)
		if err != nil {
			return Policy{}, fmt.Errorf("availability interval: %w", err)
		}
		policy.Health.ActiveCheckSeconds, err = integer(read("active_check_seconds"), 60, 1, 3600)
		if err != nil {
			return Policy{}, fmt.Errorf("latency interval: %w", err)
		}
		policy.Health.ProbeBatchSize, err = integer(read("probe_batch_size"), 10, 0, 64)
		if err != nil {
			return Policy{}, fmt.Errorf("probe budget: %w", err)
		}
		if policy.Health.ProbeBatchSize == 0 {
			policy.Health.ProbeBatchSize = 10
		}
		policy.Health.HistoryLimitKiB = sharedHistoryLimit
		policy.Health.LatencyMeasurement = "https-head-v1"
		improvement := sharedImprovement
		if improvement == "" {
			improvement = readPolicy("switch_improvement_ms")
		}
		policy.Health.SwitchImprovementMS, err = integer(improvement, 50, 0, 30000)
		if err != nil {
			return Policy{}, fmt.Errorf("policy %q latency improvement: %w", policy.ID, err)
		}
		return policy, nil
	}
	poolUsage := map[string]bool{}
	for index := 0; index < 8; index++ {
		section := fmt.Sprintf("resproxy.@policy[%d].", index)
		id, err := get(ctx, section+"id")
		if err != nil || strings.TrimSpace(id) == "" {
			break
		}
		policy, err := readSelector(section, id, true)
		if err != nil {
			return Config{}, err
		}
		rawMode, _ := get(ctx, section+"routing_mode")
		routingMode := strings.TrimSpace(rawMode)
		if routingMode != "" && routingMode != "custom" && routingMode != "selected" && routingMode != "except" {
			return Config{}, fmt.Errorf("policy %q has an invalid routing mode", policy.ID)
		}
		if len(policy.RuleRefs) == 0 && (routingMode == "selected" || routingMode == "except") {
			legacyRefs, _ := get(ctx, section+"rules")
			policy.RuleRefs = strings.Fields(legacyRefs)
		}
		rawFailure, _ := get(ctx, section+"proxy_failure")
		proxyFailure := strings.TrimSpace(rawFailure)
		unmatched, _ := get(ctx, section+"default_egress")
		defaultPool := ""
		if poolIDPattern.MatchString(unmatched) && (routingMode == "" || routingMode == "custom") {
			defaultPool = unmatched
		} else if unmatched != "" && unmatched != "wan" && unmatched != "proxy" {
			return Config{}, fmt.Errorf("policy %q has an invalid default exit", policy.ID)
		}
		var defaultPoolWAN bool
		if defaultPool != "" {
			action, _ := get(ctx, section+"default_pool_failure")
			switch action {
			case "wan":
				defaultPoolWAN = true
			case "", "block":
			default:
				return Config{}, fmt.Errorf("policy %q has an invalid default pool failure action", policy.ID)
			}
		}
		unmatchedWAN := routingMode == "selected" || (routingMode == "" || routingMode == "custom") && unmatched == "wan"
		directWAN := policy.ConnectionTarget == "wan"
		if directWAN {
			// Use the existing direct route decisions. The saved selector is
			// still available when the user switches the profile back to proxy.
			policy.ConnectionTarget = ""
			policy.SelectionOrder = nil
			policy.NodeFilter = selection.Filter{}
			unmatchedWAN = defaultPool == ""
			proxyFailure = "block"
		} else {
			policy.BackupConnection, _ = get(ctx, section+"backup_connection")
			policy.BackupConnection = strings.TrimSpace(policy.BackupConnection)
			if source, ok := strings.CutPrefix(policy.BackupConnection, "subscription:"); ok {
				known := slices.ContainsFunc(config.Subscriptions, func(sub Subscription) bool { return sub.ID == source })
				if !known || policy.ConnectionTarget == "" && source == policy.NodeFilter.Subscription {
					return Config{}, fmt.Errorf("policy %q needs a different configured subscription as backup", policy.ID)
				}
				readBackup := func(key string) string {
					value, _ := get(ctx, section+"backup_"+key)
					return strings.TrimSpace(value)
				}
				if order := readBackup("selection_order"); order != "" {
					policy.BackupSelectionOrder = strings.Fields(order)
				}
				policy.BackupMode = readBackup("mode")
				if policy.BackupMode != "" && policy.BackupMode != "best" && policy.BackupMode != "priority" {
					return Config{}, fmt.Errorf("policy %q has invalid backup mode", policy.ID)
				}
				policy.BackupNodeFilter = selection.Filter{
					Countries: strings.Fields(readBackup("selection_countries")), Protocols: strings.Fields(readBackup("selection_protocols")),
					Include: readBackup("selection_include"), Exclude: readBackup("selection_exclude"),
				}
				if _, _, err := selection.Candidates(nil, policy.BackupSelectionOrder, policy.BackupNodeFilter); err != nil {
					return Config{}, fmt.Errorf("policy %q backup selection: %w", policy.ID, err)
				}
			} else if backup := policy.BackupConnection; backup != "" && (backup == policy.ConnectionTarget ||
				!knownCascade(backup, config.Cascades) && !knownSystemVPN(backup, config.SystemVPNs)) {
				return Config{}, fmt.Errorf("policy %q needs a different configured connection as backup", policy.ID)
			}
		}
		seenRules := map[string]bool{}
		inheritAttachmentOutage := map[string]bool{}
		orderedRules := make([]xray.RouteRule, 0, len(policy.RuleRefs))
		for _, ref := range policy.RuleRefs {
			ruleID, poolID, attached := strings.Cut(ref, "@")
			poolID, fallback, hasFallback := strings.Cut(poolID, "@")
			rule, exists := ruleByID[ruleID]
			override := poolID
			switch override {
			case "wan":
				rule.Action, poolID = "direct", ""
			case "proxy":
				rule.Action, poolID = "proxy", ""
			case "block":
				rule.Action, poolID = "block", ""
			default:
				if explicit, ok := strings.CutPrefix(poolID, "proxy:"); ok {
					rule.Action, poolID = "proxy", explicit
				}
			}
			noPool := override == "wan" || override == "proxy" || override == "block"
			outageOverride := ""
			if poolID != "" && rule.Action == "proxy" {
				switch fallback {
				case "wan", "block":
					outageOverride, fallback, hasFallback = fallback, "", false
				case "list@wan", "list@block":
					outageOverride, fallback = strings.TrimPrefix(fallback, "list@"), "list"
				}
			}
			tryProfile := poolID != "" && (fallback == "list" || fallback == "list@inherit")
			inheritOutage := (fallback == "inherit" && (noPool || poolID != "" && rule.Action == "proxy")) ||
				(fallback == "list@inherit" && tryProfile)
			if !exists || seenRules[ruleID] ||
				attached && !noPool && (poolID == "" || rule.Action != "proxy") ||
				hasFallback && !tryProfile && !inheritOutage {
				return Config{}, fmt.Errorf("policy %q has invalid or duplicate rule reference %q", policy.ID, ref)
			}
			switch routingMode {
			case "selected":
				// Selected routes retain explicit WAN and block actions.
				poolID = ""
			case "except":
				rule.Action, poolID = "direct", ""
			}
			if directWAN && poolID == "" && rule.Action == "proxy" {
				rule.Action = "direct"
			}
			if inheritOutage {
				// A relocated rule follows the destination without rewriting the
				// shared rule definition or its assignments in other profiles.
				inheritAttachmentOutage[ruleID] = true
				rule.ProxyOutageAction, rule.OutageAction = "", ""
			} else if proxyFailure != "" && poolID == "" {
				// Old per-match fallbacks cannot override an explicit profile choice.
				rule.OutageAction = ""
			}
			if poolID != "" {
				rule.PoolID = poolID
				rule.FallbackToList = tryProfile && !directWAN
				if outageOverride != "" {
					rule.OutageAction = outageOverride
					rule.ProxyOutageAction = ""
				}
			}
			seenRules[ruleID] = true
			orderedRules = append(orderedRules, rule)
		}
		if (routingMode == "selected" || routingMode == "except") && proxyFailure == "" {
			// Simple modes send the applicable proxy rules through one selector.
			// Keep an older explicit block when merging exits with different fallback behavior.
			proxyFailure = "block"
			for _, rule := range orderedRules {
				if rule.ProxyOutageAction == "block" || rule.OutageAction == "block" {
					proxyFailure = "block"
					break
				}
				if rule.ProxyOutageAction == "wan" || rule.OutageAction == "wan" {
					proxyFailure = "wan"
				}
			}
			for i := range orderedRules {
				orderedRules[i].OutageAction = ""
			}
		}
		deviceRules, _ := get(ctx, section+"device_rules")
		if deviceRules == "1" && len(policy.SourceCIDRs)+len(policy.SourceMACs) == 0 {
			return Config{}, fmt.Errorf("device rule %q needs a client address", policy.ID)
		}
		useCommon := deviceRules == "1" && unmatched == ""
		basePolicy := xray.BasePolicy{ID: policy.ID, SourceCIDRs: policy.SourceCIDRs, SourceMACs: policy.SourceMACs, Rules: orderedRules, DeviceRules: useCommon,
			UnmatchedWAN: unmatchedWAN || useCommon, DefaultPool: defaultPool, DefaultPoolWAN: defaultPoolWAN, ProxyFailure: proxyFailure}
		outage, err := basePolicy.ProxyOutageBehavior()
		if err != nil {
			return Config{}, err
		}
		// An explicit choice and the same inherited choice have the same
		// runtime policy. Keep the distinction in UCI for the next parse.
		basePolicy.ProxyFailure = outage
		for i := range basePolicy.Rules {
			rule := &basePolicy.Rules[i]
			if rule.PoolID == "" {
				continue
			}
			if inheritRuleOutage[rule.ID] || inheritAttachmentOutage[rule.ID] {
				rule.ProxyOutageAction = outage
			}
			poolUsage[rule.PoolID] = poolUsage[rule.PoolID] || rule.AllowsPoolWAN()
		}
		if defaultPool != "" {
			poolUsage[defaultPool] = poolUsage[defaultPool] || defaultPoolWAN
		}
		policy.WANFallback = basePolicy.HasWANFallback()
		config.Policies = append(config.Policies, policy)
		config.Base.Policies = append(config.Base.Policies, basePolicy)
	}
	if len(config.Policies) == 0 {
		if config.Enabled && config.RouteEnabled {
			return Config{}, errors.New("configure a route list before enabling LAN routing")
		}
		fallback := Policy{ID: "main", Mode: "best", Health: health.Policy{HistoryLimitKiB: sharedHistoryLimit, ActiveLivenessSeconds: 3, ActiveCheckSeconds: 60, ProbeBatchSize: 10, SwitchImprovementMS: 50, LatencyMeasurement: "https-head-v1"}}
		for _, field := range []struct {
			key      string
			to       *int
			min, max int
		}{
			{"active_liveness_seconds", &fallback.Health.ActiveLivenessSeconds, 2, 30},
			{"active_check_seconds", &fallback.Health.ActiveCheckSeconds, 1, 3600},
			{"probe_batch_size", &fallback.Health.ProbeBatchSize, 0, 64},
			{"switch_improvement_ms", &fallback.Health.SwitchImprovementMS, 0, 30000},
		} {
			if *field.to, err = integer(read(field.key), *field.to, field.min, field.max); err != nil {
				return Config{}, fmt.Errorf("shared %s: %w", field.key, err)
			}
		}
		if fallback.Health.ProbeBatchSize == 0 {
			fallback.Health.ProbeBatchSize = 10
		}
		config.Policies = []Policy{fallback}
		config.Base.Policies = []xray.BasePolicy{{ID: "main"}}
	}
	seenPools := map[string]bool{}
	for index := 0; index <= xray.MaxEgressPools; index++ {
		section := fmt.Sprintf("resproxy.@pool[%d].", index)
		id, err := get(ctx, section+"id")
		if err != nil {
			break
		}
		id = strings.TrimSpace(id)
		if index == xray.MaxEgressPools || !poolIDPattern.MatchString(id) || seenPools[id] {
			return Config{}, errors.New("invalid or duplicate egress pool, or too many pools")
		}
		seenPools[id] = true
		wan, used := poolUsage[id]
		if !used {
			continue
		}
		pool, err := readSelector(section, id, false)
		if err != nil {
			return Config{}, err
		}
		if len(pool.SourceCIDRs)+len(pool.SourceMACs)+len(pool.RuleRefs) != 0 {
			return Config{}, errors.New("egress pools cannot assign clients or contain rules")
		}
		pool.EgressPool, pool.WANFallback = true, wan
		config.Policies = append(config.Policies, pool)
		config.Base.Policies = append(config.Base.Policies, xray.BasePolicy{ID: id, EgressPool: true, PoolWAN: wan})
		delete(poolUsage, id)
	}
	if len(poolUsage) != 0 {
		return Config{}, errors.New("a route list references an unknown egress pool")
	}
	config.Base.DefaultPolicy = config.Policies[0].ID
	config.Base.PackagePolicy = strings.TrimSpace(read("package_policy"))
	// Explicit device lists override the unscoped list regardless of UCI order.
	hasDefault := false
	for _, policy := range config.Base.Policies {
		if !policy.EgressPool && !policy.Scoped() {
			config.Base.DefaultPolicy = policy.ID
			hasDefault = true
			break
		}
	}
	if target, direct := strings.CutPrefix(config.Base.PackagePolicy, "path:"); direct {
		id := "xroute-packages"
		for slices.ContainsFunc(config.Policies, func(policy Policy) bool { return policy.ID == id }) {
			id += "-x"
		}
		policy := Policy{ID: id, Mode: "priority", Health: config.Policies[0].Health}
		if source, isSource := strings.CutPrefix(target, "subscription:"); isSource {
			if !slices.ContainsFunc(config.Subscriptions, func(sub Subscription) bool { return sub.ID == source }) {
				return Config{}, errors.New("system packages reference an unknown source")
			}
			policy.SelectionOrder = []string{"all:*"}
			policy.NodeFilter.Subscription = source
		} else {
			if !knownCascade(target, config.Cascades) && !knownSystemVPN(target, config.SystemVPNs) {
				return Config{}, errors.New("system packages reference an unknown connection path")
			}
			policy.ConnectionTarget = target
		}
		config.Policies = append(config.Policies, policy)
		config.Base.Policies = append(config.Base.Policies, xray.BasePolicy{ID: id, PackageOnly: true, ProxyFailure: "block"})
	}
	for i := 8; i < len(config.Base.Policies); i++ {
		if config.DNSPort == config.Base.DNSPolicyBasePort+i {
			return Config{}, errors.New("LAN DNS port overlaps an additional Xray policy")
		}
	}
	if err := config.Base.Validate(); err != nil {
		return Config{}, err
	}
	// Without an explicit all-device list, leave unmatched clients on their
	// normal WAN path instead of treating the first scoped list as global.
	config.Capture.SourceScopes = config.Base.SourceProfileScopes()
	config.Capture.OnlyScoped = !hasDefault && len(config.Capture.SourceScopes) != 0
	if !hasDefault && len(config.Capture.SourceScopes) == 0 {
		for _, policy := range config.Base.Policies {
			if !policy.EgressPool {
				config.Capture.ClientCIDRs = append(config.Capture.ClientCIDRs, policy.SourceCIDRs...)
			}
		}
	}
	if config.SubscriptionURL != "" {
		if err := validateSubscriptionURL(config.SubscriptionURL); err != nil {
			return Config{}, err
		}
	}
	return config, nil
}

var poolIDPattern = regexp.MustCompile(`^pool-[a-z0-9-]{1,24}$`)

func validateSubscriptionURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return errors.New("subscription URL must be HTTPS without URL user-info")
	}
	return nil
}

var dnsPresets = map[string]map[string]string{
	"doh": {
		"cloudflare": "https://cloudflare-dns.com/dns-query",
		"google":     "https://dns.google/dns-query",
		"yandex":     "https://common.dot.dns.yandex.net/dns-query",
		"quad9":      "https://dns.quad9.net/dns-query",
		"adguard":    "https://dns.adguard-dns.com/dns-query",
	},
	"dot": {
		"cloudflare": "tls://one.one.one.one:853",
		"google":     "tls://dns.google:853",
		"yandex":     "tls://common.dot.dns.yandex.net:853",
		"quad9":      "tls://dns.quad9.net:853",
		"adguard":    "tls://dns.adguard-dns.com:853",
	},
	"tcp": {
		"cloudflare": "tcp://1.1.1.1:53",
		"google":     "tcp://8.8.8.8:53",
		"yandex":     "tcp://77.88.8.8:53",
		"quad9":      "tcp://9.9.9.9:53",
		"adguard":    "tcp://94.140.14.14:53",
	},
	"udp": {
		"cloudflare": "udp://1.1.1.1:53",
		"google":     "udp://8.8.8.8:53",
		"yandex":     "udp://77.88.8.8:53",
		"quad9":      "udp://9.9.9.9:53",
		"adguard":    "udp://94.140.14.14:53",
	},
	"dns": {
		"cloudflare": "dns://1.1.1.1:53",
		"google":     "dns://8.8.8.8:53",
		"yandex":     "dns://77.88.8.8:53",
		"quad9":      "dns://9.9.9.9:53",
		"adguard":    "dns://94.140.14.14:53",
	},
}

// An absent protocol/provider is a legacy DoH configuration. Preserve its
// custom URL instead of changing an existing user's resolver on upgrade.
func resolveDNSProvider(protocol, provider, customURL string, direct bool) (string, error) {
	if provider == "isp" {
		if !direct {
			return "", errors.New("ISP DNS is available only through WAN")
		}
		return dnsproxy.WANResolverURL, nil
	}
	if protocol == "" {
		protocol = "doh"
	}
	if direct && (protocol == "tcp" || protocol == "udp") {
		protocol = "dns"
	}
	if protocol == "udp" && !direct {
		return "", errors.New("plain UDP is not available through the Xray HTTP proxy")
	}
	presets, ok := dnsPresets[protocol]
	if !ok {
		return "", fmt.Errorf("unknown DNS protocol %q", protocol)
	}
	endpoint := customURL
	if provider == "" || provider == "custom" {
		if endpoint == "" && protocol == "doh" {
			endpoint = "https://1.1.1.1/dns-query"
		}
	} else {
		endpoint = presets[provider]
		if endpoint == "" {
			return "", fmt.Errorf("unknown DNS provider %q", provider)
		}
		if direct && protocol == "doh" && provider == "cloudflare" {
			// The IP endpoint also avoids resolving the resolver's hostname
			// before handing router DNS over to this service.
			endpoint = "https://1.1.1.1/dns-query"
		}
	}
	parsed, err := dnsproxy.ParseEndpoint(endpoint, direct)
	if err != nil {
		return "", err
	}
	if direct && protocol == "dns" && (parsed.Protocol == "tcp" || parsed.Protocol == "udp") {
		value, err := url.Parse(endpoint)
		if err != nil {
			return "", err
		}
		value.Scheme = "dns"
		return value.String(), nil
	}
	if parsed.Protocol != protocol {
		return "", fmt.Errorf("DNS address protocol must be %s", protocol)
	}
	return endpoint, nil
}

func integer(raw string, fallback, minimum, maximum int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < minimum || value > maximum {
		return 0, fmt.Errorf("expected integer from %d to %d", minimum, maximum)
	}
	return value, nil
}

func decimal(raw string, fallback, minimum, maximum float64) (float64, error) {
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || value < minimum || value > maximum || value != value {
		return 0, fmt.Errorf("expected number from %g to %g", minimum, maximum)
	}
	return value, nil
}

func boolean(raw string, fallback bool) (bool, error) {
	switch raw {
	case "":
		return fallback, nil
	case "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, errors.New("expected 0 or 1")
	}
}
