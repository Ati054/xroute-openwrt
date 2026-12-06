// Package dnsproxy serves LAN DNS without changing the router's system DNS.
// The daemon installs an input guard before opening the listener: only the
// configured LAN bridge and loopback may reach it, independently of fw4 zones.
package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/geoipasset"
	"github.com/Ati054/xroute-openwrt/internal/healthcontract"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/geodata/strmatcher"
)

const maxDNSMessage = 4096
const blockedByRule = "!blocked"

type Policy struct {
	ProxyOutageAction        string
	UnmatchedWAN             bool   `json:",omitzero"`
	DefaultPool              string `json:",omitzero"`
	DefaultPoolWAN           bool   `json:",omitzero"`
	DefaultPoolGraph         string `json:",omitzero"`
	CommonPolicy             string `json:",omitzero"`
	ID                       string
	SourceCIDRs              []string
	SourceMACs               []string `json:",omitempty"`
	EgressPool               bool     `json:",omitzero"`
	Rules                    []Rule
	DirectDomains            []string
	DirectServiceExpressions []string
	RUZoneMode               string
	GraphPath                string `json:",omitzero"` // TCP selector alias from the applied graph layout.
	Suspended                bool   `json:",omitzero"` // Stop new external DNS for a policy during a routing transition.
}

type Rule struct {
	Action         string
	OutageAction   string
	Domains        []string
	PoolID         string `json:",omitzero"`
	FallbackToList bool   `json:",omitzero"`
	GraphPath      string `json:",omitzero"`
}

type Config struct {
	Routes            *dnsroute.Registry  // confirmed in-process production routes
	PathPinner        dnsroute.PathPinner `json:"-"` // nonnil requires exact immutable path dialing
	TrustLocalRelay   bool                // Accept bounded PROXY-v2 datagrams only from loopback.
	Port              int
	ProxyPort         int
	PolicyProxyPorts  map[string]int // one local Xray HTTP inbound per route list
	ProfilePorts      map[int]string // destination port assigned by LAN capture
	ProxyURL          string
	DirectURL         string
	DirectBootstrapIP string                                    // resolved before taking over router DNS
	DirectBootstrap   DirectBootstrap                           `json:"-"`
	WANNameservers    func(context.Context) ([]Endpoint, error) `json:"-"` // nil uses active netifd WAN connections
	WANChanges        <-chan struct{}                           `json:"-"` // netifd interface notifications, coalesced by the controller
	Mode              string                                    // proxy-only or proxy-fallback-wan
	DefaultPolicy     string
	Policies          []Policy
	HealthStatePath   string
	GenerationPath    string
	StatusPath        string
}

type server struct {
	routeMu               sync.Mutex
	routeClients          map[string]routeClient
	generationStarted     string
	generationPolicies    []Policy
	activeResolvers       atomic.Pointer[resolverSet]
	resolverRevision      atomic.Uint64
	workers               sync.WaitGroup
	config                Config
	proxy                 *http.Client
	policyProxies         map[string]*http.Client
	profileTopology       atomic.Pointer[dnsProfileTopology]
	direct                *http.Client
	directAddress         string
	directTCPPreferred    dnsTransportPreference
	prefixes              []policyPrefix
	matcherMu             sync.RWMutex
	matchers              map[string]domainMatcher
	assignments           *policyAssignments
	stateMu               sync.RWMutex
	ruleWANActive         map[string]bool
	proxySelections       map[string]string
	stateValid            bool
	stateFileInfo         os.FileInfo
	stateLease            time.Time
	requestsOnce          sync.Once
	dnsRequests           *dnsRequests
	clientMemory          *memoryGate
	requestBudget         int64
	clientBudget          int64
	udpBufferBytes        int
	cacheMu               sync.Mutex
	cache                 map[string]*cacheEntry
	cacheHead             *cacheEntry
	cacheTail             *cacheEntry
	cacheBytes            int64
	cacheBudget           int64
	cacheEvictions        uint64
	activeQueries         atomic.Int64
	tcpClients            atomic.Int64
	queries               atomic.Uint64
	proxyUse              atomic.Uint64
	directUse             atomic.Uint64
	fallbackUse           atomic.Uint64
	cacheHits             atomic.Uint64
	localUse              atomic.Uint64
	unsupportedOpcode     atomic.Uint64
	failures              atomic.Uint64
	dnsFailures           atomic.Uint64
	failureInvalidQuery   atomic.Uint64
	invalidQueryReasons   [queryFailureCount]atomic.Uint64
	rejectedHeaders       rejectedHeaders
	failureLocal          atomic.Uint64
	failureRouteNotReady  atomic.Uint64
	failureRouteBlocked   atomic.Uint64
	failureRouteChanged   atomic.Uint64
	failureEndpoint       atomic.Uint64
	wanDNSUnavailable     [wanDNSUnavailableReasonCount]atomic.Uint64
	failureQueue          atomic.Uint64
	failureSubmission     atomic.Uint64
	failureRelay          atomic.Uint64
	upstreamTimeouts      atomic.Uint64
	upstreamTransport     atomic.Uint64
	upstreamInvalid       atomic.Uint64
	upstreamHTTPStatus    atomic.Int64
	upstreamExchanges     atomic.Uint64
	upstreamTimeoutPhases [5]atomic.Uint64
	upstreamErrors        upstreamFailureDiagnostics
	wanDNS                *wanDNSState
}

type cacheEntry struct {
	key      string
	prev     *cacheEntry
	next     *cacheEntry
	bytes    int64
	response []byte
	TTLs     []ttlField
	stored   time.Time
	expires  time.Time
}

type ttlField struct {
	offset int
	value  uint32
}

type policyPrefix struct {
	id     string
	prefix netip.Prefix
}

type domainMatcher struct {
	assets           []geodata.DomainMatcher
	compact          *strmatcher.MphMatcherGroup
	proxyWAN         bool
	unmatchedWAN     bool
	defaultPool      string
	defaultPoolWAN   bool
	defaultPoolGraph string
	commonPolicy     string
	graph            string
	ordered          []domainActionRule
	exact            map[string]bool
	suffixes         map[string]bool
	keywords         []string
	patterns         []*regexp.Regexp
}

type domainActionRule struct {
	action         string
	outageAction   string
	pool           string
	fallbackToList bool
	graph          string
	matcher        domainMatcher
}

// Start binds UDP and TCP before returning, so LAN capture cannot be enabled
// with a missing DNS listener. Closing the returned function releases both.
func Start(ctx context.Context, config Config) (func(), func([]Policy) error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	prepared, err := Prepare(config)
	if err != nil {
		return nil, nil, err
	}
	return prepared.Start(ctx)
}

// Prepared owns compiled routing but no sockets or running workers.
type Prepared struct {
	server         *server
	started        atomic.Bool
	stageProfiles  func(context.Context, map[string]int, map[int]string) (func(), error)
	retireProfiles func(map[string]int, map[int]string)
}

// Prepare can overlap an external resolver's shutdown. It neither binds the
// listener nor changes system DNS; Start still confirms both sockets first.
func Prepare(config Config) (*Prepared, error) {
	if err := validateGraphDNSPaths(config, config.Policies); err != nil {
		return nil, err
	}
	if config.PathPinner != nil {
		if config.Routes == nil {
			return nil, errors.New("exact DNS paths require the live route registry")
		}
		for _, policy := range config.Policies {
			port := config.proxyPolicyPort(policy.ID)
			if port < 1024 || port > 65535 {
				return nil, errors.New("exact DNS path has no dedicated local inbound")
			}
		}
		port := config.proxyPolicyPort(config.DefaultPolicy)
		if port < 1024 || port > 65535 {
			return nil, errors.New("exact default DNS path has no dedicated local inbound")
		}
	}
	if config.Port < 1024 || config.Port > 65535 || config.ProxyPort < 1024 || config.ProxyPort > 65535 ||
		config.DefaultPolicy == "" || (config.Mode != "proxy-only" && config.Mode != "proxy-fallback-wan") {
		return nil, errors.New("invalid DNS listener configuration")
	}
	if _, err := ParseEndpoint(config.ProxyURL, false); err != nil {
		return nil, err
	}
	if _, err := ParseEndpoint(config.DirectURL, true); err != nil {
		return nil, err
	}
	directEndpoint, _ := ParseEndpoint(config.DirectURL, true)
	if config.DirectBootstrapIP != "" && net.ParseIP(config.DirectBootstrapIP) == nil {
		return nil, errors.New("invalid direct DNS bootstrap IP")
	}
	matchers, err := compilePolicyMatchers(config.Policies)
	if err != nil {
		return nil, err
	}
	assignments, err := buildPolicyAssignments(config.Policies)
	if err != nil {
		return nil, err
	}
	proxyTransport := proxyHTTPTransport(config.ProxyPort)
	direct, directAddress := newDirectResolver(directEndpoint, config.DirectBootstrapIP)
	totalRAM := resources.CurrentBudget().Total
	s := &server{config: config,
		proxy:              newDoHClient(proxyTransport),
		direct:             direct,
		directAddress:      directAddress,
		generationPolicies: config.Policies,
		policyProxies:      make(map[string]*http.Client),
		cache:              make(map[string]*cacheEntry),
		cacheBudget:        dnsCacheBudget(totalRAM),
		requestBudget:      dnsWorkBudget(totalRAM),
		clientBudget:       dnsWorkBudget(totalRAM),
		matchers:           matchers,
		assignments:        assignments,
		prefixes:           assignments.prefixes,
	}
	s.clientMemory = newMemoryGate(s.clientBudget, dnsClientMemory)
	if config.DirectBootstrap.upstream == config.DirectURL && config.DirectBootstrap.transportKnown {
		s.directTCPPreferred.remember(config.DirectBootstrap.tcpPreferred, config.DirectBootstrap.transportRTT)
	}
	if directEndpoint.Protocol == "wan" || config.WANChanges != nil {
		lookup := config.WANNameservers
		if lookup == nil {
			lookup = discoverWANDNS
		}
		s.wanDNS = &wanDNSState{lookup: lookup}
		if config.DirectBootstrap.upstream == config.DirectURL && config.DirectBootstrap.wan != nil {
			s.wanDNS.current.Store(config.DirectBootstrap.wan)
		}
	}
	for _, policy := range config.Policies {
		port := config.proxyPolicyPort(policy.ID)
		if policy.EgressPool && port == 0 {
			return nil, errors.New("egress pool has no dedicated DNS inbound")
		}
		if port != 0 {
			if port < 1024 || port > 65535 {
				return nil, fmt.Errorf("invalid DNS proxy port for %s", policy.ID)
			}
			transport := proxyHTTPTransport(port)
			s.policyProxies[policy.ID] = newDoHClient(transport)
		}
	}
	return &Prepared{server: s}, nil
}

// Start consumes a preparation once and returns only after UDP and TCP bind.
func (prepared *Prepared) Start(ctx context.Context) (func(), func([]Policy) error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if prepared == nil || prepared.server == nil || !prepared.started.CompareAndSwap(false, true) {
		return nil, nil, errors.New("DNS preparation already consumed")
	}
	s := prepared.server
	config := s.config
	retryWANDiscovery := config.DirectURL == WANResolverURL && s.wanDNS.refresh(ctx) != nil
	var topologyMu sync.Mutex
	listeners := make(map[int]func())
	ports := []int{config.Port}
	for port := range config.ProfilePorts {
		ports = append(ports, port)
	}
	bound := make([]dnsSocketPair, 0, len(ports))
	closeListeners := func() {
		for _, pair := range bound {
			pair.close()
		}
	}
	for i, port := range ports {
		pair, err := bindDNSPort(ctx, port)
		if err != nil {
			closeListeners()
			return nil, nil, err
		}
		bound = append(bound, pair)
		if i == 0 {
			s.udpBufferBytes = configureUDPQueue(pair.udp, s.requestBudget)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	var unsubscribe func()
	if config.Routes != nil {
		unsubscribe = config.Routes.Subscribe(s.routeChanged)
	}
	var once sync.Once
	// Listener loops count as workers before Wait begins; their accepted jobs
	// cannot race WaitGroup.Add against an empty counter during shutdown.
	startListener := func(port int, pair dnsSocketPair) {
		listenerCtx, stop := context.WithCancel(ctx)
		listeners[port] = func() { stop(); pair.close() }
		s.serveDNSPair(listenerCtx, pair)
	}
	for i, pair := range bound {
		startListener(ports[i], pair)
	}
	s.workers.Add(1)
	go func() { defer s.workers.Done(); s.watchState(ctx) }()
	if s.wanDNS != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.wanDNS.watch(ctx, config.WANChanges, retryWANDiscovery)
		}()
	}
	if config.StatusPath != "" {
		s.workers.Add(1)
		go func() { defer s.workers.Done(); s.writeStatus(ctx) }()
	}
	closeAll := func() {
		once.Do(func() {
			cancel()
			if unsubscribe != nil {
				unsubscribe()
			}
			topologyMu.Lock()
			for _, stop := range listeners {
				stop()
			}
			topologyMu.Unlock()
			s.requests().close()
			s.workers.Wait()
			s.closeRouteClients()
			s.proxy.CloseIdleConnections()
			s.resolvers().direct.CloseIdleConnections()
			for _, client := range s.policyProxies {
				client.CloseIdleConnections()
			}
			if current := s.profileTopology.Load(); current != nil {
				for _, client := range current.clients {
					client.CloseIdleConnections()
				}
			}
		})
	}
	if err := s.publishGeneration(config.Policies, s.resolvers()); err != nil {
		closeAll()
		return nil, nil, err
	}
	prepared.stageProfiles = func(request context.Context, proxyPorts map[string]int, profilePorts map[int]string) (func(), error) {
		topologyMu.Lock()
		defer topologyMu.Unlock()
		if err := errors.Join(ctx.Err(), request.Err()); err != nil {
			return nil, err
		}
		previous := s.currentProfileTopology()
		next, addedClients, err := previous.withProfiles(proxyPorts, profilePorts)
		if err != nil {
			return nil, err
		}
		fresh := make(map[int]dnsSocketPair)
		for port := range profilePorts {
			if _, exists := previous.scopes[port]; exists {
				continue
			}
			pair, err := bindDNSPort(request, port)
			if err != nil {
				for _, pair := range fresh {
					pair.close()
				}
				return nil, err
			}
			fresh[port] = pair
		}
		s.profileTopology.Store(next)
		for port, pair := range fresh {
			startListener(port, pair)
		}
		return sync.OnceFunc(func() {
			topologyMu.Lock()
			defer topologyMu.Unlock()
			for port := range fresh {
				listeners[port]()
				delete(listeners, port)
			}
			s.profileTopology.Store(&previous)
			for _, client := range addedClients {
				client.CloseIdleConnections()
			}
		}), nil
	}
	prepared.retireProfiles = func(proxyPorts map[string]int, scopes map[int]string) {
		topologyMu.Lock()
		defer topologyMu.Unlock()
		current := s.currentProfileTopology()
		for port := range current.scopes {
			if _, keep := scopes[port]; !keep {
				listeners[port]()
				delete(listeners, port)
			}
		}
		next := &dnsProfileTopology{proxyPorts: maps.Clone(proxyPorts), scopes: maps.Clone(scopes), clients: maps.Clone(current.clients)}
		for id, client := range current.clients {
			if _, keep := proxyPorts[id]; !keep {
				delete(next.clients, id)
				client.CloseIdleConnections()
			}
		}
		s.profileTopology.Store(next)
		// The route registry has already revoked these selectors. Drop its
		// empty client records too, including rules admitted after startup.
		s.routeMu.Lock()
		for tag, client := range s.routeClients {
			id := strings.TrimPrefix(tag, "resproxy-")
			if client.stamp.Tag == "" && (Config{PolicyProxyPorts: next.proxyPorts}).proxyPolicyPort(id) == 0 {
				delete(s.routeClients, tag)
			}
		}
		s.routeMu.Unlock()
	}
	go func() { <-ctx.Done(); closeAll() }()
	return closeAll, s.updatePolicies, nil
}

func proxyHTTPTransport(port int) *http.Transport {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	return &http.Transport{Proxy: http.ProxyURL(proxyURL), ForceAttemptHTTP2: true,
		// Leave time within the shared DNS lookup budget to recover once
		// from a stalled handshake or a stale pooled HTTP connection.
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second,
		MaxIdleConns: 16, MaxIdleConnsPerHost: 8, // Keep the idle tunnel through a 30-second cache refresh. A selected-node
		// change retires it, so reuse never pins DNS to a previous route.
		IdleConnTimeout: 90 * time.Second}
}

func (s *server) writeStatus(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	defer os.Remove(s.config.StatusPath)
	defer os.Remove(s.rejectedHeadersPath())
	defer os.Remove(s.upstreamErrorsPath())
	for {
		status := map[string]uint64{
			"queries": s.queries.Load(), "proxy": s.proxyUse.Load(),
			"direct": s.directUse.Load(), "fallback": s.fallbackUse.Load(),
			"cache_hits": s.cacheHits.Load(), "local": s.localUse.Load(),
			"unsupported_opcode":        s.unsupportedOpcode.Load(),
			"failures":                  s.failures.Load(),
			"dns_failures":              s.dnsFailures.Load(),
			"failure_invalid_query":     s.failureInvalidQuery.Load(),
			"failure_local":             s.failureLocal.Load(),
			"failure_route_not_ready":   s.failureRouteNotReady.Load(),
			"failure_route_blocked":     s.failureRouteBlocked.Load(),
			"failure_route_changed":     s.failureRouteChanged.Load(),
			"failure_endpoint":          s.failureEndpoint.Load(),
			"failure_wan_dns_status":    s.wanDNSUnavailable[wanDNSStatusUnavailable].Load(),
			"failure_wan_dns_no_uplink": s.wanDNSUnavailable[wanDNSNoUplink].Load(),
			"failure_wan_dns_pending":   s.wanDNSUnavailable[wanDNSAwaitingServers].Load(),
			"failure_queue":             s.failureQueue.Load(),
			"failure_submission":        s.failureSubmission.Load(),
			"failure_relay":             s.failureRelay.Load(),
			"active_queries":            uint64(s.activeQueries.Load()), "tcp_clients": uint64(s.tcpClients.Load()),
			"request_budget_bytes": uint64(s.requestBudget), "tcp_budget_bytes": uint64(s.clientBudget),
			"upstream_timeouts": s.upstreamTimeouts.Load(), "upstream_transport_errors": s.upstreamTransport.Load(),
			"upstream_invalid_responses": s.upstreamInvalid.Load(), "upstream_last_http_status": uint64(s.upstreamHTTPStatus.Load()),
			"udp_receive_buffer_bytes": uint64(s.udpBufferBytes),
			"upstream_exchanges":       s.upstreamExchanges.Load(),
			"exchange_timeout_connect": s.upstreamTimeoutPhases[0].Load(),
			"exchange_timeout_tls":     s.upstreamTimeoutPhases[1].Load(),
			"exchange_timeout_write":   s.upstreamTimeoutPhases[2].Load(),
			"exchange_timeout_headers": s.upstreamTimeoutPhases[3].Load(),
			"exchange_timeout_body":    s.upstreamTimeoutPhases[4].Load(),
		}
		for key, value := range s.requests().stats() {
			status[key] = value
		}
		for reason := queryFailure(1); reason < queryFailureCount; reason++ {
			status["invalid_query_"+reason.String()] = s.invalidQueryReasons[reason].Load()
		}
		s.cacheMu.Lock()
		status["cache_entries"], status["cache_bytes"] = uint64(len(s.cache)), uint64(s.cacheBytes)
		status["cache_budget_bytes"], status["cache_evictions"] = uint64(s.cacheBudget), s.cacheEvictions
		s.cacheMu.Unlock()
		if body, err := json.Marshal(status); err == nil {
			_ = os.WriteFile(s.config.StatusPath, body, 0o600)
		}
		_ = s.writeRejectedHeaders()
		_ = s.writeUpstreamErrors()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *server) updatePolicies(policies []Policy) error {
	config := s.config
	config.PolicyProxyPorts = s.currentProfileTopology().proxyPorts
	if err := validateGraphDNSPaths(config, policies); err != nil {
		return err
	}
	matchers, err := compilePolicyMatchers(policies)
	if err != nil {
		return err
	}
	assignments, err := buildPolicyAssignments(policies)
	if err != nil {
		return err
	}
	s.matcherMu.Lock()
	// Publish under the matcher lock, so evidence cannot span the change.
	if err := s.publishGeneration(policies, s.resolvers()); err != nil {
		s.matcherMu.Unlock()
		return err
	}
	s.matchers = matchers
	s.assignments = assignments
	s.generationPolicies = policies
	s.cacheMu.Lock()
	s.clearCacheLocked()
	s.cacheMu.Unlock()
	s.matcherMu.Unlock()
	return nil
}

func (s *server) matchesDirect(policy, name string) bool {
	s.matcherMu.RLock()
	defer s.matcherMu.RUnlock()
	return s.matchers[policy].matches(name)
}

func compileMatcher(policy Policy) (domainMatcher, error) {
	return compileMatcherWithIndex(policy, true)
}

func compileMatcherWithIndex(policy Policy, allowCompact bool) (domainMatcher, error) {
	return (&matcherCompiler{}).compile(policy, allowCompact)
}

func (compiler *matcherCompiler) compile(policy Policy, allowCompact bool) (domainMatcher, error) {
	if policy.ProxyOutageAction != "" && policy.ProxyOutageAction != "block" && policy.ProxyOutageAction != "wan" {
		return domainMatcher{}, errors.New("invalid proxy traffic outage action")
	}
	cacheable := len(policy.Rules) == 0 && policy.ProxyOutageAction == "" && policy.GraphPath == ""
	if cacheable {
		if cached, exists := compiler.cachedLeaf(policy, allowCompact); exists {
			return cached, nil
		}
	}
	result := domainMatcher{proxyWAN: policy.ProxyOutageAction == "wan", unmatchedWAN: policy.UnmatchedWAN,
		graph: policy.GraphPath, defaultPool: policy.DefaultPool, defaultPoolWAN: policy.DefaultPoolWAN,
		defaultPoolGraph: policy.DefaultPoolGraph, commonPolicy: policy.CommonPolicy}
	// Reuse the core's pointer-free arena for large custom lists. Building it
	// directly avoids holding a temporary string map alongside the new index.
	// Small lists keep maps: their savings do not justify building an MPH table.
	domainCount := len(policy.DirectDomains)
	for _, expression := range policy.DirectServiceExpressions {
		if strings.HasPrefix(expression, "full:") || strings.HasPrefix(expression, "domain:") {
			domainCount++
		}
	}
	if allowCompact && domainCount >= compactDomainThreshold {
		result.compact = strmatcher.NewMphMatcherGroup()
	}
	addExact := func(name string) {
		name = strings.ToLower(name)
		if result.compact != nil {
			result.compact.AddFullMatcher(strmatcher.FullMatcher(name), 0)
			return
		}
		if result.exact == nil {
			result.exact = make(map[string]bool)
		}
		result.exact[name] = true
	}
	addSuffix := func(name string) {
		name = strings.ToLower(name)
		// Preserve the legacy map semantics for unusual leading-dot suffixes;
		// Xray's DomainMatcher gives these a different wildcard meaning.
		if result.compact != nil && name != "" && name[0] != '.' {
			result.compact.AddDomainMatcher(strmatcher.DomainMatcher(name), 0)
			return
		}
		if result.suffixes == nil {
			result.suffixes = make(map[string]bool)
		}
		result.suffixes[name] = true
	}
	for _, rule := range policy.Rules {
		if rule.Action != "direct" && rule.Action != "proxy" && rule.Action != "block" {
			return domainMatcher{}, errors.New("invalid domain rule action")
		}
		if rule.OutageAction != "" && rule.OutageAction != "block" && rule.OutageAction != "wan" {
			return domainMatcher{}, errors.New("invalid domain rule outage action")
		}
		if len(rule.Domains) == 0 {
			continue
		}
		expressions := make([]string, 0, len(rule.Domains))
		for _, value := range rule.Domains {
			if !strings.Contains(value, ":") {
				value = "domain:" + value
			}
			expressions = append(expressions, value)
		}
		matcher, err := compiler.compile(Policy{DirectServiceExpressions: expressions}, allowCompact)
		if err != nil {
			return domainMatcher{}, err
		}
		result.ordered = append(result.ordered, domainActionRule{action: rule.Action, outageAction: rule.OutageAction,
			pool: rule.PoolID, fallbackToList: rule.FallbackToList, graph: rule.GraphPath, matcher: matcher})
	}
	for _, domain := range policy.DirectDomains {
		addSuffix(domain)
	}
	if policy.RUZoneMode == "ru" || policy.RUZoneMode == "both" {
		addSuffix("ru")
	}
	if policy.RUZoneMode == "rf" || policy.RUZoneMode == "both" {
		addSuffix("xn--p1ai")
	}
	for _, expression := range policy.DirectServiceExpressions {
		kind, value, ok := strings.Cut(expression, ":")
		if !ok || value == "" {
			return domainMatcher{}, errors.New("invalid service expression")
		}
		switch kind {
		case "ext":
			root := os.Getenv("XRAY_LOCATION_ASSET")
			if root == "" {
				root = "/etc/resproxy/geoip-assets"
			}
			if err := geoipasset.VerifyDomain(root, expression); err != nil {
				return domainMatcher{}, err
			}
			rules, err := geodata.ParseDomainRules([]string{expression}, geodata.Domain_Domain)
			if err != nil {
				return domainMatcher{}, err
			}
			matcher, err := geodata.DomainReg.BuildDomainMatcher(rules)
			if err != nil {
				return domainMatcher{}, err
			}
			result.assets = append(result.assets, matcher)
		case "full":
			addExact(value)
		case "domain":
			addSuffix(value)
		case "keyword":
			result.keywords = append(result.keywords, strings.ToLower(value))
		case "regexp":
			compiled, err := regexp.Compile(value)
			if err != nil {
				return domainMatcher{}, err
			}
			result.patterns = append(result.patterns, compiled)
		default:
			return domainMatcher{}, errors.New("unknown service expression")
		}
	}
	if result.compact != nil {
		if err := result.compact.Build(); err != nil {
			// MPH has a bounded set of hash multipliers. A collision must not
			// make an otherwise valid custom rule impossible to apply.
			fallback, err := compiler.compile(policy, false)
			if err == nil && cacheable {
				compiler.rememberLeaf(policy, allowCompact, fallback)
			}
			return fallback, err
		}
	}
	if cacheable {
		compiler.rememberLeaf(policy, allowCompact, result)
	}
	return result, nil
}

const compactDomainThreshold = 256

func (m domainMatcher) matches(name string) bool {
	if rule, found := m.matchingRule(name); found {
		return rule.action == "direct"
	}
	return m.unmatchedWAN || m.matchesDomains(name)
}

func (m domainMatcher) matchingRule(name string) (domainActionRule, bool) {
	for _, rule := range m.ordered {
		if rule.matcher.matches(name) {
			return rule, true
		}
	}
	return domainActionRule{}, false
}

func (m domainMatcher) matchesDomains(name string) bool {
	for _, asset := range m.assets {
		if asset.MatchAny(name) {
			return true
		}
	}
	if m.compact != nil && m.compact.MatchAny(name) {
		return true
	}
	if m.exact[name] {
		return true
	}
	for suffix := name; suffix != ""; {
		if m.suffixes[suffix] {
			return true
		}
		_, next, found := strings.Cut(suffix, ".")
		if !found {
			break
		}
		suffix = next
	}
	for _, keyword := range m.keywords {
		if strings.Contains(name, keyword) {
			return true
		}
	}
	for _, pattern := range m.patterns {
		if pattern.MatchString(name) {
			return true
		}
	}
	return false
}

func (s *server) watchState(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.readState()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *server) readState() {
	info, err := os.Stat(s.config.HealthStatePath)
	if err != nil || time.Since(info.ModTime()) > 20*time.Second {
		s.invalidateState()
		return
	}
	if !s.stateLease.IsZero() && (time.Since(s.stateLease) > 20*time.Second || time.Until(s.stateLease) > time.Second) {
		s.invalidateState()
	}
	// Check the lease on every tick, including cache hits. Atomic replacement
	// with equal size/mtime must still be observed through inode identity.
	if s.stateFileInfo != nil && os.SameFile(info, s.stateFileInfo) && info.ModTime() == s.stateFileInfo.ModTime() && info.Size() == s.stateFileInfo.Size() {
		return
	}
	file, err := os.Open(s.config.HealthStatePath)
	if err != nil {
		s.invalidateState()
		return
	}
	opened, err := file.Stat()
	if err != nil || opened.Size() > 128*1024 {
		file.Close()
		s.invalidateState()
		return
	}
	body, err := io.ReadAll(io.LimitReader(file, 128*1024+1))
	file.Close()
	if err != nil || len(body) > 128*1024 {
		s.invalidateState()
		return
	}
	var snapshot healthcontract.RuntimeSnapshot
	if json.Unmarshal(body, &snapshot) != nil {
		s.invalidateState()
		return
	}
	states := snapshot.Policies
	if states == nil {
		// Compatibility for callers supplying the pre-snapshot runtime shape.
		if json.Unmarshal(body, &states) != nil {
			s.invalidateState()
			return
		}
	} else if snapshot.UpdatedAt.IsZero() || time.Since(snapshot.UpdatedAt) > 20*time.Second || time.Until(snapshot.UpdatedAt) > time.Second {
		s.invalidateState()
		return
	}
	if time.Since(opened.ModTime()) > 20*time.Second {
		s.invalidateState()
		return
	}
	s.stateFileInfo = opened
	s.stateLease = snapshot.UpdatedAt
	ruleWAN := make(map[string]bool, len(states))
	selections := make(map[string]string, len(states))
	for tag, state := range states {
		confirmedOutage := state.Selected == "block" && state.RuntimeSelected == "block" && state.RuntimeConfirmed
		ruleWAN[tag] = confirmedOutage && state.WANFallbackActive
		if state.RuntimeConfirmed && state.RuntimeSelected == state.Selected {
			selections[tag] = state.RuntimeSelected
		}
	}
	var changed []string
	s.stateMu.Lock()
	for tag, state := range states {
		previous := s.proxySelections[tag]
		// A failed selector observation is not a routing change. Keep the
		// existing proxy session and its route-scoped cache while the intended
		// leaf is unchanged. Rebuilding them on an API timeout creates a cold
		// TLS/DNS burst precisely when the router is already overloaded.
		// This never confirms health or authorizes WAN fallback; a changed,
		// blocked or removed route still retires its previous transport.
		if !state.RuntimeConfirmed && previous != "" && previous != "block" && previous != "direct-wan" &&
			state.Selected == previous && (state.RuntimeSelected == "" || state.RuntimeSelected == previous) {
			selections[tag] = previous
		}
	}
	for tag, previous := range s.proxySelections {
		if selections[tag] != previous {
			changed = append(changed, tag)
		}
	}
	s.ruleWANActive, s.proxySelections, s.stateValid = ruleWAN, selections, true
	// Retire before publishing the new selection to DNS jobs. Existing requests
	// drain on their original route and have a separate route-scoped cache key.
	for _, tag := range changed {
		if s.config.Routes != nil {
			continue
		}
		policy := strings.TrimPrefix(tag, "resproxy-")
		client := s.currentProfileTopology().clients[policy]
		if client == nil && policy == s.config.DefaultPolicy {
			client = s.proxy
		}
		if client != nil {
			if owner, ok := client.Transport.(*recoveringTransport); ok {
				owner.mu.Lock()
				previous := owner.current
				owner.mu.Unlock()
				owner.retire(previous)
			}
		}
	}
	s.stateMu.Unlock()
}

func (s *server) invalidateState() {
	s.stateMu.Lock()
	s.stateValid = false
	s.stateFileInfo = nil
	s.stateLease = time.Time{}
	s.stateMu.Unlock()
}

func (s *server) policyFor(source netip.Addr) string {
	policy, _ := s.policyForSource(source)
	return policy
}

func (s *server) policyForSource(source netip.Addr) (string, bool) {
	s.matcherMu.RLock()
	defer s.matcherMu.RUnlock()
	return s.policyForSourceLocked(source)
}

func (s *server) policyForSourceLocked(source netip.Addr) (string, bool) {
	policy := s.config.DefaultPolicy
	if s.assignments != nil {
		for _, item := range s.assignments.prefixes {
			if item.prefix.Contains(source.Unmap()) {
				return item.id, true
			}
		}
		return policy, s.assignments.common
	}
	for _, item := range s.prefixes {
		if item.prefix.Contains(source.Unmap()) {
			return item.id, true
		}
	}
	if len(s.config.Policies) == 0 {
		return policy, true // Legacy callers provide one implicit common policy.
	}
	for _, item := range s.config.Policies {
		if !item.EgressPool && len(item.SourceCIDRs)+len(item.SourceMACs) == 0 {
			return policy, true
		}
	}
	return policy, false
}

// DNS honors the first applicable domain rule, including strict proxy rules
// preceding a broader WAN-fallback rule. Stale health cannot authorize WAN.
func (s *server) useRuleWAN(policy, name string) bool {
	_, _, fallback := s.ruleDNSRoute(policy, name)
	return fallback
}

func (s *server) ruleDNSRoute(policy, name string) (target string, direct, fallback bool) {
	target, direct, fallback, permission := s.matchDNSRoute(policy, name)
	if permission == graphDNSWAN {
		fallback = s.graphRuleWAN(target)
	} else if permission == legacyDNSWAN {
		fallback = s.liveRuleWAN(target)
	}
	return target, direct, fallback
}

type dnsWANPermission uint8

const (
	noDNSWAN dnsWANPermission = iota
	legacyDNSWAN
	graphDNSWAN
)

// Keep configured permission separate from the route observed by the DNS
// request. In particular, a selector can enter WAN fallback during lookup.
func (s *server) matchDNSRoute(policy, name string) (target string, direct, fallback bool, permission dnsWANPermission) {
	s.matcherMu.RLock()
	defer s.matcherMu.RUnlock()
	return s.matchDNSRouteLocked(policy, name)
}

func (s *server) matchDNSRouteLocked(policy, name string) (target string, direct, fallback bool, permission dnsWANPermission) {
	m := s.matchers[policy]
	rule, found := m.matchingRule(name)
	if !found && m.commonPolicy != "" {
		policy = m.commonPolicy
		m = s.matchers[policy]
		rule, found = m.matchingRule(name)
	}
	if !found {
		direct = m.unmatchedWAN || m.matchesDomains(name)
	}
	target, fallback = policy, m.proxyWAN
	if found {
		if rule.action == "block" {
			return blockedByRule, false, false, noDNSWAN
		}
		direct = rule.action == "direct"
		if rule.graph != "" {
			return rule.graph, false, false, graphWANPermission(rule.outageAction == "wan")
		}
		if rule.pool != "" {
			target, fallback = rule.pool, rule.outageAction == "wan"
			if rule.fallbackToList {
				if s.config.Routes == nil {
					return target, direct, false, noDNSWAN
				}
				useList, useWAN := s.config.Routes.PoolFallback(target, policy, fallback)
				if useList {
					return policy, false, false, noDNSWAN
				}
				return target, false, useWAN, noDNSWAN
			}
		} else {
			fallback = fallback || rule.outageAction == "wan"
		}
	} else if !direct {
		if m.defaultPoolGraph != "" {
			return m.defaultPoolGraph, false, false, graphWANPermission(m.defaultPoolWAN)
		}
		if m.defaultPool != "" {
			target, fallback = m.defaultPool, m.defaultPoolWAN
		}
		if m.defaultPool == "" && m.graph != "" {
			return m.graph, false, false, graphWANPermission(fallback)
		}
	}
	if !direct && fallback {
		permission = legacyDNSWAN
	}
	return target, direct, false, permission
}

func graphWANPermission(allowed bool) dnsWANPermission {
	if allowed {
		return graphDNSWAN
	}
	return noDNSWAN
}

func graphStampIsWAN(stamp dnsroute.Stamp) bool {
	return stamp.Tag == "direct-wan" && stamp.Epoch != 0 && stamp.CoreID != ""
}

func (s *server) graphRuleWAN(policy string) bool {
	if s.config.Routes == nil {
		return false
	}
	active := false
	s.config.Routes.Read("resproxy-"+policy, func(stamp dnsroute.Stamp) {
		active = graphStampIsWAN(stamp)
	})
	return active
}

func (s *server) liveRuleWAN(policy string) bool {
	if s.config.Routes != nil {
		// The two observed selectors already prove WAN fallback on this core.
		// The independently written status file may lag behind cold start.
		return s.config.Routes.WANFallbackActive(policy)
	}
	s.stateMu.RLock()
	active := s.stateValid && s.ruleWANActive["resproxy-"+policy]
	s.stateMu.RUnlock()
	return active
}

func (s *server) serveUDP(ctx context.Context, conn net.PacketConn) {
	scope := s.currentProfileTopology().scopes[int(addrPort(conn.LocalAddr()).Port())]
	var packet [maxDNSRelayPayload + maxDNSRelayHeader + 1]byte
	for {
		// Backpressure is based on a RAM budget, not a fixed client count.
		// Only this listener waits: no unbounded queue of waiting goroutines.
		n, address, truncated, reply, err := readDNSDatagram(conn, packet[:])
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("resproxy: LAN DNS UDP listener: %v", err)
			}
			return
		}
		// A DoH request body can outlive an early transport error. Give every
		// query independent backing storage instead of recycling its bytes.
		query := append([]byte(nil), packet[:n]...)
		peer, ingress := addrPort(address), ingressUDP
		var origin relayOrigin
		if s.config.TrustLocalRelay && peer.Addr().IsLoopback() && hasRelaySignature(query) {
			var valid bool
			query, peer, ingress, origin, valid = unwrapDNSRelayOrigin(query)
			if !valid {
				s.queries.Add(1)
				s.rejectInput(packet[:n], addrPort(address), ingressUDP, queryRelayHeader)
				continue
			}
			if ingress == ingressTCP {
				ingress = ingressRelayTCP
			} else {
				ingress = ingressRelayUDP
			}
		}
		if truncated {
			origin.checked = false
			origin.skip = 2
			s.queries.Add(1)
			s.rejectInput(query, peer, ingress, queryTooLarge, origin)
			if !relayResponse(query, origin) {
				response := servfail(query)
				response[3] = 5
				reply(response)
			}
			continue
		}
		s.resolveAsyncPeerForPolicy(ctx, query, peer, ingress, scope, func(response []byte) {
			if len(response) != 0 {
				// The internal Xray relay uses datagrams even for framed LAN
				// TCP requests. Only genuine client UDP has an advertised limit.
				if ingress != ingressRelayTCP {
					response = limitUDPResponse(query, response)
				}
				reply(response)
			}
		}, origin)
	}
}

const dnsRequestMemory int64 = 8 << 10
const dnsClientMemory int64 = 4 << 10

func dnsWorkBudget(totalRAM int64) int64 { return max(512<<10, totalRAM/64) }

// Retain a short burst in the socket while request workers are scheduled. The
// kernel may clamp this request to its own rmem_max; no global sysctl changes.
// This storage is additional kernel memory, separate from the work estimate.
func configureUDPQueue(conn net.PacketConn, workBudget int64) int {
	if udp, ok := conn.(*net.UDPConn); ok {
		actual, err := setUDPReadBuffer(udp, int(max(128<<10, min(1<<20, workBudget/4))))
		if err != nil {
			log.Printf("resproxy: DNS receive buffer: %v", err)
		}
		return actual
	}
	return 0
}

func (s *server) serveTCP(ctx context.Context, listener net.Listener) {
	var retryDelay time.Duration
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			if retryDNSAccept(ctx, err, &retryDelay) {
				continue
			}
			if ctx.Err() == nil {
				log.Printf("resproxy: LAN DNS TCP listener: %v", err)
			}
			return
		}
		retryDelay = 0
		if err := s.clientMemory.acquire(ctx); err != nil {
			_ = conn.Close()
			return
		}
		s.workers.Add(1)
		s.tcpClients.Add(1)
		go func() {
			defer s.workers.Done()
			defer s.tcpClients.Add(-1)
			defer s.clientMemory.release()
			defer conn.Close()
			s.handleTCP(ctx, conn)
		}()
	}
}

func (s *server) handleTCP(ctx context.Context, conn net.Conn) {
	scope := s.currentProfileTopology().scopes[int(addrPort(conn.LocalAddr()).Port())]
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	for ctx.Err() == nil {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(length[:]))
		if size < 12 || size > maxDNSMessage {
			return
		}
		query := make([]byte, size)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		response := s.resolvePeerForPolicy(ctx, query, addrPort(conn.RemoteAddr()), ingressTCP, scope)
		if ctx.Err() != nil {
			return
		}
		if len(response) == 0 {
			continue // An ignored message produces no TCP frame, even an empty one.
		}
		binary.BigEndian.PutUint16(length[:], uint16(len(response)))
		packet := append(length[:], response...)
		if _, err := io.Copy(conn, bytes.NewReader(packet)); err != nil {
			return
		}
	}
}

func (s *server) resolve(ctx context.Context, query []byte, source netip.Addr) []byte {
	return s.resolveIngress(ctx, query, source, ingressInternal)
}

func (s *server) resolveIngress(ctx context.Context, query []byte, source netip.Addr, ingress dnsIngress) []byte {
	return s.resolvePeer(ctx, query, netip.AddrPortFrom(source, 0), ingress)
}

func (s *server) resolvePeer(ctx context.Context, query []byte, peer netip.AddrPort, ingress dnsIngress) []byte {
	return s.resolvePeerForPolicy(ctx, query, peer, ingress, "")
}

func (s *server) resolvePeerForPolicy(ctx context.Context, query []byte, peer netip.AddrPort, ingress dnsIngress, scope string) []byte {
	response := make(chan []byte, 1)
	s.resolveAsyncPeerForPolicy(ctx, query, peer, ingress, scope, func(body []byte) { response <- body }, relayOrigin{})
	return <-response
}

func (s *server) resolveAsync(ctx context.Context, query []byte, source netip.Addr, done func([]byte)) {
	s.resolveAsyncIngress(ctx, query, source, ingressInternal, done)
}

func (s *server) resolveAsyncIngress(ctx context.Context, query []byte, source netip.Addr, ingress dnsIngress, done func([]byte)) {
	s.resolveAsyncPeer(ctx, query, netip.AddrPortFrom(source, 0), ingress, done)
}

func (s *server) resolveAsyncPeer(ctx context.Context, query []byte, peer netip.AddrPort, ingress dnsIngress, done func([]byte), origins ...relayOrigin) {
	var origin relayOrigin
	if len(origins) > 0 {
		origin = origins[0]
	}
	s.resolveAsyncPeerForPolicy(ctx, query, peer, ingress, "", done, origin)
}

func (s *server) resolveAsyncPeerForPolicy(ctx context.Context, query []byte, peer netip.AddrPort, ingress dnsIngress, scope string, done func([]byte), origin relayOrigin) {
	source := peer.Addr()
	s.activeQueries.Add(1)
	var releaseRoute func()
	var verifyAssignment func() bool
	finish := func(body []byte) {
		if releaseRoute != nil {
			releaseRoute()
		}
		s.activeQueries.Add(-1)
		if body != nil && verifyAssignment != nil && !verifyAssignment() {
			s.queryFailed()
			s.failureRouteChanged.Add(1)
			body = servfail(query)
		}
		done(body)
	}
	s.queries.Add(1)
	if origin.stage != 0 && origin.checked && !origin.match {
		s.queryFailed()
		s.failureRelay.Add(1)
		s.rejectedHeaders.recordPeer(query, peer, ingress, queryRelayPayloadChanged, origin)
		if relayResponse(query, origin) {
			finish(nil)
		} else {
			finish(servfail(query))
		}
		return
	}
	name, invalidReason := parseQuestionName(query)
	if invalidReason != queryValid {
		s.rejectInput(query, peer, ingress, invalidReason, origin)
		if invalidReason == queryResponsePacket || relayResponse(query, origin) {
			// Answering a response can create a reply loop with another DNS
			// endpoint. Preserve diagnostics, but send nothing back.
			finish(nil)
			return
		}
		response := servfail(query)
		response[3] = 1 // FORMERR: a malformed request is not an upstream outage.
		if invalidReason == queryTooLarge {
			response[3] = 5
		} // A configured size limit is REFUSED, not malformed DNS.
		finish(response)
		return
	}
	var scopedAssignment dnsAssignment
	if scope != "" {
		scopedAssignment = s.currentAssignment(source, scope)
		if scopedAssignment.blocked {
			s.queryFailed()
			s.failureRouteBlocked.Add(1)
			finish(servfail(query))
			return
		}
	}
	opcode := query[2] >> 3 & 15
	if opcode == 1 || opcode == 2 {
		// IQUERY is obsolete (RFC 3425); this resolver does not implement
		// STATUS (RFC 1035). Reply locally instead of sending either to a
		// recursive upstream that may reject its contents. This is an
		// unsupported operation, not a failed lookup or malformed packet.
		// Origin integrity, QR and section validation have already run.
		response := make([]byte, 12)
		copy(response[:2], query[:2])
		response[2], response[3] = 0x80|query[2]&0x79, 4 // QR, opcode/RD, NOTIMP.
		s.localUse.Add(1)
		s.unsupportedOpcode.Add(1)
		finish(response)
		return
	}
	if isLocalName(name) {
		if scope != "" {
			verifyAssignment = func() bool { return s.currentAssignment(source, scope) == scopedAssignment }
		}
		s.localUse.Add(1)
		err := s.requests().submit(ctx, "local", "local:"+string(query[2:]), query, func(lookupCtx context.Context) ([]byte, error) {
			return exchangeLocalDNS(lookupCtx, "127.0.0.1:53", query)
		}, func(body []byte, err error) {
			var canceled canceledDNSRecipient
			if errors.As(err, &canceled) {
				finish(body)
				return
			}
			if err != nil {
				s.queryFailed()
				s.failureLocal.Add(1)
			}
			finish(body)
		})
		if err != nil {
			s.queryFailed()
			s.failureLocal.Add(1)
			finish(servfail(query))
		}
		return
	}
	assignment, policy, directRule, fallback, permission := s.authorizeDNS(source, scope, name)
	if policy == blockedByRule {
		s.queryFailed()
		s.failureRouteBlocked.Add(1)
		finish(servfail(query))
		return
	}
	verifyAssignment = func() bool { return s.currentAssignment(source, scope) == assignment }
	viaWAN := directRule || fallback
	resolvers := s.resolvers()
	// Authorization happens before cache lookup. Every permitted WAN query
	// uses this server's same immutable resolver and direct transport, so
	// devices and policies can share its cache and pending lookup. Proxy
	// answers stay isolated by policy and selected exit, even at the same URL.
	var key, selected string
	var routeStamp dnsroute.Stamp
	var routeClient *http.Client
	var pinnedRoute *pinnedRouteOwner
	var routeCached []byte
	var wanSnapshot *wanDNSSnapshot
	if !viaWAN && s.config.Routes != nil {
		key, routeClient, routeStamp, routeCached, pinnedRoute, releaseRoute = s.routeLookup(policy, query, resolvers.proxyRevision)
		if routeClient == nil {
			viaWAN = permission == graphDNSWAN && graphStampIsWAN(routeStamp) ||
				permission == legacyDNSWAN && routeStamp.Tag == "block" && s.liveRuleWAN(policy)
		}
	} else if !viaWAN && permission == legacyDNSWAN {
		viaWAN = s.liveRuleWAN(policy)
	}
	managedRoute := !viaWAN && s.config.Routes != nil
	if viaWAN {
		key = "wan:" + resolvers.wanRevision + string(query[2:])
		if resolvers.directURL == WANResolverURL && s.wanDNS != nil {
			wanSnapshot = s.wanDNS.current.Load()
			if wanSnapshot == nil || len(wanSnapshot.servers) == 0 {
				reason := wanDNSStatusUnavailable
				if wanSnapshot != nil {
					reason = wanSnapshot.unavailable
				}
				s.wanDNSUnavailable[reason].Add(1)
				s.queryFailed()
				s.failureEndpoint.Add(1)
				finish(servfail(query))
				return
			}
			key = "wan:" + resolvers.wanRevision + wanSnapshot.key + ":" + string(query[2:])
		}
	} else if managedRoute {
		if routeClient == nil {
			s.queryFailed()
			if routeStamp.Tag == "block" || routeStamp.Tag == "direct-wan" {
				s.failureRouteBlocked.Add(1)
			} else {
				s.failureRouteNotReady.Add(1)
			}
			finish(servfail(query))
			return
		}
	} else {
		s.stateMu.RLock()
		selected = s.proxySelections["resproxy-"+policy]
		s.stateMu.RUnlock()
		key = "proxy:" + policy + ":" + selected + ":" + resolvers.proxyRevision + string(query[2:])
	}
	var cached []byte
	if managedRoute {
		cached = routeCached
	} else {
		cached = s.cached(key, query[:2])
	}
	if cached != nil {
		s.cacheHits.Add(1)
		finish(cached)
		return
	}
	client, endpoint := s.proxy, resolvers.proxyURL
	if specific := s.currentProfileTopology().clients[policy]; specific != nil {
		client = specific
	}
	if managedRoute {
		client = routeClient
	}
	proxyPort := s.config.ProxyPort
	if specific := s.proxyPolicyPort(policy); specific != 0 {
		proxyPort = specific
	}
	if viaWAN {
		client, endpoint = resolvers.direct, resolvers.directURL
		if directRule {
			s.directUse.Add(1)
		} else {
			s.fallbackUse.Add(1)
		}
	} else {
		s.proxyUse.Add(1)
	}
	var parsed Endpoint
	var vpnDNS *systemVPNUpstreams
	if pinnedRoute != nil {
		vpnDNS = pinnedRoute.systemVPN
	}
	if vpnDNS == nil {
		var err error
		parsed, err = ParseEndpoint(endpoint, viaWAN)
		if err != nil {
			s.queryFailed()
			s.failureEndpoint.Add(1)
			finish(servfail(query))
			return
		}
	}
	diagnosticProtocol := parsed.Protocol
	if diagnosticProtocol == "wan" || vpnDNS != nil {
		diagnosticProtocol = "udp"
	}
	// Listener jobs share the service context and upstream's five-second
	// deadline. Collapse a cold burst before opening duplicate TLS connections.
	// The key includes the route and complete query except ID; proxy routes
	// additionally include their policy and selected exit.
	path := "wan"
	if !viaWAN {
		path = "proxy:" + policy
	}
	var exactPath *dnsroute.PinnedPath
	if pinnedRoute != nil {
		exactPath = pinnedRoute.path
	}
	err := s.requests().submitPinned(ctx, path, key, query, func(lookupCtx context.Context) ([]byte, error) {
		if !verifyAssignment() {
			return nil, errDNSRouteChanged
		}
		var cached []byte
		if managedRoute {
			if pinnedRoute != nil {
				cached = s.cached(key, query[:2])
			} else if !s.routeCurrent(policy, routeStamp, func() { cached = s.cached(key, query[:2]) }) {
				return nil, errDNSRouteChanged
			}
		} else {
			cached = s.cached(key, query[:2])
		}
		if cached != nil {
			return cached, nil
		}
		var body []byte
		var err error
		s.upstreamExchanges.Add(1)
		if vpnDNS != nil {
			body, err = vpnDNS.exchange(lookupCtx, query)
		} else if parsed.Protocol == "doh" {
			body, err = exchangeDoH(lookupCtx, client, endpoint, query)
		} else if parsed.Protocol == "wan" {
			body, err = exchangeWANDNS(lookupCtx, wanSnapshot, query)
		} else if parsed.Protocol == "dns" {
			body, err = exchangeAutomaticDNS(lookupCtx, parsed, query, resolvers.directTCP)
		} else {
			if viaWAN && resolvers.directAddress != "" {
				parsed.Address = resolvers.directAddress
			}
			body, err = exchangeWire(lookupCtx, parsed, query, viaWAN, proxyPort)
		}
		if err != nil {
			if errors.Is(err, errDNSRouteChanged) || pinnedRoute != nil && pinnedRoute.path.Context().Err() != nil {
				return nil, errDNSRouteChanged
			}
			s.recordUpstreamRouteFailure(viaWAN, diagnosticProtocol, err, query, policy, routeStamp, pinnedRoute, wanSnapshot)
			var timeout *upstreamTimeoutPhase
			if errors.As(err, &timeout) && timeout.phase >= 0 && timeout.phase < len(s.upstreamTimeoutPhases) {
				s.upstreamTimeoutPhases[timeout.phase].Add(1)
			}
			return nil, err
		}
		if !matchingQuestion(query, body) {
			s.recordUpstreamRouteFailure(viaWAN, diagnosticProtocol, errDNSResponseMismatch, query, policy, routeStamp, pinnedRoute, wanSnapshot)
			return nil, errDNSResponseMismatch
		}
		fields, ttl := responseTTLs(body, 0)
		if managedRoute {
			s.routeCurrent(policy, routeStamp, func() {
				if lookupCtx.Err() == nil {
					s.storeResponse(key, body, fields, ttl)
				}
			})
			return body, nil
		}
		current := true
		if !viaWAN {
			s.stateMu.RLock()
			current = s.proxySelections["resproxy-"+policy] == selected
			s.stateMu.RUnlock()
		}
		if current && lookupCtx.Err() == nil {
			s.storeResponse(key, body, fields, ttl)
		}
		return body, nil
	}, func(body []byte, err error) {
		var canceled canceledDNSRecipient
		if errors.As(err, &canceled) {
			finish(body)
			return
		}
		if err != nil && pinnedRoute != nil && pinnedRoute.path.Context().Err() != nil {
			err = errDNSRouteChanged
		}
		if err != nil {
			s.queryFailed()
			if errors.Is(err, errDNSQueued) {
				s.failureQueue.Add(1)
				finish(body)
				return
			}
			if errors.Is(err, errDNSRouteChanged) {
				s.failureRouteChanged.Add(1)
				finish(body)
				return
			}
			var responseErr upstreamResponseError
			var networkErr net.Error
			switch {
			case errors.As(err, &responseErr):
				s.upstreamInvalid.Add(1)
				s.upstreamHTTPStatus.Store(int64(responseErr.status))
			case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &networkErr) && networkErr.Timeout()):
				s.upstreamTimeouts.Add(1)
			default:
				s.upstreamTransport.Add(1)
			}
		}
		finish(body)
	}, exactPath)
	if err != nil {
		s.queryFailed()
		if pinnedRoute != nil && pinnedRoute.path.Context().Err() != nil {
			s.failureRouteChanged.Add(1)
		} else {
			s.failureSubmission.Add(1)
		}
		finish(servfail(query))
	}
}

func (s *server) queryFailed() {
	s.dnsFailures.Add(1)
	s.failures.Add(1) // Preserve the legacy aggregate for existing consumers.
}

func (s *server) rejectInput(query []byte, peer netip.AddrPort, ingress dnsIngress, reason queryFailure, origins ...relayOrigin) {
	s.failures.Add(1)
	s.failureInvalidQuery.Add(1)
	s.invalidQueryReasons[reason].Add(1)
	s.rejectedHeaders.recordPeer(query, peer, ingress, reason, origins...)
}

func exchangeWire(ctx context.Context, endpoint Endpoint, query []byte, direct bool, proxyPort int) ([]byte, error) {
	return exchangeWireAttempt(ctx, endpoint, query, direct, proxyPort, true)
}

func exchangeWireAttempt(ctx context.Context, endpoint Endpoint, query []byte, direct bool, proxyPort int, tcpOnTruncation bool) ([]byte, error) {
	return exchangeWireWithDial(ctx, endpoint, query, direct, proxyPort, tcpOnTruncation, nil)
}

func exchangeWireWithDial(ctx context.Context, endpoint Endpoint, query []byte, direct bool, proxyPort int, tcpOnTruncation bool,
	dial func(context.Context, string, string) (net.Conn, error),
) (result []byte, resultErr error) {
	if endpoint.Protocol == "dns" {
		if !direct {
			return nil, errors.New("automatic UDP/TCP DNS requires a WAN path")
		}
		return exchangeAutomaticDNS(ctx, endpoint, query, nil)
	}
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	defer func() {
		protocol := endpoint.Protocol
		attempts := 1
		var prior *upstreamExchangeError
		if errors.As(resultErr, &prior) && prior.protocol != "" {
			protocol = prior.protocol
			attempts = max(attempts, prior.attempts)
		}
		// Deadline cancellation closes the socket to unblock reads. Preserve
		// the timeout cause instead of reporting that close as a transport fault.
		if resultErr != nil && errors.Is(requestCtx.Err(), context.DeadlineExceeded) {
			resultErr = context.DeadlineExceeded
		}
		if resultErr != nil {
			resultErr = &upstreamExchangeError{cause: resultErr, protocol: protocol, phase: -1, attempts: attempts}
		}
	}()
	var conn net.Conn
	var err error
	if direct {
		network := "tcp"
		if endpoint.Protocol == "udp" {
			network = "udp"
		}
		if dial == nil {
			dialer := &net.Dialer{}
			if endpoint.InterfaceIndex > 0 {
				dialer.Control = bindDNSInterfaceIndex(requestCtx, endpoint)
			} else if endpoint.Interface != "" {
				dialer.Control = bindWANInterface(endpoint.Interface)
			}
			dial = dialer.DialContext
		}
		conn, err = dial(requestCtx, network, endpoint.Address)
	} else {
		conn, err = dialProxyConnect(requestCtx, proxyPort, endpoint.Address)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	rawConn := conn
	stop := context.AfterFunc(requestCtx, func() { _ = rawConn.Close() })
	defer stop()
	deadline, ok := requestCtx.Deadline()
	if ok {
		_ = conn.SetDeadline(deadline)
	}
	if endpoint.Protocol == "dot" {
		secured := tls.Client(conn, &tls.Config{ServerName: endpoint.ServerName, MinVersion: tls.VersionTLS12})
		if err := secured.HandshakeContext(requestCtx); err != nil {
			return nil, err
		}
		conn = secured
	}
	if endpoint.Protocol == "udp" {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buffer := make([]byte, maxDNSMessage+1)
		n, err := conn.Read(buffer)
		if err != nil {
			return nil, err
		}
		if tcpOnTruncation && n >= 3 && buffer[2]&0x02 != 0 && repeatableDNSQuery(query) {
			if !matchingTruncatedDNSResponse(query, buffer[:n]) {
				return nil, errDNSResponseMismatch
			}
			// Release UDP before opening the TCP fallback socket.
			conn.Close()
			fallback := endpoint
			fallback.Protocol = "tcp"
			answer, err := exchangeWire(requestCtx, fallback, query, true, proxyPort)
			return answer, dnsAttemptError(err, 2)
		}
		return buffer[:n], nil
	}
	length := []byte{byte(len(query) >> 8), byte(len(query))}
	if _, err := io.Copy(conn, bytes.NewReader(append(length, query...))); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, length); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(length))
	if size < 12 || size > maxDNSMessage {
		return nil, errors.New("invalid DNS response length")
	}
	response := make([]byte, size)
	_, err = io.ReadFull(conn, response)
	return response, err
}

func dialProxyConnect(ctx context.Context, port int, address string) (net.Conn, error) {
	headers, err := pinnedPathHeaders(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := dnsroute.DialConnect(ctx, port, address, headers)
	if errors.Is(err, dnsroute.ErrPinnedConnect) {
		return nil, errDNSRouteChanged
	}
	return conn, err
}

func skipName(message []byte, offset int) (int, bool) {
	for steps := 0; steps < 128 && offset < len(message); steps++ {
		length := int(message[offset])
		offset++
		if length == 0 {
			return offset, true
		}
		if length&0xc0 == 0xc0 {
			return offset + 1, offset < len(message)
		}
		if length > 63 || offset+length > len(message) {
			return 0, false
		}
		offset += length
	}
	return 0, false
}

func exchangeLocalDNS(ctx context.Context, address string, query []byte) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	// dnsmasq may truncate a large local answer as well. Resolve it once over
	// TCP before applying the LAN client's own transport limit.
	response, err := exchangeWire(ctx, Endpoint{Protocol: "udp", Address: address}, query, true, 0)
	if err != nil {
		return nil, err
	}
	if !matchingQuestion(query, response) {
		return nil, errors.New("invalid local DNS response")
	}
	if binary.BigEndian.Uint16(response[8:]) != 0 {
		responseTTLs(response, 0)
	}
	return response, nil
}

func addrIP(address net.Addr) netip.Addr {
	return addrPort(address).Addr()
}

func addrPort(address net.Addr) netip.AddrPort {
	switch value := address.(type) {
	case *net.UDPAddr:
		return value.AddrPort()
	case *net.TCPAddr:
		return value.AddrPort()
	default:
		return netip.AddrPort{}
	}
}

func questionName(query []byte) (string, bool) {
	name, reason := parseQuestionName(query)
	return name, reason == queryValid
}

func isLocalName(name string) bool {
	return name == "lan" || strings.HasSuffix(name, ".lan") ||
		name == "localhost" || strings.HasSuffix(name, ".localhost") ||
		name == "home.arpa" || strings.HasSuffix(name, ".home.arpa")
}

func servfail(query []byte) []byte {
	response := make([]byte, 12)
	if len(query) >= 2 {
		copy(response[:2], query[:2])
	}
	response[2] = 0x80
	if len(query) >= 3 {
		response[2] |= query[2] & 0x79
	}
	response[3] = 2
	// Resolvers match errors to their original question too. A header-only
	// reply to a valid query is rejected as malformed by clients such as c-ares.
	if _, valid := questionName(query); valid && binary.BigEndian.Uint16(query[4:6]) == 1 {
		if end, ok := skipName(query, 12); ok && end+4 <= len(query) {
			response[5] = 1
			response = append(response, query[12:end+4]...)
		}
	}
	return response
}
