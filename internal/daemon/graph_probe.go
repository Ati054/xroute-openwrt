package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

const graphDefaultProbe = "https://www.gstatic.com/generate_204"

var errGraphProbeIncomplete = errors.New("graph health probe could not be prepared")

type graphMemberProbe func(context.Context, *xray.CoreScope, int, connectioncatalog.ResolvedPlan, connectioncatalog.PoolOptions) (time.Duration, error)

type graphProbeCursor struct {
	pool        int
	members     map[string]int
	preferred   map[string]string
	firstReady  bool
	policyPools map[string]bool
	onlyAliases map[string]bool
}

// initializeGraphChoices runs on the admitted draft, before it can replace
// either the current graph or the legacy catalog. Groups that have no
// confirmed candidate remain unselected and use their local outage policy.
func initializeGraphChoices(ctx context.Context, scope *xray.CoreScope, port, budget int, graph generation.StateGraph,
	bindings connectioncatalog.Bindings, choices map[string]string, probe graphMemberProbe, cursor *graphProbeCursor,
) error {
	pools, err := graph.Pools(bindings)
	if err != nil {
		return err
	}
	pools = graphProbePools(pools, bindings, choices, cursor.policyPools, nil)
	if cursor.onlyAliases != nil {
		focus, err := graphProbeDependencies(graph, bindings, choices, cursor.onlyAliases)
		if err != nil {
			return err
		}
		pools = slices.DeleteFunc(pools, func(pool connectioncatalog.PoolSelection) bool {
			return !focus[bindings[pool.ID]]
		})
	}
	if len(pools) == 0 {
		return nil
	}
	if cursor.members == nil {
		cursor.members = make(map[string]int)
	}
	poolIDs := make(map[string]bool, len(pools))
	for _, pool := range pools {
		poolIDs[pool.ID] = true
	}
	for id := range cursor.members {
		if !poolIDs[id] {
			delete(cursor.members, id)
		}
	}
	start := cursor.pool % len(pools)
	for offset := range pools {
		if err := ctx.Err(); err != nil {
			return err
		}
		index := (start + offset) % len(pools)
		if budget <= 0 {
			cursor.pool = index
			break
		}
		pool := pools[index]
		if pool.Options.Mode == "select" || pool.Options.Mode == connectioncatalog.StandbyPoolMode || choices[pool.ID] != "" {
			continue
		}
		targets, paths, err := graph.ResolveBindings(bindings, choices)
		if err != nil {
			return err
		}
		usable, err := graph.Evaluate(1, nil, paths)
		if err != nil {
			return err
		}
		var winner string
		var best time.Duration
		memberStart := cursor.members[pool.ID] % len(pool.Members)
		members := pool.Members
		if preferred := cursor.preferred[pool.ID]; preferred != "" {
			if index := slices.Index(members, preferred); index > 0 {
				members = slices.Clone(members)
				copy(members[1:index+1], members[:index])
				members[0] = preferred
			}
		}
		for offset := range members {
			if cursor.firstReady && offset == 3 {
				break
			}
			index := (memberStart + offset) % len(members)
			if budget <= 0 {
				cursor.members[pool.ID] = index
				break
			}
			member := members[index]
			root := targets[member]
			if root.Kind != connectiongraph.Node && root.Kind != connectiongraph.Pool && root.Kind != connectiongraph.Interface {
				continue
			}
			candidates, err := usable.EligibleFor(root.ID, "tcp", 0)
			if err != nil {
				return err
			}
			if len(candidates) == 0 {
				continue
			}
			plan, err := graph.Resolve(ctx, usable, root.ID, "tcp", 0)
			if err != nil {
				return err
			}
			budget--
			cursor.members[pool.ID] = (index + 1) % len(pool.Members)
			delay, err := probe(ctx, scope, port, plan, pool.Options)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if scope.Err() != nil {
				return scope.Err()
			}
			if err != nil || winner != "" && delay >= best {
				continue
			}
			winner, best = member, delay
			if pool.Options.Mode == "fallback" || cursor.firstReady {
				break
			}
		}
		choices[pool.ID] = winner
	}
	return nil
}

func graphProbeDependencies(graph generation.StateGraph, bindings connectioncatalog.Bindings, choices map[string]string, aliases map[string]bool) (map[string]bool, error) {
	targets, _, err := graph.ResolveBindings(bindings, choices)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]connectiongraph.Target, len(targets))
	var pending []string
	for _, target := range targets {
		byID[target.ID] = target
		if aliases[target.ID] {
			pending = append(pending, target.ID)
		}
	}
	seen := make(map[string]bool)
	for len(pending) != 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		target := byID[id]
		pending = append(pending, target.Members...)
		pending = append(pending, target.Fallback...)
		if target.Transit != "" {
			pending = append(pending, target.Transit)
		}
	}
	return seen, nil
}

func (s *supervisedCore) monitorGraphPools(ctx context.Context, service *refresh.Service, port, budget int, epoch uint64, current func() bool, monitor *graphPoolMonitor, bindingOnly bool) error {
	head, state, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return err
	}
	defer state.Close()
	manifest, err := state.Manifest()
	if err != nil {
		return err
	}
	if len(manifest.PoolChoices) == 0 {
		return nil
	}
	scope, err := s.pathScope()
	if err != nil {
		return err
	}
	choices := maps.Clone(manifest.PoolChoices)
	var applied settings.Config
	if json.Unmarshal(manifest.Applied, &applied) != nil {
		return generation.ErrInvalidState
	}
	monitor.liveness = graphPolicyLiveness(applied.Policies)
	monitor.policyPools = configuredGraphHealthPools(applied)
	monitor.cascadeIntervals = graphCascadeProbeIntervals(applied)
	vpnBinding, vpnChanged := graphSystemVPNBinding(ctx, applied, monitor.vpnBinding)
	// Publish a recreated device's identity before potentially slow health
	// probes. Rebinding uses the acknowledged selections and no new choices.
	if vpnChanged {
		monitor.nextCheck = time.Time{}
	} else if bindingOnly {
		return ctx.Err()
	} else {
		probes, stop := context.WithTimeoutCause(ctx, 20*time.Second, errGraphPoolProbeBudget)
		if dns := graphProbeDNSFor(applied); monitor.dns != dns {
			monitor.pools = nil
			monitor.dns = dns
		}
		err = monitor.check(probes, ctx, scope, port, budget, epoch, state.Connections(), manifest.Bindings, choices, time.Now(), probeGraphPath)
		stop()
		if ctx.Err() != nil || scope.Err() != nil || err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
	}
	if maps.Equal(choices, manifest.PoolChoices) && !vpnChanged {
		return nil
	}
	apply, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = service.ApplyGraphPoolChoices(apply, head, choices, vpnChanged, validateGraphNetworkState,
		func(ctx context.Context, previous, next *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
			return s.stageGraphRuntime(ctx, previous, next, epoch, nil, func() bool { return current() && scope.Err() == nil })
		})
	if err != nil {
		monitor.retryUnpublishedChoices(manifest.PoolChoices, choices)
		return err
	}
	monitor.vpnBinding = vpnBinding
	pruneAcknowledgedGraph(apply, service.Store)
	return nil
}

// Keep all on-disk pool entries for compatible readers, but do not probe any
// removed route's group or carry its old choice into another publication.
func graphProbePools(pools []connectioncatalog.PoolSelection, bindings connectioncatalog.Bindings, choices map[string]string,
	active map[string]bool, measurements map[string]graphPoolHealth,
) []connectioncatalog.PoolSelection {
	return slices.DeleteFunc(pools, func(pool connectioncatalog.PoolSelection) bool {
		alias := bindings[pool.ID]
		unusedCascade := pool.Local && pool.Options.Dialect == "xroute" && strings.HasPrefix(alias, graphLocalTarget("cascade-")) && !active[alias]
		if active == nil || !unusedCascade && !dormantGraphPolicyPool(pool, bindings, active) {
			return false
		}
		choices[pool.ID] = ""
		delete(measurements, pool.ID)
		return true
	})
}

func graphPolicyLiveness(policies []settings.Policy) map[string]time.Duration {
	intervals := make(map[string]time.Duration, len(policies))
	for _, policy := range policies {
		if policy.Health.ActiveLivenessSeconds <= 0 {
			continue
		}
		interval := time.Duration(min(policy.Health.ActiveLivenessSeconds, 30)) * time.Second
		id := graphPolicyPool(policy.ID)
		intervals[id] = interval
		if policy.BackupConnection != "" {
			intervals[id+":primary"], intervals[id+":backup"] = interval, interval
		}
	}
	return intervals
}

// A cascade has one shared pool even when several routes use it. Let the
// shortest configured check interval govern it, including nested entries.
func graphCascadeProbeIntervals(config settings.Config) map[string]int64 {
	entries := make(map[string]string, len(config.Cascades))
	for _, cascade := range config.Cascades {
		entries[cascade.ID] = cascade.Transit
	}
	intervals := make(map[string]int64, len(entries))
	for _, policy := range config.Policies {
		seconds := policy.Health.ActiveCheckSeconds
		if seconds <= 0 {
			seconds = int(graphPoolInterval / time.Second)
		}
		ms := int64(seconds) * 1000
		for _, root := range []string{policy.ConnectionTarget, policy.BackupConnection} {
			for id := root; id != ""; {
				entry, exists := entries[id]
				if !exists {
					break
				}
				alias := graphLocalTarget(id)
				if prior := intervals[alias]; prior > 0 && prior <= ms {
					break
				}
				intervals[alias], id = ms, entry
			}
		}
	}
	return intervals
}

func withCascadeProbeInterval(pool connectioncatalog.PoolSelection, alias string, intervals map[string]int64) connectioncatalog.PoolSelection {
	if ms := intervals[alias]; ms > 0 && ms != graphPoolInterval.Milliseconds() {
		pool.Options.IntervalMS = &ms
	}
	return pool
}

func graphSystemVPNBinding(ctx context.Context, config settings.Config, previous string) (string, bool) {
	if len(config.SystemVPNs) == 0 {
		return "", false
	}
	inspect, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var acknowledged map[string]capture.SystemVPNBinding
	_ = json.Unmarshal([]byte(previous), &acknowledged)
	bindings := make(map[string]capture.SystemVPNBinding, len(config.SystemVPNs))
	for _, vpn := range config.SystemVPNs {
		binding, err := capture.ResolveSystemVPN(inspect, vpn.Network, vpn.DNS)
		if err == nil {
			bindings[vpn.ID] = binding
		} else if old, ok := acknowledged[vpn.ID]; ok {
			// Temporary link loss must not publish a new selection. Existing
			// sockets remain bound, and health still controls real failover.
			bindings[vpn.ID] = old
		}
	}
	if inspect.Err() != nil {
		return previous, false
	}
	body, _ := json.Marshal(bindings)
	return string(body), string(body) != previous
}

func pruneAcknowledgedGraph(ctx context.Context, store generation.Store) {
	if err := store.PruneState(ctx, validateGraphNetworkState); err != nil && ctx.Err() == nil {
		log.Printf("resproxy: graph catalog cleanup deferred: %v", err)
	}
}

// probeGraphPath makes a fresh request on the exact candidate path. It pins
// the root and all transits for the request and rejects redirects. Neither
// the normal route selection nor the LAN's WAN fallback can serve this probe.
func probeGraphPath(ctx context.Context, scope *xray.CoreScope, port int, plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
	ctx, stop := scope.RequestContext(ctx)
	defer stop()
	definition, err := xray.CompileResolvedPath(ctx, plan)
	if err != nil {
		if errors.Is(err, capture.ErrSystemVPNUnavailable) {
			return 0, err
		}
		return 0, errors.Join(errGraphProbeIncomplete, err)
	}
	lease, err := scope.Paths.AcquireFor(ctx, "graph-health", definition)
	if err != nil {
		return 0, errors.Join(errGraphProbeIncomplete, err)
	}
	defer lease.Release()
	pin, err := scope.Paths.PinDNSPath(lease.Tag)
	if err != nil {
		return 0, errors.Join(errGraphProbeIncomplete, err)
	}
	defer pin.Release()
	target, expect := options.ProbeURL, options.ExpectedStatus
	if target == "" {
		target = graphDefaultProbe
		if expect == "" {
			expect = "204"
		}
	}
	probe, cancel := context.WithTimeout(ctx, graphPathProbeTimeout(plan, options))
	defer cancel()
	request, err := http.NewRequestWithContext(probe, http.MethodHead, target, nil)
	if err != nil {
		return 0, errors.New("invalid graph health endpoint")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dnsroute.DialConnect(ctx, port, address, pin.Headers())
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	defer transport.CloseIdleConnections()
	start := time.Now()
	response, err := transport.RoundTrip(request)
	if err != nil {
		return 0, errors.New("graph health request failed")
	}
	_ = response.Body.Close()
	if !acceptGraphProbeStatus(response.StatusCode, expect) {
		return 0, errors.New("graph health response did not match the expected status")
	}
	return time.Since(start), scope.Err()
}

func graphPathProbeTimeout(plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) time.Duration {
	if options.TimeoutMS != nil && *options.TimeoutMS != 0 {
		return min(15*time.Second, time.Duration(*options.TimeoutMS)*time.Millisecond)
	}
	for _, target := range plan.Targets {
		if target.Graph.Transit == "" || !target.Graph.OuterUDP {
			continue
		}
		for _, base := range plan.Bases {
			if base.ID != target.Base {
				continue
			}
			var outbound struct {
				Protocol       string
				StreamSettings struct {
					MASQUESettings struct{ Warp *struct{} }
				}
			}
			if json.Unmarshal(base.Definition, &outbound) == nil && outbound.Protocol == "masque" &&
				outbound.StreamSettings.MASQUESettings.Warp != nil {
				// Allow the MASQUE handshake and the HTTPS request through it
				// to finish before releasing the owned path.
				return 12 * time.Second
			}
		}
	}
	return 5 * time.Second
}

func acceptGraphProbeStatus(code int, expected string) bool {
	switch expected {
	case "":
		return code >= 200 && code < 300
	case "*":
		return code >= 200 && code < 600
	}
	for _, interval := range strings.Split(expected, "/") {
		low, high, ranged := strings.Cut(interval, "-")
		if !ranged {
			high = low
		}
		first, firstErr := strconv.Atoi(low)
		last, lastErr := strconv.Atoi(high)
		if firstErr == nil && lastErr == nil && code >= first && code <= last {
			return true
		}
	}
	return false
}
