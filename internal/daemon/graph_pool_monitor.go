package daemon

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type graphMeasurement struct {
	at, previousSuccess                       time.Time
	delay, previousDelay                      time.Duration
	available, repeatedFailure, usesInterface bool
	historyOnly                               bool
	fingerprint                               string
	choices                                   map[string]string
}

func (m graphMeasurement) lastSuccess() (time.Time, time.Duration) {
	if m.available {
		return m.at, m.delay
	}
	return m.previousSuccess, m.previousDelay
}

func graphProbeMeasurement(now time.Time, delay time.Duration, available bool, plan connectioncatalog.ResolvedPlan, previous graphMeasurement) graphMeasurement {
	measurement := graphMeasurement{at: now, delay: delay, available: available, fingerprint: plan.Fingerprint, choices: plan.Choices}
	for _, target := range plan.Targets {
		measurement.usesInterface = measurement.usesInterface || target.Graph.Kind == connectiongraph.Interface
	}
	if !available && !previous.at.IsZero() && previous.fingerprint == measurement.fingerprint && maps.Equal(previous.choices, measurement.choices) {
		measurement.previousSuccess, measurement.previousDelay = previous.lastSuccess()
		measurement.repeatedFailure = !previous.available
	}
	return measurement
}

type graphPoolHealth struct {
	active        string
	initial       bool
	checked       bool
	due           time.Time
	failures      uint32
	candidate     string
	wins          int
	nextMember    int
	nextReserve   int
	surveyPending bool
	pairedDelay   time.Duration
	pairedAt      time.Time
	measured      map[string]graphMeasurement
}

type graphPoolMonitor struct {
	generation       string
	epoch            uint64
	nextPool         int
	pools            map[string]graphPoolHealth
	nextCheck        time.Time
	vpnBinding       string
	liveness         map[string]time.Duration // generated policy-pool alias -> live-check interval
	policyPools      map[string]bool          // generated aliases in applied settings
	cascadeIntervals map[string]int64         // cascade aliases -> effective check intervals in milliseconds
	dns              graphProbeDNS
}

const graphPoolInterval = time.Minute
const graphPoolColdRetry = 5 * time.Second
const graphFastSurveyMaxMembers = 10
const graphPriorityRecoveryConfirmations = 3

var errGraphPoolProbeBudget = errors.New("graph health probe budget expired")

func graphPoolProbeInterval(options connectioncatalog.PoolOptions) time.Duration {
	if options.IntervalMS == nil || *options.IntervalMS == 0 {
		return graphPoolInterval
	}
	// The runtime has a shared tick and a finite number of probe lanes.
	return time.Duration(min(*options.IntervalMS, int64((24*time.Hour)/time.Millisecond))) * time.Millisecond
}

func (m *graphPoolMonitor) check(ctx, parent context.Context, scope *xray.CoreScope, port, budget int, epoch uint64,
	graph generation.StateGraph, bindings connectioncatalog.Bindings, choices map[string]string, now time.Time,
	probe graphMemberProbe,
) error {
	if m.pools == nil || m.generation != graph.Ref().Generation || m.epoch != epoch {
		m.generation, m.epoch, m.nextPool = graph.Ref().Generation, epoch, 0
		m.pools = make(map[string]graphPoolHealth)
	}
	pools, err := graph.Pools(bindings)
	if err != nil {
		return err
	}
	pools = graphProbePools(pools, bindings, choices, m.policyPools, m.pools)
	m.nextCheck = now.Add(graphPoolInterval)
	if len(pools) == 0 || budget < 1 {
		return nil
	}
	start := m.nextPool % len(pools)
	for offset := range pools {
		index := (start + offset) % len(pools)
		if budget == 0 {
			m.nextPool = index
			m.nextCheck = now
			break
		}
		pool := withCascadeProbeInterval(pools[index], bindings[pools[index].ID], m.cascadeIntervals)
		if pool.Options.Mode == "select" || pool.Options.Mode == connectioncatalog.StandbyPoolMode {
			continue
		}
		active := choices[pool.ID]
		health, known := m.pools[pool.ID]
		if active != health.active {
			health = graphPoolHealth{active: active, measured: health.measured, checked: health.checked, initial: !known && pool.Options.Dialect == "xroute"}
		}
		if now.Before(health.due) {
			if health.due.Before(m.nextCheck) {
				m.nextCheck = health.due
			}
			continue
		}
		// A long group must leave lanes for other routes and its transits.
		beforeProbe := health
		priorMeasurements := len(health.measured)
		used, choice, err := health.probe(ctx, scope, port, min(budget, 3), epoch, graph, bindings, choices, pool, now, probe)
		if err != nil {
			m.nextPool, m.nextCheck = index, now
			if errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(ctx), errGraphPoolProbeBudget) &&
				parent.Err() == nil && (scope == nil || scope.Err() == nil) {
				// The canceled check produced no result. Keep only completed
				// observations and let other pools go first on the next pass.
				beforeProbe.measured, beforeProbe.nextMember = health.measured, health.nextMember
				beforeProbe.nextReserve = health.nextReserve
				m.pools[pool.ID] = beforeProbe
				m.nextPool = (index + 1) % len(pools)
			}
			return err
		}
		budget -= used
		interval := graphPoolProbeInterval(pool.Options)
		// A local single-exit policy has no latency comparison to schedule.
		// Use its active liveness cadence for both loss and recovery. Imported
		// groups and local groups with alternatives keep their own cadence.
		if live := m.liveness[bindings[pool.ID]]; live > 0 && pool.Options.Dialect == "xroute" && len(pool.Members) == 1 {
			interval = live
			if health.failures >= graphPoolFailureThreshold(pool.Options) {
				// With a one-lane budget there is no replacement to survey.
				choice = ""
			}
		}
		if !health.checked && active == "" && choice == "" && pool.Options.Dialect == "xroute" &&
			len(pool.Members) > 1 && len(health.measured) != 0 {
			interval = min(interval, graphPoolColdRetry)
		}
		if active != "" && choice == active && pool.Options.Dialect == "xroute" && len(pool.Members) <= graphFastSurveyMaxMembers &&
			(health.surveyPending || len(health.measured) < len(pool.Members) && len(health.measured) > priorMeasurements) {
			interval = min(interval, graphPoolColdRetry)
		}
		if localPriorityPool(pool) && active != "" && choice == active && !health.initial && health.failures != 0 &&
			health.failures < graphPoolFailureThreshold(pool.Options) {
			confirmation := graphPoolColdRetry
			if live := m.liveness[bindings[pool.ID]]; live > 0 {
				confirmation = min(confirmation, live)
			}
			interval = min(interval, confirmation)
		}
		if localPriorityPool(pool) && choice == active && health.candidate != "" {
			interval = min(interval, graphPoolColdRetry)
		}
		health.checked = true
		health.due = now.Add(interval)
		// Recheck a restored XRoute selection promptly after its first failed
		// probe while retaining the configured failure threshold.
		needsConfirmation := health.initial && health.failures != 0
		needsReplacement := health.failures >= graphPoolFailureThreshold(pool.Options)
		if health.pairedDelay != 0 || active != "" && choice == active && (needsConfirmation || needsReplacement) {
			health.due = now
		}
		if health.due.Before(m.nextCheck) {
			m.nextCheck = health.due
		}
		m.pools[pool.ID] = health
		choices[pool.ID] = choice
	}
	return nil
}

// Retry only selections rejected by publication. The next monitor pass
// evaluates them again against the latest acknowledged state.
func (m *graphPoolMonitor) retryUnpublishedChoices(applied, proposed map[string]string) {
	for id, member := range proposed {
		if member == applied[id] {
			continue
		}
		health := m.pools[id]
		health.due = time.Time{}
		m.pools[id] = health
	}
}

func graphPoolFailureThreshold(options connectioncatalog.PoolOptions) uint32 {
	if options.MaxFailures != nil && *options.MaxFailures > 0 {
		return *options.MaxFailures
	}
	return 2
}

func graphWireGuardProbeDeferred(err error) bool {
	return errors.Is(err, xray.ErrOwnedWireGuardConflict) || errors.Is(err, xray.ErrOwnedWireGuardCapacity)
}

func localPriorityPool(pool connectioncatalog.PoolSelection) bool {
	return pool.Options.Mode == "fallback" && pool.Options.Dialect == "xroute"
}

func (h *graphPoolHealth) probe(ctx context.Context, scope *xray.CoreScope, port, budget int, epoch uint64,
	graph generation.StateGraph, bindings connectioncatalog.Bindings, choices map[string]string,
	pool connectioncatalog.PoolSelection, now time.Time, probe graphMemberProbe,
) (int, string, error) {
	h.surveyPending = false
	targets, paths, err := graph.ResolveBindings(bindings, choices)
	if err != nil {
		return 0, h.active, err
	}
	usable, err := graph.Evaluate(epoch, nil, paths)
	if err != nil {
		return 0, h.active, err
	}
	check := func(member string) (time.Duration, bool, error) {
		root := targets[member]
		switch root.Kind {
		case connectiongraph.Node, connectiongraph.Pool, connectiongraph.Interface:
		default:
			return 0, false, nil
		}
		members, err := usable.EligibleFor(root.ID, "tcp", 0)
		if err != nil {
			return 0, false, err
		}
		if len(members) == 0 {
			return 0, false, nil
		}
		plan, err := graph.Resolve(ctx, usable, root.ID, "tcp", 0)
		if err != nil {
			return 0, false, err
		}
		delay, failure := probe(ctx, scope, port, plan, pool.Options)
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		if scope != nil && scope.Err() != nil {
			return 0, false, scope.Err()
		}
		if errors.Is(failure, errGraphProbeIncomplete) {
			return 0, false, failure
		}
		if h.measured == nil {
			h.measured = make(map[string]graphMeasurement)
		}
		h.measured[member] = graphProbeMeasurement(now, delay, failure == nil, plan, h.measured[member])
		return delay, failure == nil, nil
	}
	remaining := budget
	threshold := graphPoolFailureThreshold(pool.Options)
	var activeDelay time.Duration
	if now.Sub(h.pairedAt) <= 10*time.Second {
		activeDelay = h.pairedDelay
	}
	h.pairedDelay = 0
	// With only one lane, spend the next round looking for a replacement
	// after the current member fails its final confirmation.
	if h.active != "" && activeDelay == 0 && (remaining > 1 || h.failures < threshold) {
		delay, reachable, err := check(h.active)
		// A local construction conflict is not an observation of the
		// selected path. Keep serving it and let other pools use their lanes.
		if graphWireGuardProbeDeferred(err) {
			return budget - remaining + 1, h.active, nil
		}
		if err != nil {
			return 0, h.active, err
		}
		remaining--
		if reachable {
			h.initial = false
			h.failures = 0
			activeDelay = delay
			if remaining == 0 && (pool.Options.Mode == "url-test" && len(pool.Members) > 1 ||
				localPriorityPool(pool) && h.priorityReserveDue(pool, now)) {
				h.pairedDelay = delay
				h.pairedAt = now
			}
		} else {
			if h.failures < threshold {
				h.failures++
			}
			h.candidate, h.wins = "", 0
			if h.failures < threshold {
				return budget - remaining, h.active, nil
			}
		}
	}
	return h.compare(ctx, budget, remaining, pool, now, activeDelay, threshold, check)
}

func (h *graphPoolHealth) compare(ctx context.Context, budget, remaining int, pool connectioncatalog.PoolSelection, now time.Time,
	activeDelay time.Duration, threshold uint32, check func(string) (time.Duration, bool, error),
) (int, string, error) {
	unavailable := h.active == "" || h.failures >= threshold
	if remaining == 0 || !unavailable && activeDelay == 0 {
		return budget - remaining, h.active, nil
	}
	if !unavailable && pool.Options.Mode == "fallback" {
		choice := h.active
		if localPriorityPool(pool) {
			remaining, choice = h.surveyPriorityReserves(ctx, pool, now, remaining, check)
		}
		if err := ctx.Err(); err != nil {
			return 0, h.active, err
		}
		return budget - remaining, choice, nil
	}
	start := h.nextMember % len(pool.Members)
	// Retest a winning challenger before advancing through the pool.
	if h.candidate != "" {
		for index, member := range pool.Members {
			if member == h.candidate {
				start = index
				break
			}
		}
	}
	var winner string
	var best time.Duration
	tolerance := 200 * time.Millisecond
	if pool.Options.ToleranceMS != nil {
		tolerance = time.Duration(*pool.Options.ToleranceMS) * time.Millisecond
	}
	for offset := range pool.Members {
		if remaining == 0 || ctx.Err() != nil {
			break
		}
		index := (start + offset) % len(pool.Members)
		member := pool.Members[index]
		if member == h.active {
			continue
		}
		delay, reachable, err := check(member)
		if err != nil && !graphWireGuardProbeDeferred(err) {
			return 0, h.active, err
		}
		remaining--
		h.nextMember = (index + 1) % len(pool.Members)
		if reachable && (unavailable || activeDelay-delay > tolerance) && (winner == "" || delay < best) {
			winner, best = member, delay
			if pool.Options.Mode == "fallback" || member == h.candidate {
				break
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, h.active, err
	}
	if unavailable {
		return budget - remaining, winner, nil
	}
	if winner == "" || winner != h.candidate {
		h.candidate, h.wins = winner, 0
	}
	if winner != "" {
		h.wins++
		if h.wins >= 2 {
			return budget - remaining, winner, nil
		}
	}
	return budget - remaining, h.active, nil
}

func (h *graphPoolHealth) priorityReserveDue(pool connectioncatalog.PoolSelection, now time.Time) bool {
	interval := graphPoolProbeInterval(pool.Options)
	for _, member := range pool.Members {
		if member != h.active && !now.Before(h.measured[member].at.Add(h.priorityReserveInterval(member, interval))) {
			return true
		}
	}
	return false
}

func (h *graphPoolHealth) priorityReserveInterval(member string, interval time.Duration) time.Duration {
	if member == h.candidate {
		return min(interval, graphPoolColdRetry)
	}
	return interval
}

func (h *graphPoolHealth) surveyPriorityReserves(ctx context.Context, pool connectioncatalog.PoolSelection, now time.Time,
	remaining int, check func(string) (time.Duration, bool, error),
) (int, string) {
	interval := graphPoolProbeInterval(pool.Options)
	start := h.nextReserve % len(pool.Members)
	activeIndex := slices.Index(pool.Members, h.active)
	candidateIndex := slices.Index(pool.Members, h.candidate)
	if candidateIndex >= 0 && !now.Before(h.measured[h.candidate].at.Add(h.priorityReserveInterval(h.candidate, interval))) {
		start = candidateIndex
	}
	refreshed := false
	for offset := range pool.Members {
		index := (start + offset) % len(pool.Members)
		member := pool.Members[index]
		previous := h.measured[member]
		if member == h.active || now.Before(previous.at.Add(h.priorityReserveInterval(member, interval))) {
			continue
		}
		if remaining == 0 || ctx.Err() != nil {
			h.surveyPending = refreshed
			break
		}
		// Keep this cursor separate from the failover order. An inconclusive
		// survey leaves the last observation intact and cannot stop other pools.
		_, reachable, err := check(member)
		refreshed = refreshed || h.measured[member].at.Equal(now)
		h.nextReserve = (index + 1) % len(pool.Members)
		remaining--
		if index >= activeIndex {
			continue
		}
		// Only fresh checks of a higher-priority path can restore it.
		// Losing a confirmation keeps the working reserve selected.
		if err != nil || !reachable {
			if member == h.candidate {
				h.candidate, h.wins, candidateIndex = "", 0, -1
			}
			continue
		}
		if member == h.candidate {
			if !previous.available || now.Sub(previous.at) > 2*interval {
				h.wins = 0
			}
			h.wins++
			if h.wins >= graphPriorityRecoveryConfirmations {
				return remaining, member
			}
		} else if candidateIndex < 0 || index < candidateIndex {
			h.candidate, h.wins, candidateIndex = member, 1, index
		}
	}
	return remaining, h.active
}
