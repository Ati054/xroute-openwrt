package daemon

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/health"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphPoolMonitor(t *testing.T) {
	for _, mode := range []string{"url-test", "fallback", "select"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: xray.AdmitOwnOutbound}
			source := connectioncatalog.LocalSource
			exit := func(id, device string) connectioncatalog.Target {
				return connectioncatalog.Target{Source: source, Interface: device, Graph: connectiongraph.Target{
					ID: id, Kind: connectiongraph.Interface, TCP: true, UDP: true,
				}}
			}
			interval := int64(5000)
			ref, err := store.Build(ctx, connectioncatalog.Draft{Targets: []connectioncatalog.Target{
				exit("first", "wg-test-a"), exit("second", "wg-test-b"),
				{Source: source, Graph: connectiongraph.Target{ID: "pool", Kind: connectiongraph.Pool, Members: []string{"first", "second"}},
					Pool: &connectioncatalog.PoolOptions{Mode: mode, IntervalMS: &interval}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			graph, err := store.Open(ctx, ref)
			if err != nil {
				t.Fatal(err)
			}
			defer graph.Close()
			bindings := connectioncatalog.Bindings{"pool": "pool", "first": "first", "second": "second"}
			choices := map[string]string{"pool": "first"}
			var monitor graphPoolMonitor
			delays := map[string]time.Duration{"first": time.Second, "second": 300 * time.Millisecond}
			calls := 0
			probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
				calls++
				if delay := delays[plan.Root]; delay > 0 {
					return delay, nil
				}
				return 0, errors.New("test exit unavailable")
			}
			begin := time.Now()
			tick := func(offset time.Duration, budget int, want string) {
				t.Helper()
				if err := monitor.check(ctx, ctx, nil, 0, budget, 1, graph, bindings, choices, begin.Add(offset), probe); err != nil {
					t.Fatal(err)
				}
				if choices["pool"] != want {
					t.Fatalf("after %v, chose %q, want %q", offset, choices["pool"], want)
				}
			}
			tick(0, 2, "first")
			completed := calls
			tick(time.Second, 2, "first")
			if calls != completed {
				t.Fatal("probed before the group's interval")
			}
			if mode == "select" {
				if calls != 0 {
					t.Fatal("manual group was probed")
				}
				return
			}
			active, standby := "first", "second"
			if mode == "url-test" {
				tick(5*time.Second, 2, "second")
				active, standby = standby, active
			} else {
				tick(5*time.Second, 2, "first")
			}
			delays[active] = 0
			tick(10*time.Second, 2, active)
			tick(15*time.Second, 1, active)
			tick(16*time.Second, 1, standby)

			// Loss of every path withdraws the failing choice. A later probe
			// can recover it without a restart or a stale fallback selection.
			delays[standby] = 0
			tick(20*time.Second, 2, standby)
			tick(25*time.Second, 2, "")
			delays[active] = time.Second
			tick(30*time.Second, 2, active)
		})
	}
}

func TestGraphPrioritySurveysReservesAndRestoresPreferredMember(t *testing.T) {
	ctx := t.Context()
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: xray.AdmitOwnOutbound}
	members := []string{"active", "spare-a", "spare-b", "spare-c"}
	bindings := connectioncatalog.Bindings{"pool": "pool"}
	targets := []connectioncatalog.Target{{Source: connectioncatalog.LocalSource,
		Graph: connectiongraph.Target{ID: "pool", Kind: connectiongraph.Pool, Members: members},
		Pool:  &connectioncatalog.PoolOptions{Dialect: "xroute", Mode: "fallback"}}}
	for index, id := range members {
		bindings[id] = id
		targets = append(targets, connectioncatalog.Target{Source: connectioncatalog.LocalSource, Interface: "wg-test-" + string(rune('a'+index)),
			Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Interface, TCP: true, UDP: true}})
	}
	ref, err := store.Build(ctx, connectioncatalog.Draft{Targets: targets})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer graph.Close()
	choices := map[string]string{"pool": "active"}
	probed := map[string]int{}
	var currentProbes []string
	activeFailed := false
	probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
		probed[plan.Root]++
		currentProbes = append(currentProbes, plan.Root)
		if plan.Root == "active" {
			if activeFailed {
				return 0, errors.New("test active outage")
			}
			return time.Second, nil
		}
		return 10 * time.Millisecond, nil
	}
	monitor := graphPoolMonitor{liveness: map[string]time.Duration{"pool": 3 * time.Second}}
	start := time.Now()
	tick := func(offset time.Duration, budget int) {
		t.Helper()
		currentProbes = nil
		if err := monitor.check(ctx, ctx, nil, 0, budget, 1, graph, bindings, choices, start.Add(offset), probe); err != nil {
			t.Fatal(err)
		}
		if len(currentProbes) > budget {
			t.Fatalf("exceeded probe budget at %v: %v", offset, currentProbes)
		}
	}
	cycle := graphPoolInterval + 2*graphPoolColdRetry
	for _, offset := range []time.Duration{0, graphPoolColdRetry, 2 * graphPoolColdRetry, cycle,
		cycle + graphPoolColdRetry, cycle + 2*graphPoolColdRetry, 2 * cycle} {
		tick(offset, 2)
		if choices["pool"] != "active" || monitor.pools["pool"].nextMember != 0 {
			t.Fatal("survey displaced the healthy member or changed failover order")
		}
	}
	for _, spare := range members[1:] {
		if observation := monitor.pools["pool"].measured[spare]; probed[spare] < 2 ||
			!observation.available || start.Add(2*cycle).Sub(observation.at) >= 2*graphPoolInterval {
			t.Fatalf("reserve %s expired while the primary was healthy: %v", spare, probed)
		}
	}
	failAt := monitor.nextCheck.Sub(start)
	activeFailed = true
	tick(failAt, 1)
	confirmAt := failAt + 3*time.Second
	if choices["pool"] != "active" || !monitor.nextCheck.Equal(start.Add(confirmAt)) {
		t.Fatalf("first failure did not schedule prompt confirmation: choice=%q due=%v", choices["pool"], monitor.nextCheck)
	}
	tick(confirmAt-time.Millisecond, 1)
	if len(currentProbes) != 0 {
		t.Fatalf("unexpected early probe: %v", currentProbes)
	}
	tick(confirmAt, 1)
	if choices["pool"] != "active" || len(currentProbes) != 1 || currentProbes[0] != "active" {
		t.Fatalf("active failure was not rechecked first: %v", currentProbes)
	}
	tick(confirmAt, 1)
	if choices["pool"] != "spare-a" || len(currentProbes) != 1 || currentProbes[0] != "spare-a" {
		t.Fatalf("failover did not live-check the first spare: choice=%q probes=%v", choices["pool"], currentProbes)
	}

	// Reuse bounded survey lanes to verify recovery even with a one-probe
	// budget. One success followed by a failure must not qualify the primary.
	lastTick := confirmAt
	probePrimary := func(want string) {
		t.Helper()
		for range 12 {
			lastTick = max(lastTick+time.Second, monitor.nextCheck.Sub(start))
			tick(lastTick, 1)
			if len(currentProbes) == 1 && currentProbes[0] == "active" {
				if choices["pool"] != want {
					t.Fatalf("after rechecking the preferred node, choice=%q, want %q", choices["pool"], want)
				}
				return
			}
			if choices["pool"] != "spare-a" {
				t.Fatalf("changed priority without a live confirmation: %q", choices["pool"])
			}
		}
		t.Fatal("priority recovery starved under a one-probe budget")
	}
	activeFailed = false
	probePrimary("spare-a")
	if !monitor.nextCheck.Equal(start.Add(lastTick + graphPoolColdRetry)) {
		t.Fatal("the first recovery sample did not schedule a follow-up check")
	}
	activeFailed = true
	probePrimary("spare-a")
	activeFailed = false
	probePrimary("spare-a")
	probePrimary("spare-a")
	probePrimary("active")

	// Even one lane is enough to rotate the spares after checking the active member.
	monitor = graphPoolMonitor{}
	choices["pool"] = "active"
	activeFailed = false
	for round := 0; round < 20; round++ {
		tick(time.Duration(round)*time.Second, 1)
	}
	for _, spare := range members[1:] {
		if !monitor.pools["pool"].measured[spare].available {
			t.Fatalf("one-lane startup did not reach %s", spare)
		}
	}
}

func TestGraphPoolOwnershipDeferralPreservesChoiceAndChecksOtherExits(t *testing.T) {
	ctx := t.Context()
	source := connectioncatalog.LocalSource
	iface := func(id string) connectioncatalog.Target {
		return connectioncatalog.Target{Source: source, Interface: id, Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Interface, TCP: true, UDP: true}}
	}
	pool := func(id string, members ...string) connectioncatalog.Target {
		return connectioncatalog.Target{Source: source, Pool: &connectioncatalog.PoolOptions{Mode: "fallback"},
			Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Pool, Members: members}}
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: xray.AdmitOwnOutbound}
	ref, err := store.Build(ctx, connectioncatalog.Draft{Targets: []connectioncatalog.Target{
		iface("active"), iface("busy"), iface("ready"), pool("pool-active", "active"), pool("pool-ready", "busy", "ready"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer graph.Close()
	bindings := connectioncatalog.Bindings{"active": "active", "busy": "busy", "ready": "ready", "pool-active": "pool-active", "pool-ready": "pool-ready"}
	choices := map[string]string{"pool-active": "active", "pool-ready": ""}
	var monitor graphPoolMonitor
	var upstreamDown bool
	probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
		switch plan.Root {
		case "active":
			if upstreamDown {
				return 0, errors.New("graph health request failed")
			}
			return 0, errors.Join(errGraphProbeIncomplete, xray.ErrOwnedWireGuardConflict)
		case "busy":
			return 0, errors.Join(errGraphProbeIncomplete, xray.ErrOwnedWireGuardCapacity)
		case "ready":
			return 5 * time.Millisecond, nil
		default:
			t.Fatal("unexpected probe target")
			return 0, nil
		}
	}
	now := time.Now()
	if err := monitor.check(ctx, ctx, nil, 0, 3, 1, graph, bindings, choices, now, probe); err != nil {
		t.Fatal(err)
	}
	active, other := monitor.pools["pool-active"], monitor.pools["pool-ready"]
	if choices["pool-active"] != "active" || choices["pool-ready"] != "ready" || active.failures != 0 || !other.measured["ready"].available {
		t.Fatal("local WireGuard admission changed a healthy choice or starved later candidates", choices)
	}
	if _, measured := other.measured["busy"]; measured {
		t.Fatal("a local resource limit was recorded as network unavailability")
	}
	upstreamDown = true
	for i := 1; i <= 2; i++ {
		if err := monitor.check(ctx, ctx, nil, 0, 3, 1, graph, bindings, choices, now.Add(time.Duration(i)*graphPoolInterval), probe); err != nil {
			t.Fatal(err)
		}
	}
	if choices["pool-active"] != "" || choices["pool-ready"] != "ready" {
		t.Fatal("real network failure did not withdraw the dead path", choices)
	}
}

func TestGraphPoolMonitorRechecksRestoredCascadeAfterPublicationConflict(t *testing.T) {
	ctx := t.Context()
	imported, err := subscription.ParseConnectionGraphAdmitted(ctx, "fixture", []byte(`
proxies:
  - {name: Entry, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: Cascade, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: Entry}
`), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := imported.CatalogDraft(ctx, "fixture", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	var cascade string
	for _, target := range draft.Targets {
		if target.Graph.Transit != "" {
			cascade = target.Graph.ID
		}
	}
	local := connectioncatalog.LocalSource
	interval := int64(time.Minute / time.Millisecond)
	pool := func(id, member string) connectioncatalog.Target {
		return connectioncatalog.Target{Source: local, Graph: connectiongraph.Target{
			ID: id, Kind: connectiongraph.Pool, Members: []string{member},
		}, Pool: &connectioncatalog.PoolOptions{Dialect: "xroute", Mode: "fallback", IntervalMS: &interval}}
	}
	draft.Targets = append(draft.Targets,
		connectioncatalog.Target{Source: local, Interface: "wg-test", Graph: connectiongraph.Target{
			ID: "healthy", Kind: connectiongraph.Interface, TCP: true, UDP: true,
		}},
		pool("restored", cascade), pool("healthy-pool", "healthy"),
	)
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: xray.AdmitOwnOutbound}
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer graph.Close()
	bindings := connectioncatalog.Bindings{}
	for _, target := range draft.Targets {
		bindings[target.Graph.ID] = target.Graph.ID
	}
	acknowledged := map[string]string{"restored": cascade, "healthy-pool": "healthy"}
	var monitor graphPoolMonitor
	var cascadeCalls, healthyCalls int
	exitUp := false
	probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
		switch plan.Root {
		case cascade:
			if len(plan.Targets) != 2 {
				t.Fatal("probe did not include both hops")
			}
			cascadeCalls++
			if !exitUp {
				return 0, errors.New("entry reachable, exit unavailable")
			}
		case "healthy":
			healthyCalls++
		default:
			t.Fatalf("unexpected probe target %s", plan.Root)
		}
		return time.Millisecond, nil
	}
	begin := time.Now()
	tick := func(offset time.Duration, active map[string]string) map[string]string {
		t.Helper()
		proposed := maps.Clone(active)
		if err := monitor.check(ctx, ctx, nil, 0, 4, 1, graph, bindings, proposed, begin.Add(offset), probe); err != nil {
			t.Fatal(err)
		}
		return proposed
	}
	if first := tick(0, acknowledged); first["restored"] != cascade {
		t.Fatal("one failed probe withdrew the restored selection")
	}
	rejected := tick(2*time.Second, acknowledged)
	if rejected["restored"] != "" || rejected["healthy-pool"] != "healthy" {
		t.Fatal("failed cascade waited a full interval for its second probe", rejected)
	}

	// A concurrent publication changed the head, so the persisted choice is
	// still the old one. The outage must be proposed again on the next retry.
	monitor.retryUnpublishedChoices(acknowledged, rejected)
	confirmed := tick(12*time.Second, acknowledged)
	if confirmed["restored"] != "" || cascadeCalls != 3 || healthyCalls != 1 {
		t.Fatalf("retry missed the failed cascade or reprobed a healthy pool: choices=%v cascade=%d healthy=%d", confirmed, cascadeCalls, healthyCalls)
	}
	exitUp = true
	if recovered := tick(72*time.Second, confirmed); recovered["restored"] != cascade {
		t.Fatal("reachable cascade did not recover", recovered)
	}
}

func TestGraphPoolMonitorChecksLiveSingletonCascadeOnLivenessCadence(t *testing.T) {
	ctx := t.Context()
	graph, err := subscription.ParseConnectionGraphAdmitted(ctx, "fixture", []byte(`
proxies:
  - {name: Entry, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: Exit, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: Entry}
proxy-groups:
  - {name: Imported, type: fallback, proxies: [Exit], interval: 60}
`), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil || len(graph.Pools) != 1 || len(graph.Connections) != 2 {
		t.Fatal("fixture did not import a two-hop path", err)
	}
	draft, err := graph.CatalogDraft(ctx, "fixture", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	const policyID = "cascade"
	local, imported, cascade := graphPolicyPool(policyID), graph.Pools[0].ID, graph.Connections[1].ID
	interval := int64(time.Minute / time.Millisecond)
	draft.Targets = append(draft.Targets, connectioncatalog.Target{Source: connectioncatalog.LocalSource,
		Graph: connectiongraph.Target{ID: local, Kind: connectiongraph.Pool, Members: []string{cascade}},
		Pool:  &connectioncatalog.PoolOptions{Dialect: "xroute", Mode: "url-test", IntervalMS: &interval},
	})
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: xray.AdmitOwnOutbound}
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	bindings := connectioncatalog.Bindings{}
	for _, target := range draft.Targets {
		bindings[target.Graph.ID] = target.Graph.ID
	}
	monitor := graphPoolMonitor{liveness: graphPolicyLiveness([]settings.Policy{{ID: policyID, Health: health.Policy{ActiveLivenessSeconds: 3}}})}
	choices := map[string]string{local: cascade, imported: cascade}
	var localCalls, importedCalls int
	exitUp := true
	probe := func(_ context.Context, _ *xray.CoreScope, _ int, path connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
		if path.Root != cascade || len(path.Targets) != 2 {
			t.Fatal("probe bypassed a cascade hop")
		}
		if options.Dialect == "xroute" {
			localCalls++
		} else {
			importedCalls++
		}
		if !exitUp {
			return 0, errors.New("second hop unavailable")
		}
		return 21 * time.Millisecond, nil
	}
	begin := time.Now()
	tick := func(seconds, budget, wantCalls int, wantChoice string) {
		t.Helper()
		if err := monitor.check(ctx, ctx, nil, 0, budget, 1, snapshot, bindings, choices, begin.Add(time.Duration(seconds)*time.Second), probe); err != nil {
			t.Fatal(err)
		}
		if localCalls != wantCalls || choices[local] != wantChoice || choices[imported] != cascade || importedCalls != 1 {
			t.Fatalf("after %ds: local calls=%d, choice=%q, imported calls=%d", seconds, localCalls, choices[local], importedCalls)
		}
	}
	tick(0, 2, 1, cascade)
	if result := monitor.pools[local].measured[cascade]; result.delay != 21*time.Millisecond || result.at.IsZero() || !result.available {
		t.Fatal("active one-member cascade did not record a measurement", result)
	}
	exitUp = false
	tick(2, 1, 1, cascade)
	tick(3, 1, 2, cascade)
	tick(6, 1, 3, "")
	exitUp = true
	tick(9, 1, 4, cascade)
	if result := monitor.pools[local].measured[cascade]; result.delay != 21*time.Millisecond || !result.at.After(begin) || !result.available {
		t.Fatal("recovered cascade did not produce a fresh measurement", result)
	}
}
