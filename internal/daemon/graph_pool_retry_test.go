package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphPoolColdRetryOnlyOnceForEmptyXRouteGroup(t *testing.T) {
	for _, tc := range []struct {
		name, dialect string
		firstReady    bool
		retryReady    bool
		earlyRetry    bool
		single        bool
	}{
		{name: "recovers", dialect: "xroute", retryReady: true, earlyRetry: true},
		{name: "still-unavailable", dialect: "xroute", earlyRetry: true},
		{name: "already-ready", dialect: "xroute", firstReady: true},
		{name: "imported", dialect: "clash"},
		{name: "single-member", dialect: "xroute", single: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			members := []string{"first", "second"}
			if tc.single {
				members = members[:1]
			}
			graph, bindings := retryMonitorGraph(t, retryPool(tc.dialect, "pool", members...))
			choices := map[string]string{"pool": ""}
			var monitor graphPoolMonitor
			var calls []string
			ready := tc.firstReady
			probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
				calls = append(calls, plan.Root)
				if ready {
					return time.Millisecond, nil
				}
				return 0, errors.New("unreachable test path")
			}
			now := time.Unix(1000, 0)
			check := func(offset time.Duration) {
				t.Helper()
				tick := now.Add(offset)
				if tick.Before(monitor.nextCheck) {
					return
				}
				if err := monitor.check(ctx, ctx, nil, 0, 1, 1, graph, bindings, choices, tick, probe); err != nil {
					t.Fatal(err)
				}
			}
			check(0)
			due := graphPoolInterval
			if tc.earlyRetry {
				due = graphPoolColdRetry
			}
			if !monitor.nextCheck.Equal(now.Add(due)) || !reflect.DeepEqual(calls, []string{"first"}) {
				t.Fatal("unexpected first-pass retry time or budget", monitor.nextCheck, calls)
			}
			check(graphPoolColdRetry - time.Second)
			if len(calls) != 1 {
				t.Fatal("probed before the next scheduled pass", calls)
			}
			ready = tc.retryReady
			check(graphPoolColdRetry)
			if !tc.earlyRetry {
				if len(calls) != 1 {
					t.Fatal("healthy or imported group used the cold retry", calls)
				}
				return
			}
			want := ""
			if tc.retryReady {
				want = "second"
			}
			if choices["pool"] != want || !reflect.DeepEqual(calls, []string{"first", "second"}) ||
				!monitor.nextCheck.Equal(now.Add(graphPoolColdRetry+graphPoolInterval)) {
				t.Fatal("cold retry lost the cursor, used extra probes, or changed the normal interval", choices, calls, monitor.nextCheck)
			}
			check(2 * graphPoolColdRetry)
			if len(calls) != 2 {
				t.Fatal("the cold retry was repeated before the normal interval", calls)
			}
		})
	}
}

// Expire the probe clock during a particular lookup without using sleeps.
type testGraphPoolDeadline struct{ context.Context }

func (c testGraphPoolDeadline) Err() error {
	if errors.Is(context.Cause(c.Context), errGraphPoolProbeBudget) {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}

func TestGraphPoolProbeBudgetYieldsToOtherPoolsAndRetainsCompletedCursor(t *testing.T) {
	for _, tc := range []struct {
		name         string
		expireChild  bool
		cancelParent bool
	}{
		{name: "local-deadline", expireChild: true},
		{name: "parent-canceled", cancelParent: true},
		{name: "parent-canceled-after-deadline", expireChild: true, cancelParent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			graph, bindings := retryMonitorGraph(t,
				retryPool("xroute", "a-long", "a-first", "a-second", "a-third"),
				retryPool("xroute", "z-short", "z-ready"))
			choices := map[string]string{"a-long": "", "z-short": ""}
			var monitor graphPoolMonitor
			parent, cancelParent := context.WithCancel(ctx)
			defer cancelParent()
			probeClock, expire := context.WithCancelCause(parent)
			defer expire(nil)
			probeContext := testGraphPoolDeadline{probeClock}
			var visited []string
			probe := func(probeCtx context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
				visited = append(visited, plan.Root)
				if plan.Root == "a-first" {
					return 0, errors.New("first path completed with failure")
				}
				if tc.expireChild {
					expire(errGraphPoolProbeBudget)
				}
				if tc.cancelParent {
					cancelParent()
				}
				return 0, probeCtx.Err()
			}
			now := time.Unix(1000, 0)
			err := monitor.check(probeContext, parent, nil, 0, 4, 1, graph, bindings, choices, now, probe)
			if !reflect.DeepEqual(visited, []string{"a-first", "a-second"}) || choices["a-long"] != "" || choices["z-short"] != "" {
				t.Fatal("an interrupted pool changed a route or visited the wrong nodes", visited, choices)
			}
			if tc.cancelParent {
				if !errors.Is(err, probeContext.Err()) || monitor.nextPool != 0 || len(monitor.pools) != 0 {
					t.Fatal("manual cancellation rotated the pool order or saved partial state", err, monitor.nextPool)
				}
				return
			}
			long := monitor.pools["a-long"]
			if !errors.Is(err, context.DeadlineExceeded) || monitor.nextPool != 1 || long.nextMember != 1 ||
				len(long.measured) != 1 || !long.measured["a-first"].at.Equal(now) || long.checked {
				t.Fatal("local deadline did not preserve only the finished probe and advance to the next pool", err, long)
			}
			probe = func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
				visited = append(visited, plan.Root)
				return time.Millisecond, nil
			}
			for tick := 1; tick <= 2; tick++ {
				if err := monitor.check(ctx, ctx, nil, 0, 1, 1, graph, bindings, choices, now.Add(time.Duration(tick)*time.Second), probe); err != nil {
					t.Fatal(err)
				}
			}
			if choices["z-short"] != "z-ready" || choices["a-long"] != "a-second" ||
				!reflect.DeepEqual(visited, []string{"a-first", "a-second", "z-ready", "a-second"}) {
				t.Fatal("an unresponsive pool starved a healthy pool or lost its cursor", choices, visited)
			}
		})
	}
}

func retryPool(dialect, id string, members ...string) connectioncatalog.Target {
	return connectioncatalog.Target{Source: connectioncatalog.LocalSource,
		Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Pool, Members: members},
		Pool:  &connectioncatalog.PoolOptions{Dialect: dialect, Mode: "fallback"}}
}

func retryMonitorGraph(t *testing.T, pools ...connectioncatalog.Target) (*connectioncatalog.Snapshot, connectioncatalog.Bindings) {
	t.Helper()
	targets := append([]connectioncatalog.Target(nil), pools...)
	bindings := connectioncatalog.Bindings{}
	for _, pool := range pools {
		bindings[pool.Graph.ID] = pool.Graph.ID
		for _, id := range pool.Graph.Members {
			if _, present := bindings[id]; present {
				continue
			}
			bindings[id] = id
			targets = append(targets, connectioncatalog.Target{Source: connectioncatalog.LocalSource, Interface: id,
				Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Interface, TCP: true, UDP: true}})
		}
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: xray.AdmitOwnOutbound}
	ref, err := store.Build(t.Context(), connectioncatalog.Draft{Targets: targets})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = graph.Close() })
	return graph, bindings
}
