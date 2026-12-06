package daemon

import (
	"errors"
	"maps"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/agentport"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/healthcontract"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphMonitorRestoresDisplayObservationsAfterRestart(t *testing.T) {
	now := time.Now()
	options := connectioncatalog.PoolOptions{Mode: "fallback", Dialect: "xroute"}
	pool := connectioncatalog.PoolSelection{Options: options, Members: []string{"current", "interface", "old"}}
	newView := func() graphMonitorView {
		return graphMonitorView{pools: map[string]connectioncatalog.PoolSelection{"pool": pool},
			fingerprints: map[string]string{"current": "path", "interface": "vpn", "old": "old-path"},
			choices:      map[string]string{"transit": "entry"}, measurements: make(map[string]graphPoolHealth)}
	}
	before := newView()
	before.measurements["pool"] = graphPoolHealth{measured: map[string]graphMeasurement{
		"current":   {at: now, delay: 237 * time.Millisecond, available: true, fingerprint: "path", choices: map[string]string{"transit": "entry"}},
		"interface": {at: now, available: true, fingerprint: "vpn", usesInterface: true, delay: 53 * time.Millisecond},
		"old":       {at: now.Add(-10 * time.Minute), available: true, fingerprint: "old-path"},
	}}
	path := filepath.Join(t.TempDir(), graphObservationsFile)
	if err := before.saveObservations(path, now); err != nil {
		t.Fatal(err)
	}
	after := newView()
	after.restoreObservations(path, now.Add(time.Second))
	read := after.measurements["pool"].measured
	if len(read) != 3 || !read["current"].at.Equal(now) || read["current"].delay != 237*time.Millisecond ||
		!read["interface"].historyOnly || read["interface"].delay != 53*time.Millisecond ||
		!read["old"].at.Equal(now.Add(-10*time.Minute)) {
		t.Fatalf("incorrect restart observations: %+v", read)
	}
	after.targets = map[string]connectiongraph.Target{"current": {Kind: connectiongraph.Node},
		"interface": {Kind: connectiongraph.Interface}, "old": {Kind: connectiongraph.Node}}
	var entry agentport.MonitorPolicy
	var state healthcontract.RuntimePolicy
	after.addNodes(&entry, &state, "pool", after.measurements, now.Add(time.Second))
	vpn := entry.Nodes[1]
	if !vpn.ObservationStale || vpn.Available || vpn.LatestDelayMS != nil || vpn.HistoricalDelayMS == nil ||
		*vpn.HistoricalDelayMS != 53 || vpn.LastGoodAt != float64(now.Unix()) || entry.HealthyReserves != 1 {
		t.Fatalf("restored interface history counted as fresh or became invisible: %+v", vpn)
	}
	for _, changed := range []func(*graphMonitorView){
		func(v *graphMonitorView) { v.fingerprints["current"] = "changed exit" },
		func(v *graphMonitorView) { v.choices["transit"] = "other entry" },
		func(v *graphMonitorView) { v.dns.proxy = "https://new-dns.example" },
		func(v *graphMonitorView) { v.pools["pool"] = connectioncatalog.PoolSelection{Members: pool.Members} },
	} {
		other := newView()
		changed(&other)
		other.restoreObservations(path, now.Add(time.Second))
		if _, exists := other.measurements["pool"].measured["current"]; exists {
			t.Fatal("reused a sample for a changed path or probe contract")
		}
	}
}

func TestGraphMonitorUsesParentProbeOnlyForSelectedNestedMember(t *testing.T) {
	now := time.Now()
	view := graphMonitorView{
		pools:   map[string]connectioncatalog.PoolSelection{"parent": {Members: []string{"child"}}, "child": {Members: []string{"selected", "reserve"}}},
		targets: map[string]connectiongraph.Target{"child": {ID: "child-alias", Kind: connectiongraph.Pool}, "selected": {Kind: connectiongraph.Node}, "reserve": {Kind: connectiongraph.Node}},
		byAlias: map[string]string{"chosen": "selected"}, choices: map[string]string{"child-alias": "chosen"},
	}
	var entry agentport.MonitorPolicy
	state := healthcontract.RuntimePolicy{RuntimeSelected: "selected", RuntimeConfirmed: true}
	view.addNodes(&entry, &state, "parent", map[string]graphPoolHealth{
		"parent": {measured: map[string]graphMeasurement{"child": {at: now, delay: 125 * time.Millisecond, available: true}}},
	}, now)
	if state.Node == nil || state.Node.LatestDelayMS == nil || *state.Node.LatestDelayMS != 125 ||
		len(entry.Nodes) != 2 || entry.Nodes[1].LastProbeAt != 0 || entry.HealthyReserves != 0 {
		t.Fatalf("whole-path probe did not reach only the selected leaf: %+v", entry.Nodes)
	}
}

func TestGraphMonitorRetainsOnlyMatchingObservations(t *testing.T) {
	now := time.Now()
	pool := connectioncatalog.PoolSelection{Members: []string{"warp"}}
	previous := graphMonitorView{
		pools: map[string]connectioncatalog.PoolSelection{"reserve": pool},
		measurements: map[string]graphPoolHealth{"reserve": {measured: map[string]graphMeasurement{
			"warp": {at: now, fingerprint: "unchanged", choices: map[string]string{"transit": "entry"}, available: true, delay: 507 * time.Millisecond},
		}}},
	}
	for _, tc := range []struct {
		name   string
		change func(*graphMonitorView)
		age    time.Duration
		want   bool
	}{
		{name: "unrelated edit", want: true},
		{name: "changed connection", change: func(v *graphMonitorView) { v.fingerprints["warp"] = "changed" }},
		{name: "changed cascade entry", change: func(v *graphMonitorView) { v.choices["transit"] = "other" }},
		{name: "changed DNS", change: func(v *graphMonitorView) { v.dns.proxy = "https://dns.example" }},
		{name: "removed pool", change: func(v *graphMonitorView) { delete(v.pools, "reserve") }},
		{name: "changed probe", change: func(v *graphMonitorView) {
			v.pools["reserve"] = connectioncatalog.PoolSelection{Members: pool.Members, Options: connectioncatalog.PoolOptions{ProbeURL: "https://other.example"}}
		}},
		{name: "stale observation keeps its timestamp", age: 2*graphPoolInterval + time.Second, want: true},
		{name: "expired observation", age: graphObservationHistory + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := graphMonitorView{pools: maps.Clone(previous.pools), measurements: make(map[string]graphPoolHealth),
				fingerprints: map[string]string{"warp": "unchanged"}, choices: map[string]string{"transit": "entry"}}
			if tc.change != nil {
				tc.change(&view)
			}
			view.carryMeasurements(&previous, now.Add(tc.age))
			observation, exists := view.measurements["reserve"].measured["warp"]
			if exists != tc.want || exists && (!observation.at.Equal(now) || observation.delay != 507*time.Millisecond) {
				t.Fatalf("unexpected retained observation: %+v", observation)
			}
		})
	}
}

func TestGraphMonitorDisplaysFailureOnlyAfterRepeatedProbe(t *testing.T) {
	start := time.Now()
	view := graphMonitorView{
		generation:   "after-apply",
		pools:        map[string]connectioncatalog.PoolSelection{"reserve": {Members: []string{"warp"}}},
		targets:      map[string]connectiongraph.Target{"warp": {Kind: connectiongraph.Node}},
		fingerprints: map[string]string{"warp": "unchanged"},
		measurements: map[string]graphPoolHealth{"reserve": {measured: map[string]graphMeasurement{
			"warp": {at: start, available: true, delay: 507 * time.Millisecond, fingerprint: "unchanged"},
		}}},
	}
	plan := connectioncatalog.ResolvedPlan{Plan: connectioncatalog.Plan{Fingerprint: "unchanged"}}
	monitor := graphPoolMonitor{generation: view.generation, epoch: 2}
	var prior graphMeasurement
	for _, step := range []struct {
		name                        string
		available, displayAvailable bool
		at                          time.Time
		wantDelay                   int
		wantObservation             bool
		wantHistory                 int
	}{
		{"first failure after apply", false, true, start.Add(time.Second), 507, true, 0},
		{"second failure", false, false, start.Add(2 * time.Second), 0, true, 507},
		{"recovery", true, true, start.Add(3 * time.Second), 620, true, 0},
		{"single failure after recovery", false, true, start.Add(4 * time.Second), 620, true, 0},
		{"recovery before expiry", true, true, start.Add(5 * time.Second), 620, true, 0},
		{"single failure without a fresh success", false, false, start.Add(3 * graphPoolInterval), 0, true, 620},
		{"repeated failure without a fresh success", false, false, start.Add(3*graphPoolInterval + time.Second), 0, true, 620},
	} {
		prior = graphProbeMeasurement(step.at, 620*time.Millisecond, step.available, plan, prior)
		monitor.pools = map[string]graphPoolHealth{"reserve": {measured: map[string]graphMeasurement{"warp": prior}}}
		view.mergeMeasurements(&monitor, 2)
		var entry agentport.MonitorPolicy
		var state healthcontract.RuntimePolicy
		view.addNodes(&entry, &state, "reserve", view.measurements, step.at)
		if node := entry.Nodes[0]; prior.available != step.available || node.Available != step.displayAvailable || (node.LastProbeAt > 0) != step.wantObservation ||
			(step.wantDelay == 0 && node.LatestDelayMS != nil) ||
			(step.wantDelay != 0 && (node.LatestDelayMS == nil || *node.LatestDelayMS != step.wantDelay)) ||
			(step.wantHistory == 0 && node.HistoricalDelayMS != nil) ||
			(step.wantHistory != 0 && (node.HistoricalDelayMS == nil || *node.HistoricalDelayMS != step.wantHistory)) {
			t.Fatalf("%s: probe=%+v, display=%+v", step.name, prior, node)
		}
	}
}

func TestGraphMonitorUsesConfirmedPathsAndFreshPoolEvidence(t *testing.T) {
	now := time.Now()
	targets := map[string]connectiongraph.Target{
		"pool-home": {ID: "home", Kind: connectiongraph.Pool},
		"pool-tv":   {ID: "tv", Kind: connectiongraph.Pool},
		"node-a":    {ID: "a", Kind: connectiongraph.Node},
		"node-b":    {ID: "b", Kind: connectiongraph.Node},
	}
	view := graphMonitorView{
		routes:   []generation.StateRoute{{Policy: "home", Target: "pool-home"}, {Policy: "tv", Target: "pool-tv"}},
		bindings: map[string]string{"pool-home": "home", "pool-tv": "tv", "node-a": "a", "node-b": "b"},
		labels:   map[string]string{"a": "Server A", "b": "Server B"},
		choices:  map[string]string{"home": "a", "tv": "b"},
		byAlias:  map[string]string{"a": "node-a", "b": "node-b"},
		targets:  targets,
		pools: map[string]connectioncatalog.PoolSelection{
			"pool-home": {Members: []string{"node-a", "node-b"}},
			"pool-tv":   {Members: []string{"node-a", "node-b"}},
		},
	}
	measurements := map[string]graphPoolHealth{
		"pool-home": {measured: map[string]graphMeasurement{
			"node-a": {at: now, delay: 27 * time.Millisecond, available: true},
			"node-b": {at: now, delay: 83 * time.Millisecond, available: true},
		}},
		"pool-tv": {measured: map[string]graphMeasurement{
			"node-a": {at: now.Add(-3 * graphPoolInterval), delay: 90 * time.Millisecond, available: true},
			"node-b": {at: now.Add(-24 * time.Hour), delay: 97 * time.Millisecond, available: true},
		}},
	}
	for _, tc := range []struct {
		name, tvTag, tvTarget  string
		wantConfirmed, wantWAN bool
	}{
		{"independent live pools", "route-tag-b", "pool-tv", true, false},
		{"foreign pool", "route-tag-a", "pool-home", false, false},
		{"fallback WAN", "direct-wan", "", true, true},
		{"blocked", "block", "", true, false},
		{"read-back unavailable", "", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := view.snapshot(now, measurements, func(selector string) (xray.OwnedSelectionState, error) {
				if selector == (xray.GraphRouteKey{Policy: "home"}).Selector(connectiongraph.TCPFlow) {
					return xray.OwnedSelectionState{Tag: "route-tag-a", Node: "pool-home"}, nil
				}
				if tc.tvTag == "" {
					return xray.OwnedSelectionState{}, errors.New("confirmation unavailable")
				}
				return xray.OwnedSelectionState{Tag: tc.tvTag, Node: tc.tvTarget}, nil
			})
			home := status.Policies["resproxy-home"]
			if home.Node == nil || home.Node.Label != "Server A" || home.Node.LatestDelayMS == nil || *home.Node.LatestDelayMS != 27 ||
				home.Node.LatestQualityAt != float64(now.Unix()) || !status.Health[0].LatestObservationOnly ||
				status.Health[0].HealthyReserves != 1 || status.Health[0].CandidateCount != 2 {
				t.Fatalf("home status does not match its confirmed path: %+v", home)
			}
			tv := status.Policies["resproxy-tv"]
			if tv.RuntimeConfirmed != tc.wantConfirmed || tv.WANFallbackActive != tc.wantWAN {
				t.Fatalf("unexpected TV status: %+v", tv)
			}
			if tc.tvTarget == "pool-tv" && (tv.Node == nil || tv.Node.Label != "Server B" || tv.Node.LatestDelayMS != nil || tv.Node.LatestQualityAt != 0) {
				t.Fatalf("TV displayed an incorrect node or stale latency: %+v", tv)
			}
			if tc.tvTarget == "pool-tv" {
				health := status.Health[1]
				if health.HealthyReserves != 0 || health.StaleReserves != 1 {
					t.Fatalf("stale reserve contributed to availability: %+v", health)
				}
				for _, node := range health.Nodes {
					if node.Label == "Server A" && (!node.ObservationStale || node.Available ||
						node.LatestDelayMS != nil || node.LastProbeAt != float64(now.Add(-3*graphPoolInterval).Unix())) {
						t.Fatalf("expired check lost its timestamp or appeared live: %+v", node)
					}
				}
			}
			if tc.tvTarget != "pool-tv" && tv.Node != nil {
				t.Fatalf("TV claimed an unconfirmed proxy: %+v", tv)
			}
		})
	}
}

func TestGraphMonitorKeepsSameRuleInTwoProfilesIndependent(t *testing.T) {
	view := graphMonitorView{routes: []generation.StateRoute{
		{Policy: "home", Rule: "youtube", Target: "pool-one"},
		{Policy: "tv", Rule: "youtube", Target: "pool-two"},
	}}
	status := view.snapshot(time.Now(), nil, func(selector string) (xray.OwnedSelectionState, error) {
		if selector == (xray.GraphRouteKey{Policy: "home", Rule: "youtube"}).Selector(connectiongraph.TCPFlow) {
			return xray.OwnedSelectionState{Tag: "direct-wan"}, nil
		}
		return xray.OwnedSelectionState{Tag: "block"}, nil
	})
	if home, tv := status.Policies["resproxy-home:youtube"], status.Policies["resproxy-tv:youtube"]; !home.RuntimeConfirmed ||
		!tv.RuntimeConfirmed || !home.WANFallbackActive || tv.WANFallbackActive || len(status.Health) != 2 {
		t.Fatal("health was reused across two different routes")
	}
}

func TestGraphMonitorReportsDifferentOutageOnSharedPool(t *testing.T) {
	view := graphMonitorView{
		routes: []generation.StateRoute{
			{Policy: "home", Target: "shared", Outage: "wan"},
			{Policy: "home", Rule: "ordinary", Target: "shared", Outage: "wan"},
			{Policy: "home", Rule: "strict", Target: "shared", Outage: "block"},
		},
		bindings: map[string]string{"shared": graphPolicyPool("home")},
	}
	strictSelector := (xray.GraphRouteKey{Policy: "home", Rule: "strict"}).Selector(connectiongraph.TCPFlow)
	strictTag := "block"
	read := func(selector string) (xray.OwnedSelectionState, error) {
		if selector == strictSelector {
			return xray.OwnedSelectionState{Tag: strictTag}, nil
		}
		return xray.OwnedSelectionState{Tag: "direct-wan"}, nil
	}
	status := view.snapshot(time.Now(), nil, read)
	strict := status.Policies["resproxy-home:strict"]
	if !strict.RuntimeConfirmed || strict.WANFallbackActive || strict.Outage != "block" || !status.Policies["resproxy-home"].WANFallbackActive || len(status.Health) != 2 {
		t.Fatalf("shared node selection masked an independent outage policy: %+v", status.Policies)
	}
	strictTag = "direct-wan"
	status = view.snapshot(time.Now(), nil, read)
	strict = status.Policies["resproxy-home:strict"]
	if !strict.WANFallbackActive || strict.RuntimeError == "" {
		t.Fatalf("unexpected runtime WAN was hidden: %+v", strict)
	}
}
