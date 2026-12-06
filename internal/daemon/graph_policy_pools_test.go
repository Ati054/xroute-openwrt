package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphCascadeProbeIntervalsFollowFastestReferencingRoute(t *testing.T) {
	config := settings.Config{Cascades: []settings.Cascade{
		{ID: "cascade-entry", Transit: "subscription:nodes"},
		{ID: "cascade-outer", Transit: "cascade-entry"},
		{ID: "cascade-other", Transit: "subscription:other"},
		{ID: "cascade-unused", Transit: "subscription:unused"},
	}, Policies: []settings.Policy{
		{ConnectionTarget: "cascade-outer"},
		{BackupConnection: "cascade-entry"},
		{ConnectionTarget: "cascade-other"},
	}}
	config.Policies[0].Health.ActiveCheckSeconds = 30
	config.Policies[1].Health.ActiveCheckSeconds = 8
	config.Policies[2].Health.ActiveCheckSeconds = 120
	got := graphCascadeProbeIntervals(config)
	want := map[string]int64{graphLocalTarget("cascade-entry"): 8000, graphLocalTarget("cascade-outer"): 30000,
		graphLocalTarget("cascade-other"): 120000}
	if !maps.Equal(got, want) {
		t.Fatalf("cascade intervals %v, want %v", got, want)
	}
	pool := connectioncatalog.PoolSelection{}
	if interval := graphPoolProbeInterval(withCascadeProbeInterval(pool, graphLocalTarget("cascade-other"), got).Options); interval != 120*time.Second {
		t.Fatal("scheduler ignored the longer configured interval", interval)
	}
	if interval := graphPoolProbeInterval(withCascadeProbeInterval(pool, "provider:unrelated", got).Options); interval != 60*time.Second {
		t.Fatal("native provider interval was changed", interval)
	}
}

func TestGraphPathProbeTimeoutPreservesCascadedWARPFallback(t *testing.T) {
	plan := connectioncatalog.ResolvedPlan{Plan: connectioncatalog.Plan{
		Bases: []connectioncatalog.Base{
			{ID: "warp", Definition: json.RawMessage(`{"protocol":"masque","streamSettings":{"masqueSettings":{"warp":{}}}}`)},
		},
		Targets: []connectioncatalog.Target{
			{Base: "warp", Graph: connectiongraph.Target{Transit: "entry", OuterUDP: true}},
		},
	}}
	if got := graphPathProbeTimeout(plan, connectioncatalog.PoolOptions{}); got != 12*time.Second {
		t.Fatal("the only health lease could expire before the transport retry", got)
	}
	timeout := uint32(800)
	if got := graphPathProbeTimeout(plan, connectioncatalog.PoolOptions{TimeoutMS: &timeout}); got != 800*time.Millisecond {
		t.Fatal("the provider's explicit health timeout was overridden", got)
	}
	plan.Targets[0].Graph.Transit = ""
	if got := graphPathProbeTimeout(plan, connectioncatalog.PoolOptions{}); got != 5*time.Second {
		t.Fatal("a direct WARP health check got a longer default", got)
	}
	plan.Targets[0].Graph.Transit = "entry"
	plan.Bases[0].Definition = json.RawMessage(`{"protocol":"wireguard"}`)
	if got := graphPathProbeTimeout(plan, connectioncatalog.PoolOptions{}); got != 5*time.Second {
		t.Fatal("an unrelated tunnel got a longer default", got)
	}
}

func TestGraphCascadeEntryPoolSwitchesWithOneFixedExit(t *testing.T) {
	ctx := t.Context()
	imported, err := subscription.ParseConnectionGraphAdmitted(ctx, "feed", []byte(
		"socks5://192.0.2.1:1080#First\nsocks5://192.0.2.2:1080#Reserve\nsocks5://192.0.2.3:1080#Fixed"), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := imported.CatalogDraft(ctx, "feed", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]connectioncatalog.Target)
	for _, target := range draft.Targets {
		byName[target.Label] = target
	}
	location := func(label string) string { return "location:" + byName[label].Node.SelectionIdentity }
	const cascade = "cascade-qa-pool"
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "feed"}},
		Cascades: []settings.Cascade{{ID: cascade, Name: "QA entry pool", Transit: "subscription:feed", Exit: location("Fixed"),
			TransitMode: "priority", TransitOrder: []string{location("First"), location("Reserve")}}},
		Policies: []settings.Policy{{ID: "device", ConnectionTarget: cascade}}}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: xray.AdmitOwnOutbound, DerivedTargets: deriveGraphPolicyPools(config)}
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer graph.Close()
	bindings, _, err := connectioncatalog.Reconcile(ctx, nil, graph, nil)
	if err != nil {
		t.Fatal(err)
	}
	choices, err := graph.InitialPoolChoices(bindings, nil)
	if err != nil {
		t.Fatal(err)
	}
	var poolID string
	for id, alias := range bindings {
		if alias == graphLocalTarget(cascade) {
			poolID = id
		}
	}
	if poolID == "" {
		t.Fatal("missing cascade pool")
	}
	firstHealthy := true
	probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
		var entry string
		fixedSeen := false
		for _, target := range plan.Targets {
			if target.Label == "First" || target.Label == "Reserve" {
				entry = target.Label
			}
			if target.Base == byName["Fixed"].Base {
				fixedSeen = true
			}
		}
		if !fixedSeen || entry == "" {
			t.Fatalf("probe did not traverse a chosen entry and the fixed exit: %v", plan.Targets)
		}
		if entry == "First" && !firstHealthy {
			return 0, errors.New("entry unavailable")
		}
		return 100 * time.Millisecond, nil
	}
	active := configuredGraphHealthPools(config)
	ports, release := testports.Reserve(t, 1, 1, 1, 1, 3, 1)
	base := xray.DefaultBaseConfig()
	base.APIPort, base.TransparentPort, base.HTTPPort, base.SocksPort = ports[0], ports[1], ports[2], ports[3]
	base.ProbeBudget, base.ProbeBasePort, base.DNSPolicyBasePort = 1, ports[4], ports[5]
	body, err := xray.RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := xray.StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	paths, err := xray.NewOwnedRuntime(ctx, engine.APIClient, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := xray.NewCoreScope(paths, ctx, func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("unexpected CLI command")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := initializeGraphChoices(ctx, scope, 0, 8, graph, bindings, choices, probe, &graphProbeCursor{firstReady: true, policyPools: active}); err != nil {
		t.Fatal(err)
	}
	first := choices[poolID]
	if first == "" || !strings.HasSuffix(bindings[first], byName["First"].Node.SelectionIdentity) {
		t.Fatal("ordered primary was not selected", choices)
	}
	monitor := graphPoolMonitor{policyPools: active}
	now := time.Now()
	for i := 0; i < 4 && choices[poolID] == first; i++ {
		firstHealthy = false
		if err := monitor.check(ctx, ctx, nil, 0, 10, 1, graph, bindings, choices, now.Add(time.Duration(i)*time.Minute), probe); err != nil {
			t.Fatal(err)
		}
	}
	if reserve := choices[poolID]; reserve == "" || !strings.HasSuffix(bindings[reserve], byName["Reserve"].Node.SelectionIdentity) {
		t.Fatal("cascade did not select its reserve entry", choices)
	}
	firstHealthy = true
	for i := 4; i < 12 && choices[poolID] != first; i++ {
		if err := monitor.check(ctx, ctx, nil, 0, 10, 1, graph, bindings, choices, now.Add(time.Duration(i)*time.Minute), probe); err != nil {
			t.Fatal(err)
		}
	}
	if choices[poolID] != first {
		t.Fatal("cascade did not return to its recovered priority entry", choices)
	}
}

func TestRetainedPolicyPoolsHaveNoRoutesOrProbes(t *testing.T) {
	ctx := t.Context()
	applied := []settings.Policy{{ID: "common"}}
	const kept = "common"
	const retired = "device"
	const imported = "provider-managed"
	pool := func(id, source string, members []string) connectioncatalog.Target {
		return connectioncatalog.Target{Source: source, Pool: &connectioncatalog.PoolOptions{Mode: "url-test", Dialect: "xroute"},
			Graph: connectiongraph.Target{ID: graphPolicyPool(id), Kind: connectiongraph.Pool, Members: members}}
	}
	draft := connectioncatalog.Draft{
		Bases: []connectioncatalog.Base{{ID: "exit", Source: "feed", Definition: json.RawMessage(`{"protocol":"socks"}`)}},
		Targets: []connectioncatalog.Target{
			{Source: "feed", Base: "exit", Graph: connectiongraph.Target{ID: "exit", Kind: connectiongraph.Node, TCP: true}},
			pool(kept, connectioncatalog.LocalSource, []string{"exit"}),
			pool(retired, connectioncatalog.LocalSource, []string{"exit"}),
			pool(imported, "feed", []string{"exit"}),
		},
	}
	catalog := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true}, nil
	}}
	build := func(draft connectioncatalog.Draft) *connectioncatalog.Snapshot {
		t.Helper()
		ref, err := catalog.Build(ctx, draft)
		if err != nil {
			t.Fatal(err)
		}
		graph, err := catalog.Open(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { graph.Close() })
		return graph
	}
	graph := build(draft)
	bindings := connectioncatalog.Bindings{kept: graphPolicyPool(kept), retired: graphPolicyPool(retired), imported: graphPolicyPool(imported), "exit": "exit"}
	choices := map[string]string{kept: "exit", retired: "exit", imported: "exit"}
	m := generation.StateManifest{Bindings: bindings, PoolChoices: choices,
		Routes: []generation.StateRoute{{Policy: kept, Target: kept, Outage: "block"}}}
	if err := verifyDormantGraphPolicies(m, graph, applied); err != nil {
		t.Fatal("compatible state with an unreachable older choice was rejected", err)
	}
	for _, route := range []generation.StateRoute{
		{Policy: "package", Target: retired, Outage: "block"},
		{Policy: kept, Target: kept, FallbackTarget: retired, Outage: "block"},
	} {
		invalid := m
		invalid.Routes = []generation.StateRoute{route}
		if err := verifyDormantGraphPolicies(invalid, graph, applied); !errors.Is(err, generation.ErrInvalidState) {
			t.Fatal("a package destination or rule fallback resolved to a retired policy pool", err)
		}
	}
	invalid := draft
	invalid.Targets = slices.Clone(draft.Targets)
	invalid.Targets[1].Graph.Members = []string{"exit", graphPolicyPool(retired)}
	if err := verifyDormantGraphPolicies(m, build(invalid), applied); !errors.Is(err, generation.ErrInvalidState) {
		t.Fatal("an otherwise retained policy still depended on the retired pool", err)
	}
	var probed int
	probe := func(context.Context, *xray.CoreScope, int, connectioncatalog.ResolvedPlan, connectioncatalog.PoolOptions) (time.Duration, error) {
		probed++
		return time.Millisecond, nil
	}
	activePools := configuredGraphPolicyPools(applied)
	monitor := graphPoolMonitor{policyPools: activePools}
	now := time.Now()
	if err := monitor.check(ctx, ctx, nil, 0, 6, 1, graph, bindings, choices, now, probe); err != nil {
		t.Fatal(err)
	}
	if probed != 2 || choices[kept] != "exit" || choices[imported] != "exit" || choices[retired] != "" || !monitor.pools[retired].due.IsZero() {
		t.Fatal("probe schedule kept a retired pool or skipped the provider pool", probed)
	}
	probed = 0
	cursor := graphProbeCursor{policyPools: activePools}
	choices[retired] = "exit"
	if err := initializeGraphChoices(ctx, nil, 0, 1, graph, bindings, choices, probe, &cursor); err != nil {
		t.Fatal(err)
	}
	if probed != 0 || choices[retired] != "" || choices[kept] != "exit" || choices[imported] != "exit" {
		t.Fatal("initialization reconsidered a dormant pool or changed an acknowledged live choice", probed)
	}
}

func TestGraphProfileBackupUsesConfirmedPrimaryBeforeReserve(t *testing.T) {
	ctx := t.Context()
	config := captureInputFixture()
	config.Subscriptions = []settings.Subscription{{ID: "feed"}}
	config.SystemVPNs = []settings.SystemVPN{{ID: "vpn-standby", Name: "Standby VPN", Network: "awg0"}}
	config.Policies[0].SelectionOrder = []string{"all:*"}
	config.Policies[0].NodeFilter = selection.Filter{Include: "Primary"}
	const feed = `proxies:
  - {name: Primary A, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: Primary B, type: socks5, server: 192.0.2.2, port: 1080}
  - {name: Reserve, type: socks5, server: 192.0.2.3, port: 1080}
  - {name: Reserve excluded, type: socks5, server: 192.0.2.4, port: 1080}
`
	imported, err := subscription.ParseConnectionGraphAdmitted(ctx, "feed", []byte(feed), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	source, err := imported.CatalogDraft(ctx, "feed", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	var reserveSelector, secondReserveSelector string
	for _, target := range source.Targets {
		if target.Label == "Reserve" && target.Node != nil {
			reserveSelector = "location:" + target.Node.SelectionIdentity
			config.Cascades = []settings.Cascade{{ID: "cascade-standby", Name: "Standby cascade", Transit: "vpn-standby", Exit: reserveSelector}}
		}
		if target.Label == "Reserve excluded" && target.Node != nil {
			secondReserveSelector = "location:" + target.Node.SelectionIdentity
		}
	}
	for _, tc := range []struct {
		name, backup, expected string
		order                  []string
		mode                   string
		filter                 selection.Filter
	}{
		{name: "system-vpn", backup: "vpn-standby", expected: "Standby VPN"},
		{name: "cascade", backup: "cascade-standby", expected: "Standby cascade"},
		{name: "legacy-all", backup: "subscription:feed", expected: "Reserve excluded"},
		{name: "explicit-node", backup: "subscription:feed", expected: "Reserve", order: []string{reserveSelector}},
		{name: "empty-after-refresh", backup: "subscription:feed", order: []string{"country:JP"}},
		{name: "filtered-name", backup: "subscription:feed", expected: "Reserve", filter: selection.Filter{Include: `"Reserve"`}},
		{name: "priority-before-latency", backup: "subscription:feed", expected: "Reserve", order: []string{reserveSelector, secondReserveSelector}, mode: "priority"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.Policies[0].BackupConnection = tc.backup
			config.Policies[0].BackupSelectionOrder = tc.order
			config.Policies[0].BackupMode = tc.mode
			config.Policies[0].BackupNodeFilter = tc.filter
			pools, err := graphPolicyPools(config, source.Targets)
			if err != nil {
				t.Fatal(err)
			}
			draft := source
			draft.Targets = append(slices.Clone(source.Targets), pools...)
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
			bindings, _, err := connectioncatalog.Reconcile(ctx, nil, graph, nil)
			if err != nil {
				t.Fatal(err)
			}
			choices, err := graph.InitialPoolChoices(bindings, nil)
			if err != nil {
				t.Fatal(err)
			}
			primaryAvailable, backupAvailable := true, true
			probe := func(_ context.Context, _ *xray.CoreScope, _ int, plan connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
				candidate := plan.Targets[len(plan.Targets)-1]
				switch {
				case strings.HasPrefix(candidate.Label, "Primary") && primaryAvailable:
					return time.Second, nil
				case candidate.Label == "Reserve excluded" && backupAvailable:
					return time.Millisecond, nil
				case tc.expected != "" && candidate.Label == tc.expected && backupAvailable:
					return 5 * time.Millisecond, nil
				default:
					return 0, errors.New("test exit unavailable")
				}
			}
			root := graphPolicyPool(config.Policies[0].ID)
			check := func(want string) {
				t.Helper()
				_, selected, err := graph.ResolveBindings(bindings, choices)
				if err != nil || selected[root] != want {
					t.Fatalf("profile selected %q, want %q: %v", selected[root], want, err)
				}
				if want == root+":backup" {
					evaluation, err := graph.Evaluate(1, nil, selected)
					if err != nil {
						t.Fatal(err)
					}
					plan, err := graph.Resolve(ctx, evaluation, root, "tcp", 443)
					if err != nil || !slices.ContainsFunc(plan.Targets, func(target connectioncatalog.Target) bool { return target.Label == tc.expected }) {
						t.Fatal("incorrect backup path", err)
					}
				}
			}
			var monitor graphPoolMonitor
			tick := func(now time.Time, want string) {
				t.Helper()
				if err := monitor.check(ctx, ctx, nil, 0, 16, 1, graph, bindings, choices, now, probe); err != nil {
					t.Fatal(err)
				}
				check(want)
			}
			now := time.Now()
			tick(now, root+":primary")
			primaryAvailable = false
			tick(now.Add(time.Minute), root+":primary")
			if tc.expected == "" {
				tick(now.Add(2*time.Minute), "")
				primaryAvailable = true
				tick(now.Add(3*time.Minute), root+":primary")
				return
			}
			tick(now.Add(2*time.Minute), root+":backup")
			backupAvailable = false
			tick(now.Add(3*time.Minute), root+":backup")
			tick(now.Add(4*time.Minute), "")
			primaryAvailable, backupAvailable = true, true
			tick(now.Add(5*time.Minute), root+":primary")
		})
	}
}

func TestGraphPolicyPoolsRebuildWhenSourceMembershipChanges(t *testing.T) {
	ctx := t.Context()
	paths := Paths{DataRoot: t.TempDir()}
	config := captureInputFixture()
	const provider = "feed"
	const dedicated = "separate"
	config.Policies[0].SelectionOrder = []string{"all:*"}
	config.Policies = append(config.Policies, settings.Policy{
		ID: dedicated, Mode: "priority", EgressPool: true,
		SelectionOrder: []string{"all:*"}, NodeFilter: selection.Filter{Include: "Dedicated"},
	})
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "service", Action: "proxy", PoolID: dedicated, FallbackToList: true, Domains: []string{"service.test"}},
		{ID: "direct", Action: "direct", Domains: []string{"direct.test"}},
	}
	config.Base.Policies = append(config.Base.Policies, xray.BasePolicy{ID: dedicated, EgressPool: true})
	const feed = `proxies:
  - {name: Transit, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: Dedicated, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: Transit}
proxy-groups:
  - {name: Provider Group, type: select, proxies: [Transit, Dedicated], default-selected: Dedicated}
`
	ref, err := subscription.PutInput(ctx, filepath.Join(paths.DataRoot, "inputs"), strings.NewReader(feed))
	if err != nil {
		t.Fatal(err)
	}
	config.Subscriptions = []settings.Subscription{{ID: provider, Kind: "manual", InputRef: string(ref)}}
	store := generation.Store{Root: paths.DataRoot}
	service := refresh.Service{Store: store, AllowedProviders: configuredProviderIDs(config.Subscriptions), GraphTargets: deriveGraphPolicyPools(config)}
	bind := func(_ *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings) (map[xray.GraphRouteKey]string, map[string]string, error) {
		targets, err := bindGraphPolicyPools(config.Base, bindings)
		return targets, nil, err
	}
	_, first, err := prepareAppliedGraph(ctx, config, config.Base, paths, false, &service, connectioncatalog.Draft{}, bind, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	manifest, err := first.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Routes) != 2 || manifest.Routes[1].FallbackTarget != manifest.Routes[0].Target {
		t.Fatal("a direct rule entered the proxy graph or the service lost its list fallback")
	}
	updated := strings.ReplaceAll(feed, "Dedicated", "Regular")
	candidate, err := refresh.PrepareGraphSource(ctx, store, first, provider, []byte(updated), 2, nil, service.GraphTargets, validateGraphNetworkState)
	if err != nil {
		t.Fatal("changing a filter match must rebuild the dedicated pool", err)
	}
	defer candidate.State.Close()
	next, err := candidate.State.Manifest()
	if err != nil || !slices.Equal(next.Routes, manifest.Routes) {
		t.Fatal("provider membership change altered the router's rule bindings", err)
	}
	targets, _, err := candidate.State.Connections().ResolveBindings(next.Bindings, next.PoolChoices)
	if err != nil {
		t.Fatal(err)
	}
	pool := targets[next.Routes[1].Target]
	if !slices.Equal(pool.Members, []string{inactiveGraphMember}) || next.PoolChoices[next.Routes[1].Target] != "" {
		t.Fatal("empty dedicated pool silently substituted an unrelated node")
	}

	var resolved xray.BaseConfig
	if err := json.Unmarshal(manifest.Resolved, &resolved); err != nil {
		t.Fatal(err)
	}
	config.Base.GraphRoutes = resolved.GraphRoutes
	removed := config
	removed.Subscriptions = nil
	if !graphDerivedSettingsOnly(config, removed) {
		t.Fatal("source removal did not enter graph publication")
	}
	applied, err := json.Marshal(removed)
	if err != nil {
		t.Fatal(err)
	}
	afterRemoval, err := store.PrepareDerivedGraph(ctx, first, applied, nil, map[string]bool{},
		xray.AdmitOwnOutbound, deriveGraphPolicyPools(removed), nil, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	defer afterRemoval.Close()
	removalManifest, err := afterRemoval.Manifest()
	if err != nil || !slices.Equal(removalManifest.Routes, manifest.Routes) {
		t.Fatal("source removal changed routing authorization", err)
	}
	nodes, err := afterRemoval.SelectionNodes([]string{provider})
	if err != nil || len(nodes) != 0 {
		t.Fatalf("deleted provider still has selectable nodes: %d, %v", len(nodes), err)
	}
}

func TestGraphCascadeWaitsForMissingLocationsAndRecovers(t *testing.T) {
	config := captureInputFixture()
	config.Subscriptions = []settings.Subscription{{ID: "feed"}}
	imported, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "feed", []byte(
		"socks5://192.0.2.1:1080#Entry\nsocks5://192.0.2.2:1080#Exit"), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := imported.CatalogDraft(t.Context(), "feed", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	locations := map[string]string{}
	for _, target := range draft.Targets {
		if target.Node != nil {
			locations[target.Label] = "location:" + target.Node.SelectionIdentity
		}
	}
	config.Cascades = []settings.Cascade{{ID: "cascade-pending", Name: "Pending", Transit: locations["Entry"], Exit: locations["Exit"]}}
	config.Policies[0].ConnectionTarget = "cascade-pending"
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: xray.AdmitOwnOutbound, DerivedTargets: deriveGraphPolicyPools(config)}
	ref, err := store.Build(t.Context(), connectioncatalog.Draft{})
	if err != nil {
		t.Fatal(err)
	}
	previous, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	path, err := previous.Plan(t.Context(), graphLocalTarget("cascade-pending"))
	if err != nil || len(path.Targets) != 1 || path.Targets[0].Graph.Kind != "block" {
		t.Fatal("unavailable cascade did not fail closed", err)
	}
	ref, err = store.ReplaceSource(t.Context(), previous, "feed", draft)
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	path, err = next.Plan(t.Context(), graphLocalTarget("cascade-pending"))
	if err != nil || len(path.Targets) != 2 || path.Targets[1].Graph.Kind != "node" || path.Targets[1].Graph.Transit == "" {
		t.Fatal("source refresh did not restore the saved cascade", err)
	}
	if _, err := store.ReplaceSource(t.Context(), next, "feed", draft); err != nil {
		t.Fatal("refresh retained the old source base through the derived cascade", err)
	}
	config.Subscriptions = nil
	store.DerivedTargets = deriveGraphPolicyPools(config)
	ref, err = store.RebuildDerived(t.Context(), next, map[string]bool{})
	if err != nil {
		t.Fatal("removing a source retained its old base through the derived cascade", err)
	}
	removed, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer removed.Close()
	path, err = removed.Plan(t.Context(), graphLocalTarget("cascade-pending"))
	if err != nil || len(path.Targets) != 1 || path.Targets[0].Graph.Kind != "block" {
		t.Fatal("removed source still supplies a cascade path", err)
	}
}

func TestGraphCascadeOffersPluginEntryAndBlocksSavedPluginExit(t *testing.T) {
	ctx := t.Context()
	config := captureInputFixture()
	config.Subscriptions = []settings.Subscription{{ID: "feed"}}
	const input = `{"version":1,"servers":[
		{"id":"entry","remarks":"SIP003","server":"192.0.2.1","server_port":8388,"method":"chacha20-ietf-poly1305","password":"fixture","plugin":"v2ray-plugin","plugin_opts":"mode=websocket"},
		{"id":"exit","remarks":"Plain","server":"192.0.2.2","server_port":8388,"method":"chacha20-ietf-poly1305","password":"fixture"}
	]}`
	graph, err := subscription.ParseConnectionGraphAdmitted(ctx, "feed", []byte(input), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := graph.CatalogDraft(ctx, "feed", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	locations := map[string]string{}
	for _, target := range draft.Targets {
		if target.Node != nil {
			locations[target.Label] = "location:" + target.Node.SelectionIdentity
		}
	}
	config.Cascades = []settings.Cascade{
		{ID: "usable", Name: "Plugin as entry", Transit: locations["SIP003"], Exit: locations["Plain"]},
		{ID: "unsupported", Name: "Saved plugin exit", Transit: locations["Plain"], Exit: locations["SIP003"]},
		{ID: "dependent", Name: "Dependent cascade", Transit: "unsupported", Exit: locations["Plain"]},
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: xray.AdmitOwnOutbound}
	// Load a pre-existing source catalog whose base has capability metadata.
	// Rebuilding local paths must derive the flag from that base, not from a
	// new public field injected by the importer.
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	bindings, _, err := connectioncatalog.Reconcile(ctx, nil, before, nil)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := before.SelectionNodes(bindings, []string{"feed"})
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range selection.PublicInventory(nodes).Nodes {
		if node.CascadeExitUnsupported != (node.Label == "SIP003") || node.HasTransit {
			t.Fatal("public inventory lost the admitted capability")
		}
	}
	store.DerivedTargets = deriveGraphPolicyPools(config)
	nextRef, err := store.RebuildDerived(ctx, before, nil)
	if err != nil {
		t.Fatal("a saved unsupported exit prevented unrelated paths from rebuilding", err)
	}
	next, err := store.Open(ctx, nextRef)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	plan, err := next.Plan(ctx, graphLocalTarget("usable"))
	if err != nil || len(plan.Targets) != 2 || plan.Targets[0].Label != "SIP003" || plan.Targets[1].Graph.Transit != plan.Targets[0].Graph.ID {
		t.Fatal("SIP003 could not remain a cascade entry", err)
	}
	for _, id := range []string{"unsupported", "dependent"} {
		blocked, err := next.Plan(ctx, graphLocalTarget(id))
		if err != nil || len(blocked.Targets) != 1 || blocked.Targets[0].Graph.Kind != "block" {
			t.Fatal("unsupported saved cascade selected a substitute route", id, err)
		}
	}
}
