package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphConfiguredInputsAndCoreRestoreUseOneState(t *testing.T) {
	ctx := t.Context()
	paths := Paths{DataRoot: t.TempDir()}
	const body = `proxies:
  - {name: Transit, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: Exit, type: socks5, server: 192.0.2.20, port: 1080, username: lab, password: first, dialer-proxy: Transit}
proxy-groups:
  - {name: Example, type: select, proxies: [Transit, Exit], default-selected: Exit}
`
	manual, err := subscription.PutInput(ctx, filepath.Join(paths.DataRoot, "inputs"), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "socks5://198.51.100.2:1080#Independent")
	}))
	defer server.Close()
	defaultTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = defaultTransport })
	config := captureInputFixture()
	const manualID, automaticID = "Manual Import", "Automatic Feed"
	config.Subscriptions = []settings.Subscription{
		{ID: manualID, Kind: "manual", InputRef: string(manual)},
		{ID: automaticID, URL: server.URL, FetchVia: "direct-only"},
	}
	key := xray.GraphRouteKey{Policy: "main"}
	config.Base.ProbeBudget = 1
	ports, release := testports.Reserve(t, 1, 1, 1, 1, config.Base.ProbeLaneCount()+1, 1)
	config.Base.APIPort, config.Base.TransparentPort, config.Base.HTTPPort = ports[0], ports[1], ports[2]
	config.Base.SocksPort, config.Base.ProbeBasePort, config.Base.DNSPolicyBasePort = ports[3], ports[4], ports[5]
	store := generation.Store{Root: paths.DataRoot}
	service := refresh.Service{Store: store, AllowedProviders: configuredProviderIDs(config.Subscriptions)}
	defer service.Close()
	if legacy, _, _, err := graphStartup(ctx, store, config, false); err != nil || legacy != nil {
		t.Fatal("empty graph store must allow legacy startup", err)
	}
	bind := func(graph *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings) (map[xray.GraphRouteKey]string, map[string]string, error) {
		nodes, err := graph.SelectionNodes(bindings, []string{manualID, automaticID})
		if err != nil {
			return nil, nil, err
		}
		filter := selection.Filter{Subscription: manualID, Protocols: []string{"socks"}, Include: "Exit"}
		public := selection.PublicInventory(nodes)
		if len(nodes) != 3 || len(public.Nodes) != 3 || nodes[0].Label != "Transit" || nodes[1].Label != "Exit" ||
			nodes[2].ProviderID != automaticID || !filter.Matches(nodes[1]) || filter.Matches(nodes[0]) ||
			public.Nodes[0].HasTransit || !public.Nodes[1].HasTransit ||
			nodes[1].Server != "" || nodes[1].Credentials != nil {
			return nil, nil, errors.New("graph picker lost provider order or failed to preserve filters")
		}
		choices, err := graph.RebasePoolChoices(bindings, nil)
		if err != nil {
			return nil, nil, err
		}
		targets, _, err := graph.ResolveBindings(bindings, choices)
		if err != nil {
			return nil, nil, err
		}
		counts := map[connectiongraph.Kind]int{}
		for _, target := range targets {
			counts[target.Kind]++
		}
		if counts[connectiongraph.Node] != 3 || len(choices) != 1 {
			return nil, nil, errors.New("configured sources did not produce a whole graph")
		}
		for id := range choices {
			return map[xray.GraphRouteKey]string{key: id}, nil, nil
		}
		return nil, nil, errors.New("provider pool did not retain its transit")
	}
	head, state, err := prepareAppliedGraph(ctx, config, config.Base, paths, false, &service, connectioncatalog.Draft{}, bind, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if actual, err := store.CaptureStateHead(); err != nil || actual.Token() != head.Token() || actual.StateID() != "" {
		t.Fatal("preparing configured sources changed the current state", err)
	}
	first, err := state.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	var base xray.BaseConfig
	if err := json.Unmarshal(first.Resolved, &base); err != nil || len(base.GraphRoutes) != 1 || base.GraphRoutes[0] != key {
		t.Fatal("configured graph did not create the selected route binding", err)
	}
	rendered, err := xray.RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := xray.RenderBase(config.Base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	serverAPI := fmt.Sprintf("127.0.0.1:%d", config.Base.APIPort)
	core, err := startCore("embedded", legacy, "", "", serverAPI)
	if err != nil {
		t.Fatal(err)
	}
	supervisor := newSupervisedCore(core)
	defer supervisor.Close()
	if err := core.prepareOwned(ctx); err != nil {
		t.Fatal(err)
	}
	selector := key.Selector(connectiongraph.TCPFlow)
	supervisor.routes = dnsroute.New([]string{selector})
	if !supervisor.admit(core) {
		t.Fatal("could not admit core")
	}
	readDNS := func() (stamp dnsroute.Stamp) {
		supervisor.routes.Read(selector, func(confirmed dnsroute.Stamp) { stamp = confirmed })
		return stamp
	}
	manager := xray.NewManager("xray", serverAPI, t.TempDir())
	verified := 0
	_, err = service.CommitGraph(ctx, head, nil, state, func(ctx context.Context, candidate *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		return supervisor.stageFirstGraph(ctx, manager, config.Base, candidate, 1, nil, func() bool {
			verified++
			return verified == 1
		})
	})
	if !errors.Is(err, errSubscriptionSettingsChanged) || verified != 2 || readDNS().Tag != "" {
		t.Fatal("stale first import may have switched the applied graph", err)
	}
	if unchanged, err := store.CaptureStateHead(); err != nil || unchanged.Token() != head.Token() {
		t.Fatal("stale first import advanced the catalog head", err)
	}
	start := func(ctx context.Context, candidate *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		publication, err := supervisor.stageFirstGraph(ctx, manager, config.Base, candidate, 1, nil, nil)
		if readDNS().Tag != "" {
			t.Fatal("DNS saw an uncommitted graph")
		}
		return publication, err
	}
	head, err = service.CommitGraph(ctx, head, nil, state, start)
	if err != nil {
		t.Fatal(err)
	}
	stamp := readDNS()
	bootState, startedConfig, startedBase, err := graphStartup(ctx, store, config, false)
	if err != nil || bootState == nil || len(startedBase.GraphRoutes) != 1 || startedBase.GraphRoutes[0] != key ||
		len(startedConfig.Base.GraphRoutes) != 1 || startedConfig.Base.GraphRoutes[0] != key {
		t.Fatal("normal startup did not restore the sealed routing image", err)
	}
	bootState.Close()
	inventory, err := CatalogInventory(ctx, paths)
	if err != nil || len(inventory) != 3 {
		t.Fatal("cannot read graph inventory through the running controller", err)
	}
	exact, _, err := selection.Candidates(inventory, []string{"location:" + inventory[1].SelectionIdentity}, selection.Filter{})
	if err != nil || len(exact) != 1 || exact[0] != inventory[1].ID {
		t.Fatal("graph inventory produces an invalid exact node selection", err)
	}
	flat, err := subscription.Parse(automaticID, []byte("socks5://198.51.100.2:1080#Independent"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if reconciled, _, err := catalog.Reconcile(automaticID, nil, flat); err != nil || len(reconciled) != 1 || reconciled[0].SelectionIdentity != inventory[2].SelectionIdentity {
		t.Fatal("graph enrollment changed the identifier of a flat catalog node", err)
	}
	changed := config
	changed.DNSProxyURL = "https://different.example/dns-query"
	if _, _, _, err := graphStartup(ctx, store, changed, false); err == nil {
		t.Fatal("sealed graph was loaded with unacknowledged DNS settings")
	}
	if stamp.Tag == "" || stamp.Tag == "block" || stamp.CoreID == "" {
		t.Fatal("DNS did not share the acknowledged graph route", stamp)
	}
	pinned, err := supervisor.dnsPathPinner()(selector, stamp)
	if err != nil {
		t.Fatal(err)
	}
	pinned.Release()
	scope, err := supervisor.pathScope()
	if err != nil {
		t.Fatal(err)
	}
	internal, err := scope.ConfirmedSelection(ctx, xray.GraphProxyOnlySelector(config.Base.DefaultPolicy))
	if err != nil {
		t.Fatal(err)
	}
	lan, err := scope.ConfirmedSelection(ctx, selector)
	if err != nil || lan.Tag != stamp.Tag || lan.Fingerprint == "" || internal.Fingerprint != lan.Fingerprint || internal.Node != lan.Node {
		t.Fatal("internal proxy-only requests did not use the committed default graph", err)
	}
	ref, err := subscription.PutInput(ctx, filepath.Join(paths.DataRoot, "inputs"),
		strings.NewReader(strings.Replace(body, "password: first", "password: second", 1)))
	if err != nil {
		t.Fatal(err)
	}
	source := config.Subscriptions[0]
	source.InputRef = string(ref)
	checked := 0
	current := func() bool {
		checked++
		if readDNS() != stamp {
			t.Fatal("DNS changed before the refreshed source committed")
		}
		return checked < 3
	}
	if _, _, err := supervisor.refreshGraphOnce(ctx, ctx, &service, paths, source, true, config.Base.HTTPPort, "", 2, nil, current); !errors.Is(err, errSubscriptionSettingsChanged) {
		t.Fatal("source changed during stage without rolling back", err)
	}
	if actual, err := store.CaptureStateHead(); err != nil || actual.Token() != head.Token() || readDNS() != stamp {
		t.Fatal("stale request switched the graph or DNS", err)
	}
	_, update, err := supervisor.refreshGraphOnce(ctx, ctx, &service, paths, source, true, config.Base.HTTPPort, "", 2, nil, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if update.Head.StateID() == head.StateID() || readDNS().Tag == stamp.Tag || readDNS().CoreID != stamp.CoreID {
		t.Fatal("source refresh did not update the graph and DNS together on the same core")
	}
	_, active, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	manifest, err := active.Manifest()
	if err != nil || len(manifest.Bindings) != 8 || len(manifest.PoolChoices) != 1 {
		t.Fatal("durable state lost configured sources or pool choice", err)
	}
	targets, selected, err := active.Connections().ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil {
		t.Fatal(err)
	}
	var poolID, transitID string
	for id, target := range targets {
		if target.Kind == connectiongraph.Pool && selected[target.ID] != target.Members[1] {
			t.Fatal("the imported selector ignored its explicit default")
		}
		if target.Kind == connectiongraph.Pool {
			poolID = id
			for logical, member := range targets {
				if member.ID == target.Members[0] {
					transitID = logical
				}
			}
		}
	}

	previous := readDNS()
	routingState := func() xray.OwnedSelectionState {
		t.Helper()
		scope, err := supervisor.pathScope()
		if err != nil {
			t.Fatal(err)
		}
		state, err := scope.ConfirmedSelection(ctx, selector)
		if err != nil || state.Fingerprint == "" {
			t.Fatal("graph route was not confirmed in Xray", err)
		}
		return state
	}
	beforeCore := routingState()
	supervisor.withdraw(time.Now().Add(time.Second))
	if err := core.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := startCore("embedded", rendered, "", "", fmt.Sprintf("127.0.0.1:%d", config.Base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if err := replacement.prepareOwned(ctx); err != nil {
		t.Fatal(err)
	}
	if !supervisor.admit(replacement) || readDNS().Tag != "" {
		t.Fatal("replacement core inherited an old route confirmation")
	}
	boot, err := supervisor.stageGraphRuntime(ctx, nil, active, 3, nil, nil)
	if err != nil {
		if boot != nil {
			_ = boot.Rollback()
		}
		t.Fatal(err)
	}
	if err := boot.BeforePublish(); err != nil {
		_ = boot.Rollback()
		t.Fatal(err)
	}
	if err := boot.Commit(); err != nil {
		t.Fatal(err)
	}
	restored := readDNS()
	afterCore := routingState()
	if restored.Tag != afterCore.Tag || restored.CoreID != afterCore.CoreID || restored.CoreID == previous.CoreID ||
		afterCore.Fingerprint != beforeCore.Fingerprint || afterCore.Node != beforeCore.Node {
		t.Fatal("cold core restore did not use the durable graph on its own core", restored)
	}
	if _, err := supervisor.dnsPathPinner()(selector, previous); err == nil {
		t.Fatal("retired core could still authorize DNS")
	}
	oldPath, err := supervisor.dnsPathPinner()(selector, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer oldPath.Release()
	activateChoice := func(ctx context.Context, previous, next *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		return supervisor.stageGraphRuntime(ctx, previous, next, 4, nil, nil)
	}
	if _, err := service.ApplyGraphPoolChoices(ctx, update.Head, map[string]string{poolID: "unknown-member"}, false,
		validateGraphNetworkState, activateChoice); err == nil || readDNS() != restored {
		t.Fatal("invalid imported pool choice changed the runtime")
	}
	choice, err := service.ApplyGraphPoolChoices(ctx, update.Head, map[string]string{poolID: transitID}, false,
		validateGraphNetworkState, activateChoice)
	if err != nil || choice.StateID() == update.Head.StateID() || readDNS().Tag == restored.Tag || oldPath.Context().Err() != nil {
		t.Fatal("changing a pool member did not retain the previous admitted path", err)
	}
	_, chosen, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	defer chosen.Close()
	if chosen.PolicyDigest() != active.PolicyDigest() {
		t.Fatal("choosing a different node changed allowed routing")
	}
}
