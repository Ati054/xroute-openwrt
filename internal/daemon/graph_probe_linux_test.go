package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphPoolProbeConfirmsTheCascadedMember(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	var coldProbeDelays atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/health" || r.Header.Get("X-XRoute-Path") != "" {
			http.Error(w, "incorrect tunneled request", http.StatusBadRequest)
			return
		}
		if coldProbeDelays.Load() {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(3200 * time.Millisecond):
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port
	ports, release := testports.Reserve(t, 1, 1, 1)
	transit, exit, carrierAPI := ports[0], ports[1], ports[2]
	carrierConfig := fmt.Sprintf(`{
 "inbounds":[
  {"tag":"transit","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}},
  {"tag":"exit","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}
 ],
 "outbounds":[
  {"tag":"block","protocol":"blackhole"},
  {"tag":"to-exit","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":%d}]}},
  {"tag":"to-origin","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":%d}]}}
 ],
 "routing":{"rules":[
  {"type":"field","inboundTag":["transit"],"ip":["198.51.100.12/32"],"port":"1080","outboundTag":"to-exit"},
  {"type":"field","inboundTag":["exit"],"domain":["full:probe.example.test"],"port":"80","outboundTag":"to-origin"}
 ]}
}`, transit, exit, exit, exit, originPort, originPort)
	release()
	carrier, err := xray.StartEmbedded([]byte(carrierConfig), fmt.Sprintf("127.0.0.1:%d", carrierAPI))
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	config := captureInputFixture()
	base := config.Base
	base.ProbeBudget = 4
	ports, release = testports.Reserve(t, 1, 1, 1, 1, base.ProbeLaneCount()+1, 1)
	base.APIPort, base.TransparentPort, base.HTTPPort, base.SocksPort, base.ProbeBasePort, base.DNSPolicyBasePort = ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	compiled, err := xray.RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	api := fmt.Sprintf("127.0.0.1:%d", base.APIPort)
	engine, err := startCore("embedded", compiled, "", "", api)
	if err != nil {
		t.Fatal(err)
	}
	supervisor := newSupervisedCore(engine)
	defer supervisor.Close()
	if err := engine.prepareOwned(ctx); err != nil {
		t.Fatal(err)
	}
	selector := (xray.GraphRouteKey{Policy: base.DefaultPolicy}).Selector(connectiongraph.TCPFlow)
	supervisor.routes = dnsroute.New([]string{selector})
	if !supervisor.admit(engine) {
		t.Fatal("test core not admitted")
	}
	scope, err := supervisor.pathScope()
	if err != nil {
		t.Fatal(err)
	}
	document := fmt.Sprintf(`proxies:
  - {name: Transit, type: socks5, server: 127.0.0.1, port: %d}
  - {name: Exit, type: socks5, server: 198.51.100.12, port: 1080, dialer-proxy: Transit}
  - {name: Standalone, type: socks5, server: 198.51.100.12, port: 1080}
proxy-groups:
  - {name: Check, type: fallback, proxies: [Transit, Exit], url: "http://probe.example.test/health", expected-status: "204"}
`, transit)
	imported, err := subscription.ParseConnectionGraphAdmitted(ctx, "fixture", []byte(document), xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := imported.CatalogDraft(ctx, "fixture", xray.RenderOutbound, xray.AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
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
	pools, err := graph.Pools(bindings)
	if err != nil || len(pools) != 1 {
		t.Fatal("missing imported health policy", err)
	}
	choices, err := graph.InitialPoolChoices(bindings, nil)
	if err != nil {
		t.Fatal(err)
	}
	var probeCursor graphProbeCursor
	if err = initializeGraphChoices(ctx, scope, base.DNSPolicyBasePort, 1, graph, bindings, choices, probeGraphPath, &probeCursor); err != nil ||
		choices[pools[0].ID] != "" {
		t.Fatal("a failed first candidate became selected", err, choices)
	}
	if err = initializeGraphChoices(ctx, scope, base.DNSPolicyBasePort, 1, graph, bindings, choices, probeGraphPath, &probeCursor); err != nil ||
		choices[pools[0].ID] != pools[0].Members[1] {
		t.Fatal("the HEAD probe did not confirm the only reachable two-hop exit", err, choices)
	}

	const spareProbe = "http://unavailable.example.test/health"
	document += "  - {name: Spare, type: fallback, proxies: [Standalone], url: '" + spareProbe + "'}\n"
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	input, err := subscription.PutInput(ctx, filepath.Join(paths.DataRoot, "inputs"), strings.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	source := settings.Subscription{Kind: "manual", ID: "fixture", InputRef: string(input), MaxNodes: 3}
	config.Subscriptions = []settings.Subscription{source}
	config.Base = base
	config.Policies[0].SelectionOrder = []string{"all:*"}
	config.Policies[0].NodeFilter = selection.Filter{Include: "Exit"}
	manager := xray.NewManager("xray", api, paths.RunRoot)
	service := refresh.Service{Store: generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}, Runtime: manager}
	defer service.Close()
	cursor := 0
	_, _, err = refreshOnce(ctx, source, config, paths, &service, manager, "", &cursor, func() bool { return true })
	var graphInput *graphImportInput
	if !errors.As(err, &graphInput) {
		t.Fatal("ordinary refresh did not recognize the full graph", err)
	}
	var dnsCommitted, enrolled bool
	control := newSubscriptionControl(config)
	published, err := enrollSourceGraph(ctx, supervisor, manager, control, &service, paths, config, graphInput, false, 1,
		func(policies []dnsproxy.Policy) error {
			supervisor.routes.Read(selector, func(stamp dnsroute.Stamp) { dnsCommitted = stamp.Tag != "" && stamp.Tag != "block" })
			return nil
		}, func(result graphEnrollment) {
			enrolled = dnsCommitted && len(result.nodes) == 3 && len(result.base.GraphRoutes) == 1
		}, func(ctx context.Context, scope *xray.CoreScope, port int, plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
			if options.ProbeURL == spareProbe {
				return 0, errors.New("unavailable provider pool")
			}
			if !control.applyMu.TryLock() {
				t.Fatal("configuration apply was blocked by a candidate network probe")
			}
			control.applyMu.Unlock()
			if !coreLifecycleMu.TryLock() {
				t.Fatal("core recovery was blocked by a candidate network probe")
			}
			coreLifecycleMu.Unlock()
			options.ProbeURL, options.ExpectedStatus = "http://probe.example.test/health", "204"
			return probeGraphPath(ctx, scope, port, plan, options)
		}, true)
	if err != nil || !published || !enrolled {
		t.Fatal("ordinary refresh did not activate data and DNS together", err)
	}
	proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", base.SocksPort)}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Head("http://probe.example.test/health")
	if err != nil {
		t.Fatal("published graph could not serve the client", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("client did not use the confirmed cascade", response.StatusCode)
	}

	nodes, err := graphInventory(ctx, service.Store, config)
	if err != nil {
		t.Fatal(err)
	}
	locations := map[string]string{}
	for _, node := range nodes {
		locations[node.Label] = "location:" + node.SelectionIdentity
	}
	desired := control.snapshot()
	desired.Cascades = []settings.Cascade{{ID: "cascade-ours", Name: "Our cascade", Transit: locations["Transit"], Exit: locations["Standalone"]}}
	desired.Subscriptions = append(slices.Clone(desired.Subscriptions), settings.Subscription{Kind: "subscription", ID: "new", URL: "https://feed.example.test"})
	if head, err := supervisor.applyGraphDerivedSettings(ctx, &service, desired, 2, func() bool { return true },
		func(context.Context, *xray.CoreScope, int, connectioncatalog.ResolvedPlan, connectioncatalog.PoolOptions) (time.Duration, error) {
			t.Fatal("unconfirmed paths were probed while saving a new source and an unused cascade")
			return 0, nil
		}); err != nil || head.StateID() == "" {
		t.Fatal("unrelated paths blocked the settings transaction", err)
	}
	desired.DNSProxyURL = "https://1.0.0.1/dns-query"
	var dnsUpdated bool
	if head, err := supervisor.applyGraphResolvers(ctx, &service, desired,
		func(_ context.Context, proxyURL, directURL string) (func() error, error) {
			if proxyURL != desired.DNSProxyURL || directURL != desired.DNSDirectURL {
				t.Fatal("publishing DNS used stale settings")
			}
			return func() error { dnsUpdated = true; return nil }, nil
		}); err != nil || head.StateID() == "" || !dnsUpdated {
		t.Fatal("an unconfirmed provider pool blocked the DNS resolver publication", err)
	}
	desired.Policies[0].ConnectionTarget = "cascade-ours"
	probeLocal := func(ctx context.Context, scope *xray.CoreScope, port int, plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
		if options.ProbeURL == spareProbe {
			t.Fatal("an unrelated provider pool delayed a directly selected path")
		}
		options.ProbeURL, options.ExpectedStatus = "http://probe.example.test/health", "204"
		return probeGraphPath(ctx, scope, port, plan, options)
	}
	if _, err := supervisor.applyGraphDerivedSettings(ctx, &service, desired, 3, func() bool { return true },
		func(context.Context, *xray.CoreScope, int, connectioncatalog.ResolvedPlan, connectioncatalog.PoolOptions) (time.Duration, error) {
			return 0, errors.New("selected cascade is unavailable")
		}); err == nil || !strings.Contains(err.Error(), "selected connection did not pass its HTTPS check") {
		t.Fatal("an unconfirmed expressly selected connection should be refused", err)
	}
	head, err := supervisor.applyGraphDerivedSettings(ctx, &service, desired, 3, func() bool { return true }, probeLocal)
	if err != nil || head.StateID() == "" {
		t.Fatal("locally edited cascade was not published", err)
	}
	var stamp dnsroute.Stamp
	supervisor.routes.Read(selector, func(current dnsroute.Stamp) { stamp = current })
	current, err := supervisor.pathScope()
	if err != nil || current.ID != scope.ID || stamp.Tag == "block" || stamp.Tag == "" {
		t.Fatal("editing the cascade did not preserve the live core and DNS", err)
	}
	response, err = client.Head("http://probe.example.test/health")
	if err != nil {
		t.Fatal("the published local cascade did not serve traffic", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("the locally edited cascade selected the wrong path", response.StatusCode)
	}
	previousExit := desired.Cascades[0].Exit
	desired.Cascades[0].Exit = "location:000000000000000000000000"
	if _, err := supervisor.applyGraphDerivedSettings(ctx, &service, desired, 4, func() bool { return true }, probeLocal); !errors.Is(err, ErrRouteApplyRejected) {
		t.Fatal("an unavailable replacement exit was accepted for the active cascade", err)
	}
	desired.Cascades[0].Exit = previousExit
	desired.Cascades[0].Transit = "cascade-ours"
	if _, err := supervisor.applyGraphDerivedSettings(ctx, &service, desired, 4, func() bool { return true }, probeLocal); err == nil {
		t.Fatal("a cyclic edit was published")
	}
	if unchanged, err := service.Store.CaptureStateHead(); err != nil || unchanged.Token() != head.Token() {
		t.Fatal("rejected edit changed the applied graph", err)
	}

	// The standalone endpoint only answers through the entry proxy. Selecting
	// it as the primary therefore leaves only the configured cascade usable.
	desired.Cascades[0].Transit = locations["Transit"]
	desired.Policies[0].ConnectionTarget = ""
	desired.Policies[0].NodeFilter = selection.Filter{Include: "Standalone"}
	desired.Policies[0].BackupConnection = "cascade-ours"
	// On a protected restart neither child of the new standby pool is in
	// the applied state yet. Prove the reserve against the same real carrier
	// before the first restored route can announce readiness.
	cold := desired
	cold.RouteEnabled = true
	candidate, cold, _, originalPublication, err := prepareGraphStartup(ctx, service.Store, cold, paths)
	if err != nil || originalPublication == nil {
		t.Fatal("stage cold standby settings", err)
	}
	defer candidate.Close()
	defer originalPublication.Close()
	standby := graphPolicyPool(cold.Policies[0].ID)
	manifest, err := candidate.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	_, selected, err := candidate.Connections().ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil || selected[standby] != "" {
		t.Fatal("fixture did not start with the reserve unconfirmed", err)
	}
	var standbyProbes int
	coldProbeDelays.Store(true)
	ready, publication, err := prepareStartupGraphPaths(ctx, service.Store, cold, candidate, scope,
		func(ctx context.Context, scope *xray.CoreScope, port int, plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
			standbyProbes++
			delay, err := probeLocal(ctx, scope, port, plan, options)
			if err != nil {
				t.Logf("standby probe: %v", err)
			}
			return delay, err
		})
	coldProbeDelays.Store(false)
	if err != nil || ready == nil || publication == nil {
		t.Fatalf("cold restart left a healthy reserve for the background monitor after %d probes: %v", standbyProbes, err)
	}
	defer ready.Close()
	defer publication.Close()
	manifest, err = ready.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	_, selected, err = ready.Connections().ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil || selected[standby] != standby+":backup" || selected[standby+":primary"] != "" {
		t.Fatal("cold restart did not authorize the confirmed reserve", err)
	}
	if unneeded, _, err := prepareStartupGraphPaths(ctx, service.Store, cold, ready, scope,
		func(context.Context, *xray.CoreScope, int, connectioncatalog.ResolvedPlan, connectioncatalog.PoolOptions) (time.Duration, error) {
			t.Fatal("startup delayed an already-selected reserve")
			return 0, nil
		}); err != nil || unneeded != nil {
		t.Fatal("startup rebuilt an already-selected reserve", err)
	}
	if headAfterProbe, err := service.Store.CaptureStateHead(); err != nil || headAfterProbe.Token() != head.Token() {
		t.Fatal("a standby probe published routes before startup was ready", err)
	}
	if _, err := supervisor.applyGraphDerivedSettings(ctx, &service, desired, 5, func() bool { return true }, probeLocal); err != nil {
		t.Fatal("could not activate the cascade reserve", err)
	}
	response, err = client.Head("http://probe.example.test/health")
	if err != nil {
		t.Fatal("client request did not reach the working cascade reserve", err)
	}
	_ = response.Body.Close()
	supervisor.routes.Read(selector, func(current dnsroute.Stamp) { stamp = current })
	current, err = supervisor.pathScope()
	if err != nil || current.ID != scope.ID || stamp.Tag == "block" || stamp.Tag == "" || response.StatusCode != http.StatusNoContent {
		t.Fatal("the cascade reserve did not preserve the live core and DNS", response.StatusCode, err)
	}

	// A replacement core has no probe observations. The acknowledged graph,
	// including the cascade reserve, must already carry client traffic.
	_, saved, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	savedManifest, err := saved.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	var replacement xray.BaseConfig
	if err := json.Unmarshal(savedManifest.Resolved, &replacement); err != nil {
		t.Fatal(err)
	}
	ports, release = testports.Reserve(t, 1, 1, 1, 1, replacement.ProbeLaneCount()+1, 1)
	replacement.APIPort, replacement.TransparentPort, replacement.HTTPPort, replacement.SocksPort = ports[0], ports[1], ports[2], ports[3]
	replacement.ProbeBasePort, replacement.DNSPolicyBasePort = ports[4], ports[5]
	compiled, err = xray.RenderBase(replacement)
	if err != nil {
		t.Fatal(err)
	}
	release()
	newEngine, err := startCore("embedded", compiled, "", "", fmt.Sprintf("127.0.0.1:%d", replacement.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	newSupervisor := newSupervisedCore(newEngine)
	defer newSupervisor.Close()
	if err := newEngine.prepareOwned(ctx); err != nil {
		t.Fatal(err)
	}
	if !newSupervisor.admit(newEngine) {
		t.Fatal("replacement core was not admitted")
	}
	newScope, err := newSupervisor.pathScope()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreGraphRoutes(ctx, newScope, saved, replacement.DefaultPolicy); err != nil {
		t.Fatal(err)
	}
	view := graphMonitorView{}
	if err := view.load(ctx, service.Store); err != nil {
		t.Fatal(err)
	}
	status := view.snapshot(time.Now(), nil, func(tag string) (xray.OwnedSelectionState, error) {
		return newScope.ConfirmedSelection(ctx, tag)
	})
	policy := status.Policies["resproxy-"+replacement.DefaultPolicy]
	if !policy.RuntimeConfirmed || policy.WANFallbackActive || policy.Node == nil || policy.Node.LatestDelayMS != nil {
		t.Fatalf("replacement core changed the cascade while awaiting measurements: %+v", policy)
	}
	replacementProxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", replacement.SocksPort)}
	replacementTransport := &http.Transport{Proxy: http.ProxyURL(replacementProxy)}
	defer replacementTransport.CloseIdleConnections()
	response, err = (&http.Client{Transport: replacementTransport, Timeout: 5 * time.Second}).Head("http://probe.example.test/health")
	if err != nil {
		t.Fatal("waiting for a measurement interrupted the restored cascade", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("the restored cascade did not reach the same exit", response.StatusCode)
	}
}
