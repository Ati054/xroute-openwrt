package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphSourceStagesWholeProviderAndLeavesHeadUntouchedOnFailure(t *testing.T) {
	ctx := t.Context()
	store := generation.Store{Root: t.TempDir()}
	connections := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: xray.AdmitOwnOutbound}
	local, err := connections.Build(ctx, connectioncatalog.Draft{Targets: []connectioncatalog.Target{{
		Source: connectioncatalog.LocalSource,
		Graph:  connectiongraph.Target{ID: "wan", Kind: connectiongraph.WAN, TCP: true, UDP: true},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	validate := func(_ context.Context, m generation.StateManifest, _ generation.StateGraph) error {
		if len(m.Routes) != 1 || m.Routes[0] != (generation.StateRoute{Policy: "all", Target: "local-wan", Outage: "wan"}) {
			return generation.ErrInvalidState
		}
		return nil
	}
	emptyObject := json.RawMessage(`{}`)
	base, err := store.PrepareState(ctx, generation.StateManifest{
		Schema: generation.StateSchema, Connections: local,
		Applied: emptyObject, Resolved: emptyObject, Capture: emptyObject, Authorization: emptyObject, Assets: emptyObject,
		Bindings: connectioncatalog.Bindings{"local-wan": "wan"},
		Routes:   []generation.StateRoute{{Policy: "all", Target: "local-wan", Outage: "wan"}},
	}, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	head, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	publish := func(expected generation.StateHead, next *generation.StateSnapshot) generation.StateHead {
		t.Helper()
		publication, err := store.NewStatePublication(expected, next)
		if err != nil {
			t.Fatal(err)
		}
		defer publication.Close()
		h, err := publication.Publish(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	head = publish(head, base)
	transitPort := graphTransitFixture(t)
	provider := fmt.Sprintf(`proxies:
  - {name: Transit, type: socks5, server: 127.0.0.1, port: %d, udp: true}
proxy-providers:
  regional:
    type: inline
    override: {dialer-proxy: Transit, udp: false}
    payload:
      - {name: Exit, type: socks5, server: 198.51.100.12, port: 1080}
proxy-groups:
  - {name: Regional, type: select, use: [regional], disable-udp: true}
`, transitPort)
	candidate, err := PrepareGraphSource(ctx, store, base, "provider", []byte(provider), 2, nil, nil, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.State.Close()
	if actual, err := store.CaptureStateHead(); err != nil || actual.Token() != head.Token() {
		t.Fatal("staging changed the active source", err)
	}
	service := Service{Store: store}
	defer service.Close()
	rejected := errors.New("runtime readback refused the candidate")
	rollbacks, commits := 0, 0
	exited := make(chan struct{})
	defer close(exited)
	activation := &testSwitchPublication{
		coreExited: exited,
		admission:  func() error { return rejected },
		rollback:   func() error { rollbacks++; return nil },
		commit:     func() error { commits++; return nil },
	}
	begin := func(_ context.Context, next *generation.StateSnapshot) (GraphRuntimePublication, error) {
		if next != candidate.State {
			t.Fatal("runtime did not receive the staged graph")
		}
		if actual, err := store.CaptureStateHead(); err != nil || actual.Token() != head.Token() {
			t.Fatal("runtime was staged after publication", err)
		}
		return activation, nil
	}
	if _, err := service.CommitGraph(ctx, head, base, candidate.State, begin); !errors.Is(err, rejected) || rollbacks != 1 || commits != 0 {
		t.Fatal("runtime failure did not roll back", err)
	}
	if actual, err := store.CaptureStateHead(); err != nil || actual.Token() != head.Token() {
		t.Fatal("unverified runtime became durable", err)
	}
	activation.admission = nil
	lostCommit := errors.New("injected lost ownership commit acknowledgement")
	activation.commit = func() error {
		commits++
		actual, err := store.CaptureStateHead()
		if err != nil || actual.StateID() != candidate.State.Ref().Generation {
			t.Fatal("ownership committed before the candidate was durable", err)
		}
		if commits == 1 {
			return lostCommit
		}
		return nil
	}
	prior := head
	head, err = service.CommitGraph(ctx, prior, base, candidate.State, begin)
	if !errors.Is(err, lostCommit) || head.StateID() != candidate.State.Ref().Generation || service.pending == nil {
		t.Fatal("uncertain commit lost the visible catalog or runtime transaction", err)
	}
	if err := service.reconcilePublication(ctx); err != nil || service.pending != nil || commits != 2 || rollbacks != 1 {
		t.Fatal("recovery did not confirm the same publication", err)
	}
	if _, err := service.CommitGraph(ctx, prior, base, candidate.State, begin); !errors.Is(err, generation.ErrStateConflict) {
		t.Fatal("stale expected head allowed another activation", err)
	}
	_, active, err := store.CurrentState(ctx, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	manifest, err := active.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	graph := active.Connections()
	targets, initialChoices, err := graph.ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil {
		t.Fatal(err)
	}
	var pool connectiongraph.Target
	var poolID string
	nodes := 0
	for logical, target := range targets {
		switch target.Kind {
		case connectiongraph.Node:
			nodes++
		case connectiongraph.Pool:
			pool = target
			poolID = logical
		}
	}
	if nodes != 2 || len(pool.Members) != 1 || !pool.DisableUDP {
		t.Fatal("provider group or its node capabilities were lost")
	}
	if selected, ok := initialChoices[pool.ID]; !ok || selected != "" {
		t.Fatal("import selected an unverified pool member")
	}
	e, err := graph.Evaluate(1, nil, map[string]string{pool.ID: pool.Members[0]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := graph.Resolve(ctx, e, pool.ID, "udp", 53); err == nil {
		t.Fatal("import enabled UDP in a TCP-only group")
	}
	path, err := graph.Resolve(ctx, e, pool.ID, "tcp", 443)
	if err != nil {
		t.Fatal(err)
	}
	definition, err := xray.CompileResolvedPath(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	_, parents, err := xray.DecodePath(definition)
	if err != nil || len(parents) != 1 || !strings.Contains(string(parents[0].Definition), fmt.Sprintf(`"port":%d`, transitPort)) || !strings.Contains(string(definition), "198.51.100.12") {
		t.Fatal("stored source no longer compiles through the named transit", err)
	}
	var transitID, transitLogical string
	for logical, target := range targets {
		if target.ID == pool.Members[0] {
			manifest.PoolChoices[poolID] = logical
			transitID = target.Transit
		}
	}
	for logical, target := range targets {
		if target.ID == transitID {
			transitLogical = logical
		}
	}
	if transitLogical == "" {
		t.Fatal("no backup in the test graph")
	}
	const strictRule, fallbackRule, listBackupRule = "strict-proxy", "ordinary-proxy", "backup-before-wan"
	manifest.Routes = append(manifest.Routes,
		generation.StateRoute{Policy: "all", Rule: strictRule, Target: poolID, Outage: "block"},
		generation.StateRoute{Policy: "all", Rule: fallbackRule, Target: poolID, Outage: "wan"},
		generation.StateRoute{Policy: "all", Rule: listBackupRule, Target: poolID, FallbackTarget: transitLogical, Outage: "wan"})
	validateRouted := func(_ context.Context, state generation.StateManifest, _ generation.StateGraph) error {
		if !slices.Equal(state.Routes, manifest.Routes) {
			return generation.ErrInvalidState
		}
		return nil
	}
	manifest.Previous = active.Ref().Generation
	routed, err := store.PrepareState(ctx, manifest, validateRouted)
	if err != nil {
		t.Fatal(err)
	}
	defer routed.Close()
	head = publish(head, routed)
	head = verifyGraphActivation(t, &service, routed, poolID, []string{strictRule, fallbackRule, listBackupRule}, validateRouted, provider)
	for _, health := range []string{"healthy", "backup-only", "outage"} {
		plans := 0
		err := VisitGraphRoutePlans(ctx, routed, 1, func(target connectiongraph.Target, _ connectiongraph.FlowClass) bool {
			return target.Kind != connectiongraph.Node || health == "healthy" || health == "backup-only" && target.ID == transitID
		}, func(plan GraphRoutePlan) error {
			plans++
			switch {
			case plan.Route.Rule == "":
				if plan.StaticTag != "direct-wan" {
					t.Fatal("ordinary WAN stopped working")
				}
			case plan.Flow != connectiongraph.TCPFlow:
				if plan.StaticTag != "block" {
					t.Fatal("UDP restriction was bypassed through WAN")
				}
			case health == "healthy":
				if plan.StaticTag != "" || !strings.Contains(string(plan.Definition), "198.51.100.12") {
					t.Fatal("a healthy cascade was not selected")
				}
			case plan.Route.Rule == listBackupRule && health == "backup-only":
				if plan.StaticTag != "" || plan.Target != transitLogical || !strings.Contains(string(plan.Definition), fmt.Sprintf(`"port":%d`, transitPort)) {
					t.Fatal("an opted-in backup was not selected before direct WAN")
				}
			case plan.Route.Rule == strictRule && plan.StaticTag != "block":
				t.Fatal("strict traffic was released during the outage")
			case plan.Route.Rule == fallbackRule && plan.StaticTag != "direct-wan":
				t.Fatal("authorized WAN fallback was not selected")
			case plan.Route.Rule == listBackupRule && plan.StaticTag != "direct-wan":
				t.Fatal("the backup outage did not select its explicit WAN fallback")
			}
			return nil
		})
		if err != nil || plans != 12 {
			t.Fatal("route preparation failed", err)
		}
	}
	for _, invalid := range []struct {
		body string
		max  int
	}{{provider, 1}, {strings.Replace(provider, "dialer-proxy: Transit", "dialer-proxy: Absent", 1), 2}} {
		if _, err := PrepareGraphSource(ctx, store, active, "provider", []byte(invalid.body), invalid.max, nil, nil, validate); err == nil {
			t.Fatal("incomplete provider source was accepted")
		}
		actual, err := store.CaptureStateHead()
		if err != nil || actual.Token() != head.Token() {
			t.Fatal("rejected source changed the current graph", err)
		}
	}
}

func verifyGraphActivation(t *testing.T, service *Service, state *generation.StateSnapshot, pool string, rules []string,
	validate generation.StateValidator, provider string,
) generation.StateHead {
	t.Helper()
	cfg := xray.DefaultBaseConfig()
	cfg.ProbeBudget = 1
	cfg.Policies = []xray.BasePolicy{{ID: "all"}}
	cfg.DefaultPolicy = "all"
	cfg.GraphRoutes = []xray.GraphRouteKey{{Policy: "all"}}
	for _, id := range rules {
		cfg.Policies[0].Rules = append(cfg.Policies[0].Rules, xray.RouteRule{
			ID: id, Action: "proxy", Domains: []string{id + ".example.test"},
		})
		cfg.GraphRoutes = append(cfg.GraphRoutes, xray.GraphRouteKey{Policy: "all", Rule: id})
	}
	ports, release := testports.Reserve(t, 1, 1, 1, 1, cfg.ProbeLaneCount()+1, 1)
	cfg.APIPort, cfg.TransparentPort, cfg.HTTPPort, cfg.SocksPort, cfg.ProbeBasePort, cfg.DNSPolicyBasePort = ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	body, err := xray.RenderBase(cfg)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := xray.StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", cfg.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(t.Context())
	defer func() { engine.Close(); stop() }()
	paths, err := xray.NewOwnedRuntime(life, engine.APIClient, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := xray.NewCoreScope(paths, life, engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := BeginGraphRouteUpdate(life, scope, state, state, 1, nil, cfg.DefaultPolicy)
	if err != nil {
		if tx != nil {
			_ = tx.Rollback()
		}
		t.Fatal(err)
	}
	if err := tx.BeforePublish(); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	internal, err := scope.ConfirmedSelection(life, xray.GraphProxyOnlySelector(cfg.DefaultPolicy))
	if err != nil || internal.Tag != "block" {
		t.Fatal("proxy-only fetch inherited the LAN's WAN fallback", err)
	}
	updatedFeed := strings.Replace(provider, "name: Exit,", "name: Renamed Exit,", 1)
	update, err := service.ApplyGraphSource(life, "provider", []byte(updatedFeed), 2, nil, validate,
		func(ctx context.Context, previous, next *generation.StateSnapshot) (GraphRuntimePublication, error) {
			return BeginGraphRouteUpdate(ctx, scope, previous, next, 2, nil, cfg.DefaultPolicy)
		})
	if err != nil || update.Head.StateID() == state.Ref().Generation || update.Head.StateID() == "" {
		t.Fatal("source refresh did not durably publish the refreshed graph", err)
	}
	for _, id := range rules {
		key := xray.GraphRouteKey{Policy: "all", Rule: id}
		tcp, err := scope.ConfirmedSelection(life, key.Selector(connectiongraph.TCPFlow))
		if err != nil || tcp.Node != pool || tcp.Fingerprint == "" {
			t.Fatal("Xray did not commit the cascaded TCP path", err)
		}
		for _, flow := range []connectiongraph.FlowClass{connectiongraph.UDPFlow, connectiongraph.UDP443Flow} {
			udp, err := scope.ConfirmedSelection(life, key.Selector(flow))
			if err != nil || udp.Tag != "block" {
				t.Fatal("Xray enabled a restricted UDP path", err)
			}
		}
	}
	wan, err := scope.ConfirmedSelection(life, (xray.GraphRouteKey{Policy: "all"}).Selector(connectiongraph.TCPFlow))
	if err != nil || wan.Tag != "direct-wan" {
		t.Fatal("Xray lost the graph's explicit WAN route", err)
	}
	proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", cfg.SocksPort)}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get("http://strict-proxy.example.test/graph-proof")
	if err != nil {
		t.Fatal("two-hop imported graph could not carry HTTP traffic", err)
	}
	defer response.Body.Close()
	result, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(result) != "TWO-HOP-GRAPH\n" {
		t.Fatal("request did not reach the private exit behind the transit", response.StatusCode, err)
	}
	_, current, err := service.Store.CurrentState(life, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	outage, err := BeginGraphRouteUpdate(life, scope, current, current, 3, func(target connectiongraph.Target, _ connectiongraph.FlowClass) bool {
		return target.Kind != connectiongraph.Node
	}, cfg.DefaultPolicy)
	if err != nil {
		if outage != nil {
			_ = outage.Rollback()
		}
		t.Fatal(err)
	}
	if err := outage.BeforePublish(); err != nil {
		_ = outage.Rollback()
		t.Fatal(err)
	}
	if err := outage.Commit(); err != nil {
		t.Fatal(err)
	}
	for index, id := range rules {
		want := "direct-wan"
		if index == 0 {
			want = "block"
		}
		key := xray.GraphRouteKey{Policy: "all", Rule: id}
		actual, err := scope.ConfirmedSelection(life, key.Selector(connectiongraph.TCPFlow))
		if err != nil || actual.Pending || actual.Tag != want {
			t.Fatalf("%s used %q during a shared outage, want %q: %v", id, actual.Tag, want, err)
		}
	}
	return update.Head
}

func graphTransitFixture(t *testing.T) int {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/graph-proof" {
			http.NotFound(w, request)
			return
		}
		_, _ = io.WriteString(w, "TWO-HOP-GRAPH\n")
	}))
	t.Cleanup(origin.Close)
	ports, release := testports.Reserve(t, 1, 1, 1)
	transit, exit, api := ports[0], ports[1], ports[2]
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port
	body := fmt.Sprintf(`{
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
  {"type":"field","inboundTag":["exit"],"domain":["full:strict-proxy.example.test"],"port":"80","outboundTag":"to-origin"}
 ]}}
`, transit, exit, exit, exit, originPort, originPort)
	release()
	engine, err := xray.StartEmbedded([]byte(body), fmt.Sprintf("127.0.0.1:%d", api))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return transit
}
