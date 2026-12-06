package daemon

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestGraphApplyReusesOneWireGuardNodeForDirectRouteAndCascade(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	origin := func(name string) int {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Test-Exit", name)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(server.Close)
		return server.Listener.Addr().(*net.TCPAddr).Port
	}
	directPort, cascadePort := origin("wireguard"), origin("cascade")
	key := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	serverKey, clientKey := key(), key()
	b64 := base64.StdEncoding.EncodeToString
	ports, release := testports.Reserve(t, 1, 1, 1)
	wgPort, exitPort, carrierAPI := ports[0], ports[1], ports[2]
	carrierConfig := fmt.Sprintf(`{
"inbounds":[
 {"tag":"wireguard","listen":"127.0.0.1","port":%d,"protocol":"wireguard","settings":{"secretKey":%q,"address":["10.14.0.1"],"peers":[{"publicKey":%q,"allowedIPs":["10.14.0.2/32"]}]}},
 {"tag":"socks","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],
"outbounds":[
 {"tag":"block","protocol":"blackhole"},
 {"tag":"wireguard-origin","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow"}]}},
 {"tag":"socks-peer","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow"}]}},
 {"tag":"cascade-origin","protocol":"freedom","settings":{"redirect":"127.0.0.1:%d","finalRules":[{"action":"allow"}]}}],
"routing":{"rules":[
 {"type":"field","inboundTag":["wireguard"],"ip":["198.51.100.33/32"],"port":"1080","outboundTag":"socks-peer"},
 {"type":"field","inboundTag":["wireguard"],"outboundTag":"wireguard-origin"},
 {"type":"field","inboundTag":["socks"],"outboundTag":"cascade-origin"}]}}
`, wgPort, b64(serverKey.Bytes()), b64(clientKey.PublicKey().Bytes()), exitPort, directPort, exitPort, cascadePort)
	release()
	carrier, err := xray.StartEmbedded([]byte(carrierConfig), fmt.Sprintf("127.0.0.1:%d", carrierAPI))
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	document := fmt.Sprintf(`{"outbounds":[
{"tag":"Local WG","protocol":"wireguard","settings":{"secretKey":%q,"address":["10.14.0.2/32"],"peers":[{"publicKey":%q,"endpoint":"127.0.0.1:%d","allowedIPs":["0.0.0.0/0"]}]}},
{"tag":"Cascade exit","protocol":"socks","settings":{"address":"198.51.100.33","port":1080}}]}`, b64(clientKey.Bytes()), b64(serverKey.PublicKey().Bytes()), wgPort)
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	input, err := subscription.PutInput(ctx, filepath.Join(paths.DataRoot, "inputs"), strings.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	source := settings.Subscription{Kind: "manual", ID: "fixture", InputRef: string(input), MaxNodes: 2}
	config := captureInputFixture()
	config.Subscriptions = []settings.Subscription{source}
	config.Base.ProbeBudget = 4
	config.Policies[0].SelectionOrder = []string{"all:*"}
	config.Policies[0].NodeFilter = selection.Filter{Include: "Local WG"}
	keys := strings.Repeat("a", 64)
	config.Base.Policies[0].Rules = []xray.RouteRule{{ID: "fixture-block", Action: "block", Domains: []string{"fixed.test"}, ExternalKey: keys}}
	oldRules := rulesets.Snapshot{Version: rulesets.SnapshotVersion, External: map[string]rulesets.ExternalList{keys: {Domains: []string{"old.test"}}}}
	if err := rulesets.Save(rulesetSnapshotPath(paths), oldRules); err != nil {
		t.Fatal(err)
	}
	device := config.Policies[0]
	device.ID, device.SourceCIDRs = "device", []string{"192.0.2.30/32"}
	config.Policies = append(config.Policies, device)
	config.Base.Policies = append(config.Base.Policies, xray.BasePolicy{ID: device.ID, SourceCIDRs: device.SourceCIDRs})
	base := &config.Base
	ports, release = testports.Reserve(t, 1, 1, 1, 1, base.ProbeLaneCount()+1, len(base.Policies))
	base.APIPort, base.TransparentPort, base.HTTPPort, base.SocksPort, base.ProbeBasePort, base.DNSPolicyBasePort = ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	rendered, err := xray.RenderBase(*base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	api := fmt.Sprintf("127.0.0.1:%d", base.APIPort)
	core, err := startCore("embedded", rendered, "", "", api)
	if err != nil {
		t.Fatal(err)
	}
	supervisor := newSupervisedCore(core)
	defer supervisor.Close()
	if err := core.prepareOwned(ctx); err != nil {
		t.Fatal(err)
	}
	main := (xray.GraphRouteKey{Policy: "main"}).Selector(connectiongraph.TCPFlow)
	secondary := (xray.GraphRouteKey{Policy: "device"}).Selector(connectiongraph.TCPFlow)
	supervisor.routes = dnsroute.New([]string{main, secondary})
	if !supervisor.admit(core) {
		t.Fatal("test core not admitted")
	}
	manager := xray.NewManager("xray", api, paths.RunRoot)
	service := refresh.Service{Store: generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}, Runtime: manager}
	defer service.Close()
	control := newSubscriptionControl(config)
	const probeURL = "http://192.0.2.41/health"
	probe := func(ctx context.Context, scope *xray.CoreScope, port int, plan connectioncatalog.ResolvedPlan, options connectioncatalog.PoolOptions) (time.Duration, error) {
		options.ProbeURL, options.ExpectedStatus = probeURL, "204"
		return probeGraphPath(ctx, scope, port, plan, options)
	}
	// A real first-enrollment probe must yield before a device removal enters
	// structural apply. The cancelled draft must not commit or retire capture.
	probing := make(chan struct{})
	cancelled := make(chan error, 1)
	work, finished := control.sourceWorkContext(ctx, false)
	go func() {
		defer finished()
		published, err := enrollSourceGraph(work, supervisor, manager, control, &service, paths, config, nil, false, 1, nil,
			func(graphEnrollment) { cancelled <- errors.New("cancelled graph became visible") }, func(probeCtx context.Context, _ *xray.CoreScope, _ int, _ connectioncatalog.ResolvedPlan, _ connectioncatalog.PoolOptions) (time.Duration, error) {
				close(probing)
				<-probeCtx.Done()
				return 0, probeCtx.Err()
			}, true)
		if published {
			return
		}
		cancelled <- sourceWorkError(work, err)
	}()
	select {
	case <-probing:
	case <-ctx.Done():
		t.Fatal("automatic graph enrollment never entered its probe")
	}
	control.readConfig = func(context.Context) (settings.Config, error) {
		edited := config
		edited.Policies = config.Policies[:1]
		edited.Base.Policies = config.Base.Policies[:1]
		return edited, ErrRestartRequired
	}
	result, handled := control.handle(reloadRequest{operation: "reload", ctx: ctx})
	if !handled || result.Status != "restart" {
		t.Fatalf("device removal did not reach structural apply: %+v", result)
	}
	select {
	case err := <-cancelled:
		if !errors.Is(err, errManualRefreshPending) {
			t.Fatal("automatic graph did not yield to the change", err)
		}
	case <-ctx.Done():
		t.Fatal("device removal waited behind automatic graph probing")
	}
	if head, err := service.Store.CaptureStateHead(); err != nil || head.StateID() != "" || len(control.snapshot().Policies) != len(config.Policies) {
		t.Fatal("device removal prematurely published an unapplied capture configuration", err)
	}
	if published, err := enrollSourceGraph(ctx, supervisor, manager, control, &service, paths, config, nil, false, 1, nil, func(graphEnrollment) {}, probe, true); err != nil || !published {
		t.Fatal("could not enroll the graph with WireGuard already serving both policies", err)
	}
	scope, err := supervisor.pathScope()
	if err != nil {
		t.Fatal(err)
	}
	check := func(selector, want string) {
		t.Helper()
		selected, err := scope.ConfirmedSelection(ctx, selector)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := scope.Paths.PinDNSPath(selected.Tag)
		if err != nil {
			t.Fatal("expected a committed Xray path", err)
		}
		defer pin.Release()
		transport := &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dnsroute.DialConnect(ctx, base.DNSPolicyBasePort, address, pin.Headers())
		}}
		defer transport.CloseIdleConnections()
		client := http.Client{Transport: transport, Timeout: 5 * time.Second}
		response, err := client.Head(probeURL)
		if err != nil {
			t.Fatal("selected graph exit did not serve the local request", err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent || response.Header.Get("X-Test-Exit") != want {
			t.Fatalf("selector %q did not send traffic through %q", selector, want)
		}
	}
	check(main, "wireguard")
	check(secondary, "wireguard")
	nodes, err := graphInventory(ctx, service.Store, config)
	if err != nil || len(nodes) != 2 {
		t.Fatal("expected exactly one WireGuard node and its independent exit", err)
	}
	locations := map[string]string{}
	for _, node := range nodes {
		locations[node.Label] = "location:" + node.SelectionIdentity
	}
	if locations["Local WG"] == "" || locations["Cascade exit"] == "" {
		t.Fatal("the two test catalog IDs were not present")
	}
	cascade := settings.Cascade{ID: "wg-cascade", Name: "WireGuard cascade", Transit: locations["Local WG"], Exit: locations["Cascade exit"]}
	var desired settings.Config
	control.readConfig = func(context.Context) (settings.Config, error) { return desired, nil }
	epoch := uint64(1)
	control.applyDerivedGraph = func(ctx context.Context, previous settings.Config, next *settings.Config) (bool, error) {
		if !graphDerivedSettingsOnly(previous, *next) {
			return false, nil
		}
		epoch++
		_, err := supervisor.applyGraphDerivedSettings(ctx, &service, *next, epoch, func() bool { return true }, probe)
		return true, err
	}
	apply := func(cascades []settings.Cascade, target, want string) {
		t.Helper()
		desired = control.snapshot()
		desired.Policies = append([]settings.Policy(nil), desired.Policies...)
		desired.Cascades, desired.Policies[1].ConnectionTarget = cascades, target
		result, handled := control.handle(reloadRequest{operation: "reload", ctx: ctx})
		if !handled || result.Status != "applied" {
			t.Fatal("active graph reload did not complete", result.Error)
		}
		check(main, "wireguard")
		check(secondary, want)
	}
	apply([]settings.Cascade{cascade}, cascade.ID, "cascade")
	apply([]settings.Cascade{cascade}, "", "wireguard")
	apply(nil, "", "wireguard")
	apply([]settings.Cascade{cascade}, cascade.ID, "cascade")
	before := control.snapshot()
	removed := before
	removed.Policies, removed.Base.Policies = before.Policies[:1], before.Base.Policies[:1]
	if _, eligible := graphDeviceRemoval(before, removed); len(eligible) != 1 {
		t.Fatal("deleting an independent IP device profile should keep the live topology")
	}
	oldHead, err := service.Store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	runtimePath := filepath.Join(paths.RunRoot, "xray.json")
	oldBody, err := xray.RenderBase(before.Base)
	if err != nil || os.WriteFile(runtimePath, oldBody, 0600) != nil {
		t.Fatal("could not prepare acknowledged runtime file", err)
	}
	serviceRule := xray.RouteRule{ID: "qa-service", Name: "QA service", Action: "proxy", Domains: []string{"domain:service.example"}}
	withRule := before
	withRule.RuleGroups = append(slices.Clone(before.RuleGroups), serviceRule)
	withRule.Base.Policies = slices.Clone(before.Base.Policies)
	withRule.Policies = slices.Clone(before.Policies)
	withRule.Base.Policies[1].Rules = []xray.RouteRule{serviceRule}
	withRule.Policies[1].RuleRefs = []string{serviceRule.ID}
	if !graphRulesOnly(before, withRule) || !graphRulesOnly(withRule, before) {
		t.Fatal("adding or deleting a service must take the live rule path")
	}
	if graphRoutingRequiresRestart(before, withRule) || graphRoutingRequiresRestart(withRule, before) {
		t.Fatal("the committed configuration reader must admit a live rule edit")
	}
	applyRule := func(config settings.Config, dns func([]dnsproxy.Policy) error) error {
		t.Helper()
		_, err := supervisor.applyGraphRuleEdit(ctx, &service, manager, paths, config, epoch, dns,
			func(_ settings.Config, _ xray.BaseConfig) {})
		return err
	}
	newSelector := (xray.GraphRouteKey{Policy: "device", Rule: serviceRule.ID}).Selector(connectiongraph.TCPFlow)
	if err := applyRule(withRule, nil); err != nil {
		t.Fatal("adding a service restarted or rejected a live rule layout", err)
	}
	if !supervisor.routes.HasSelector(newSelector) {
		t.Fatal("the added rule's confirmed DNS selector was not admitted")
	}
	check(newSelector, "cascade")
	check(main, "wireguard")
	check(secondary, "cascade")
	if err := applyRule(before, nil); err != nil {
		t.Fatal("removing a service restarted or rejected a live rule layout", err)
	}
	if supervisor.routes.HasSelector(newSelector) {
		t.Fatal("the removed rule's selector remained available to DNS")
	}
	check(main, "wireguard")
	check(secondary, "cascade")
	rejected := errors.New("reject rule DNS publication")
	var dnsCalls int
	if err := applyRule(withRule, func([]dnsproxy.Policy) error {
		dnsCalls++
		if dnsCalls == 1 {
			return rejected
		}
		return nil
	}); !errors.Is(err, rejected) || dnsCalls != 2 || supervisor.routes.HasSelector(newSelector) {
		t.Fatal("failed rule apply did not restore the previous routes and DNS", err)
	}
	check(main, "wireguard")
	check(secondary, "cascade")
	oldHead, err = service.Store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	oldBody, err = os.ReadFile(runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("DNS final publication refused")
	fenced, restored := false, false
	if _, err := supervisor.applyGraphDeviceRemoval(ctx, &service, manager, paths, removed,
		graphProfileDNS{policies: func(policies []dnsproxy.Policy) error {
			for _, p := range policies {
				if p.ID != "device" {
					continue
				}
				if p.Suspended {
					fenced = true
				} else {
					restored = true
				}
				return nil
			}
			return injected
		}}, func(xray.BaseConfig) { t.Error("published a rejected graph") }, func(err error) { t.Error(err) }); !errors.Is(err, injected) {
		t.Fatal("expected a reversible error after applying the Xray changes", err)
	}
	check(secondary, "cascade")
	check(main, "wireguard")
	if head, err := service.Store.CaptureStateHead(); err != nil || head.Token() != oldHead.Token() || !fenced || !restored {
		t.Fatal("failure did not restore the old DNS view and durable journal", err)
	}
	if body, err := os.ReadFile(runtimePath); err != nil || !bytes.Equal(body, oldBody) {
		t.Fatal("failure did not restore the exact prior runtime configuration", err)
	}
	_, oldState, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	oldManifest, err := oldState.Manifest()
	oldState.Close()
	var oldResolved xray.BaseConfig
	if err != nil || json.Unmarshal(oldManifest.Resolved, &oldResolved) != nil {
		t.Fatal("invalid prior resolved ruleset", err)
	}
	active := &atomic.Pointer[xray.BaseConfig]{}
	active.Store(&oldResolved)
	newRules := rulesets.Snapshot{Version: rulesets.SnapshotVersion, External: map[string]rulesets.ExternalList{keys: {Domains: []string{"new.test"}}}}
	publicationStarted, releaseRuleset := make(chan struct{}), make(chan struct{})
	rulesetResult := make(chan error, 1)
	go func() {
		unlock := control.lockRoutingApply()
		defer unlock()
		close(publicationStarted)
		select {
		case <-releaseRuleset:
		case <-ctx.Done():
			rulesetResult <- ctx.Err()
			return
		}
		_, err := supervisor.applyGraphRulesets(ctx, &service, manager, active, paths, newRules, nil)
		rulesetResult <- err
	}()
	<-publicationStarted
	var appliedHead generation.StateHead
	control.beforeApply = func(context.Context) error { close(releaseRuleset); return nil }
	control.readConfig = func(context.Context) (settings.Config, error) {
		next, eligible := graphDeviceRemoval(control.snapshot(), removed)
		if len(eligible) != 1 {
			return next, ErrRestartRequired
		}
		return next, nil
	}
	control.applyDerivedGraph = func(ctx context.Context, _ settings.Config, next *settings.Config) (bool, error) {
		var err error
		appliedHead, err = supervisor.applyGraphDeviceRemoval(ctx, &service, manager, paths, *next, graphProfileDNS{},
			func(base xray.BaseConfig) { active.Store(&base) }, func(err error) { t.Error(err) })
		return true, err
	}
	result, handled = control.handle(reloadRequest{operation: "reload", ctx: ctx})
	if err := <-rulesetResult; err != nil {
		t.Fatal("competing ruleset could not publish its own state", err)
	}
	if !handled || result.Status != "applied" || appliedHead.StateID() == "" {
		t.Fatalf("device deletion waited or overwrote a concurrent ruleset: %+v", result)
	}
	_, state, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := state.Manifest()
	state.Close()
	if err != nil || state.Ref().Generation != appliedHead.StateID() || manifest.Connections != oldManifest.Connections ||
		len(manifest.Routes) != 1 || manifest.Routes[0].Policy != "main" ||
		len(active.Load().Policies[0].Rules[0].ExternalDomains) != 1 || active.Load().Policies[0].Rules[0].ExternalDomains[0] != "new.test" {
		t.Fatal("the committed generation did not retire only the removed policy", err)
	}
	view := graphMonitorView{}
	if err := view.load(ctx, service.Store); err != nil {
		t.Fatal(err)
	}
	for logical, alias := range manifest.Bindings {
		_, visible := view.pools[logical]
		if alias == graphPolicyPool("device") && (manifest.PoolChoices[logical] != "" || visible) {
			t.Fatal("a retired profile remained selected or visible in the reused catalog")
		}
	}
	inspector := &xray.Manager{Binary: manager.Binary, Server: manager.Server, Run: scope.Command}
	inlets, err := inspector.InboundPorts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := inlets["resproxy-dns-device"]; exists || supervisor.routes.HasSelector(secondary) {
		t.Fatal("a committed removal retained the device listener or its DNS selector")
	}
	freed, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base.PolicyDNSPort(1)))
	if err != nil {
		t.Fatal("removed DNS profile port is still bound", err)
	}
	freed.Close()
	check(main, "wireguard")
}
