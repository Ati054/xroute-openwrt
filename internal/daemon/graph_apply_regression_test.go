package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func storedGraphForApply(t *testing.T, vpns ...settings.SystemVPN) (Paths, *refresh.Service, settings.Config, generation.StateHead, generation.StateManifest) {
	t.Helper()
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	config := captureInputFixture()
	config.SystemVPNs = vpns
	config.DNSProxyURL = "https://first.example.test/dns-query"
	config.DNSDirectURL = "https://wan.example.test/dns-query"
	config.Policies[0].SelectionOrder = []string{"all:*"}
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "strict", Action: "proxy", ProxyOutageAction: "block", Domains: []string{"strict.test"}},
		{ID: "direct", Action: "direct", Domains: []string{"direct.test"}},
	}
	input, err := subscription.PutInput(t.Context(), filepath.Join(paths.DataRoot, "inputs"),
		strings.NewReader("socks5://192.0.2.1:1080#Existing"))
	if err != nil {
		t.Fatal(err)
	}
	config.Subscriptions = []settings.Subscription{{ID: "first", Kind: "manual", InputRef: string(input)}}
	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}
	service := &refresh.Service{Store: store, AllowedProviders: configuredProviderIDs(config.Subscriptions), GraphTargets: deriveGraphPolicyPools(config)}
	t.Cleanup(func() { service.Close() })
	bind := func(_ *connectioncatalog.Snapshot, binding connectioncatalog.Bindings) (map[xray.GraphRouteKey]string, map[string]string, error) {
		routes, err := bindGraphPolicyPools(config.Base, binding)
		return routes, nil, err
	}
	head, first, err := prepareAppliedGraph(t.Context(), config, config.Base, paths, false, service, connectioncatalog.Draft{}, bind, json.RawMessage("{}"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	manifest, err := first.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	publication, err := store.NewStatePublication(head, first)
	if err != nil {
		t.Fatal(err)
	}
	defer publication.Close()
	head, err = publication.Publish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(manifest.Applied, &config); err != nil {
		t.Fatal(err)
	}
	return paths, service, config, head, manifest
}

func TestGraphProfileEditStagesAReplacementBeforePublishing(t *testing.T) {
	paths, service, config, original, before := storedGraphForApply(t)
	config.Base.GraphRoutes = nil
	config.Base.Policies[0].UnmatchedWAN = true
	config.Base.Policies[0].Rules = append(config.Base.Policies[0].Rules,
		xray.RouteRule{ID: "new-rule", Action: "proxy", Domains: []string{"new.example"}})
	// The remote input is unavailable during Apply. The existing graph still
	// contains the verified source and must be sufficient for routing edits.
	config.Subscriptions[0].InputRef = strings.Repeat("a", 64)
	candidate, requested, resolved, publication, err := prepareGraphStartup(t.Context(), service.Store, config, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	defer publication.Close()
	current, err := service.Store.CaptureStateHead()
	if err != nil || current.Token() != original.Token() || !resolved.Policies[0].UnmatchedWAN || !completeGraphRoutes(resolved) {
		t.Fatal("the staged routing edit changed the existing head or omitted routes", err)
	}
	manifest, err := candidate.Manifest()
	if err != nil || manifest.Previous != original.StateID() || reflect.DeepEqual(manifest.Routes, before.Routes) {
		t.Fatal("the staged manifest did not bind the newly authorized rule", err)
	}
	if _, err := publication.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	started, _, _, err := graphStartup(t.Context(), service.Store, requested, false)
	if err != nil {
		t.Fatal(err)
	}
	defer started.Close()
	if started.Ref().Generation != candidate.Ref().Generation {
		t.Fatal("startup did not load the committed edit")
	}
}

func TestGraphStartupCanonicalizesStoredProfileWithoutChangingRoutes(t *testing.T) {
	paths, service, config, original, before := storedGraphForApply(t)
	if config.Base.Policies[0].ProxyFailure != "" {
		t.Fatal("expected the pre-upgrade encoding")
	}
	config.Base.Policies[0].ProxyFailure = "block"
	candidate, requested, _, publication, err := prepareGraphStartup(t.Context(), service.Store, config, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	defer publication.Close()
	after, err := candidate.Manifest()
	if err != nil || after.Previous != original.StateID() || !reflect.DeepEqual(before.Routes, after.Routes) ||
		!reflect.DeepEqual(before.Authorization, after.Authorization) || !reflect.DeepEqual(before.Capture, after.Capture) ||
		!reflect.DeepEqual(before.PoolChoices, after.PoolChoices) {
		t.Fatal("normalization changed the saved routing contract", err)
	}
	if _, err := publication.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	boot, active, _, err := graphStartup(t.Context(), service.Store, requested, false)
	if err != nil {
		t.Fatal(err)
	}
	defer boot.Close()
	if active.Base.Policies[0].ProxyFailure != "block" || graphRoutingRequiresRestart(active, requested) {
		t.Fatal("startup did not acknowledge the canonical configuration")
	}
	edit := active
	edit.Base.Policies = slices.Clone(active.Base.Policies)
	edit.Base.Policies[0].Rules = append(slices.Clone(active.Base.Policies[0].Rules),
		xray.RouteRule{ID: "local-direct", Action: "direct", Domains: []string{"new.example"}})
	if !graphRulesOnly(active, edit) {
		t.Fatal("ordinary rule edits must remain eligible for live application after upgrade")
	}
}

func TestOfflineImportWithStoredGraphKeepsNetworkAuthorization(t *testing.T) {
	paths, service, config, original, before := storedGraphForApply(t)
	config.Enabled = false
	source := settings.Subscription{ID: "added", Kind: "manual"}
	config.Subscriptions = append(config.Subscriptions, source)
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	feed := "socks5://192.0.2.20:1080#Added"
	fetch := func(context.Context, settings.Subscription) ([]byte, error) { return []byte(feed), nil }
	verify := func(context.Context, settings.Subscription) error { return nil }
	if err := importOffline(t.Context(), config, paths, source.ID, updates, fetch, verify); err != nil {
		t.Fatal(err)
	}
	head, state, err := service.Store.CurrentState(t.Context(), validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	after, err := state.Manifest()
	if err != nil || head.StateID() == original.StateID() || after.Previous != original.StateID() ||
		!reflect.DeepEqual(before.Authorization, after.Authorization) ||
		!reflect.DeepEqual(before.Capture, after.Capture) ||
		!reflect.DeepEqual(before.Routes, after.Routes) {
		t.Fatal("offline import did not retain the acknowledged routing contract", err)
	}
	nodes, err := CatalogInventory(t.Context(), paths)
	if err != nil || len(nodes) != 2 || updates.values[source.ID].Nodes != 1 || updates.values[source.ID].State != "success" {
		t.Fatalf("offline catalog and LuCI status differ: %d, %v", len(nodes), err)
	}
	for _, name := range []string{"daemon.pid", "reload.sock", "xray-ready", "dns-handoff.json"} {
		if _, err := os.Stat(filepath.Join(paths.RunRoot, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("offline import created %s: %v", name, err)
		}
	}
	config.Enabled = true
	boot, _, _, err := graphStartup(t.Context(), service.Store, config, false)
	if err != nil {
		t.Fatal("enabled startup rejected the offline catalog", err)
	}
	boot.Close()
	config.Enabled = false
	feed = "malformed subscription"
	if err := importOffline(t.Context(), config, paths, source.ID, updates, fetch, verify); err == nil {
		t.Fatal("invalid offline import accepted")
	}
	current, err := service.Store.CaptureStateHead()
	if err != nil || current.Token() != head.Token() {
		t.Fatal("invalid offline import replaced last good graph", err)
	}
}

func TestGraphResolverApplyPreservesGraphAndRejectsFailedPreparation(t *testing.T) {
	vpn := settings.SystemVPN{ID: "vpn-local", Name: "WireGuard", Network: "wg_corp", DNS: []string{}}
	_, service, config, original, before := storedGraphForApply(t, vpn)
	ctx := t.Context()
	var persisted settings.Config
	if err := json.Unmarshal(before.Applied, &persisted); err != nil || len(persisted.SystemVPNs) != 1 || persisted.SystemVPNs[0].DNS != nil {
		t.Fatalf("fixture did not omit empty VPN DNS from JSON: %+v, %v", persisted.SystemVPNs, err)
	}
	config.SystemVPNs = []settings.SystemVPN{vpn}
	boot, _, _, err := graphStartup(ctx, service.Store, config, false)
	if err != nil {
		t.Fatal("startup could not reuse the stored VPN configuration", err)
	}
	boot.Close()
	supervisor := newSupervisedCore(&runningCore{lifetime: ctx})
	requested := config
	requested.DNSProxyURL = "https://next.example.test/dns-query"
	reject := errors.New("resolver preparation failed")
	_, err = supervisor.applyGraphResolvers(ctx, service, requested, func(context.Context, string, string) (func() error, error) {
		return nil, reject
	})
	if !errors.Is(err, reject) {
		t.Fatal(err)
	}
	current, err := service.Store.CaptureStateHead()
	if err != nil || current.Token() != original.Token() {
		t.Fatal("failed preparation published a graph", err)
	}
	applied := false
	committed, err := supervisor.applyGraphResolvers(ctx, service, requested, func(_ context.Context, proxy, wan string) (func() error, error) {
		if proxy != requested.DNSProxyURL || wan != requested.DNSDirectURL {
			t.Fatal("incorrect resolver endpoints passed to listener")
		}
		return func() error {
			head, err := service.Store.CaptureStateHead()
			if err != nil || head.Token() == original.Token() {
				t.Fatal("listener acknowledged before graph publication", err)
			}
			applied = true
			return nil
		}, nil
	})
	if err != nil || !applied || committed.StateID() == original.StateID() {
		t.Fatal("resolver update was not committed", err)
	}
	state, _, _, err := graphStartup(ctx, service.Store, requested, false)
	if err != nil {
		t.Fatal("updated resolver did not survive startup", err)
	}
	defer state.Close()
	after, err := state.Manifest()
	if err != nil || before.Connections != after.Connections || !reflect.DeepEqual(before.Routes, after.Routes) ||
		!reflect.DeepEqual(before.PoolChoices, after.PoolChoices) || !reflect.DeepEqual(before.Capture, after.Capture) {
		t.Fatal("resolver changed route bindings or permissions", err)
	}
}

func TestGraphRoutingSettingsRejectsRealSystemVPNChanges(t *testing.T) {
	before := settings.Config{SystemVPNs: []settings.SystemVPN{
		{ID: "vpn-local", Name: "WireGuard", Network: "wg_corp", DNS: []string{"10.0.0.53", "10.0.0.54"}},
	}}
	for _, edit := range []func(*settings.SystemVPN){
		func(v *settings.SystemVPN) { v.ID = "vpn-other" },
		func(v *settings.SystemVPN) { v.Name = "Other VPN" },
		func(v *settings.SystemVPN) { v.Network = "wg_other" },
		func(v *settings.SystemVPN) { v.DNS = []string{"10.0.0.54", "10.0.0.53"} },
		func(v *settings.SystemVPN) { v.DNS = nil },
	} {
		after := before
		after.SystemVPNs = slices.Clone(before.SystemVPNs)
		edit(&after.SystemVPNs[0])
		if graphRoutingSettingsEqual(before, after) {
			t.Fatalf("accepted a real VPN change: %+v", after.SystemVPNs)
		}
	}
}

func TestGraphStartupAuthorizesSourceChangesWithPendingCatalog(t *testing.T) {
	for _, removeOld := range []bool{false, true} {
		name := "add"
		if removeOld {
			name = "replace"
		}
		t.Run(name, func(t *testing.T) {
			paths, service, config, original, _ := storedGraphForApply(t)
			if removeOld {
				config.Subscriptions = nil
			}
			config.Subscriptions = append(config.Subscriptions, settings.Subscription{
				ID: "pending", Kind: "url", URL: "https://pending.example.test/feed",
			})
			candidate, requested, _, publication, err := prepareGraphStartup(t.Context(), service.Store, config, paths)
			if err != nil {
				t.Fatal(err)
			}
			defer candidate.Close()
			defer publication.Close()
			current, err := service.Store.CaptureStateHead()
			if err != nil || current.Token() != original.Token() {
				t.Fatal("preparation replaced live routing before acknowledgement", err)
			}
			nodes, err := candidate.SelectionNodes(graphSourceIDs(requested))
			if err != nil || len(nodes) != len(config.Subscriptions)-1 {
				t.Fatalf("retained catalog does not match the authorized source set: %d, %v", len(nodes), err)
			}
			if _, err := publication.Publish(t.Context()); err != nil {
				t.Fatal(err)
			}
			started, _, _, err := graphStartup(t.Context(), service.Store, requested, false)
			if err != nil {
				t.Fatal(err)
			}
			started.Close()
		})
	}
}
