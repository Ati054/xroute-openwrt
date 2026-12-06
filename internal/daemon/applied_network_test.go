package daemon

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/geoipasset"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestAppliedNetworkPreservesOrderedRoutingWithoutSubscriptionSecrets(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	config := captureInputFixture()
	config.Subscriptions[0].URL = "https://source.invalid/subscription-secret"
	config.SubscriptionURL = "https://source.invalid/legacy-secret"
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "wan", Action: "direct", Domains: []string{"domain:example.com"}},
		{ID: "strict", Action: "proxy", Domains: []string{"domain:private.test"}, ProxyOutageAction: "block"},
	}
	if err := saveAppliedNetwork(paths, config); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(captureRecoveryPath(paths))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("subscription-secret")) || bytes.Contains(body, []byte("legacy-secret")) {
		t.Fatal("subscription URL saved in network recovery")
	}
	restored, err := readAppliedNetwork(paths)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.Base, config.Base) || len(restored.Subscriptions) != len(config.Subscriptions) || restored.Subscriptions[0].ID != config.Subscriptions[0].ID {
		t.Fatal("last applied routing or durable catalog source identity lost")
	}
	if sourceRefreshDue(restored.Subscriptions[0], time.Now(), time.Time{}, true) {
		t.Fatal("recovery can download a subscription")
	}
	if config.Subscriptions[0].URL != "https://source.invalid/subscription-secret" {
		t.Fatal("saving recovery modified the live configuration")
	}
	info, _ := os.Stat(captureRecoveryPath(paths))
	if info.Mode().Perm() != 0600 {
		t.Fatal("recovery file is not private")
	}
}

func TestAppliedNetworkCannotMixCaptureGenerations(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	old := captureInputFixture()
	if err := saveAppliedNetwork(paths, old); err != nil {
		t.Fatal(err)
	}
	next := old
	next.Capture.DirectIPs = []string{"198.51.100.1/32"}
	if err := saveCaptureRecovery(paths, next); err != nil {
		t.Fatal(err)
	}
	if _, err := readAppliedNetwork(paths); err == nil {
		t.Fatal("half-written recovery reused a different routing generation")
	}
	if err := saveAppliedNetwork(paths, next); err != nil {
		t.Fatal(err)
	}
	if _, err := readAppliedNetwork(paths); err != nil {
		t.Fatal(err)
	}
}

func TestGraphResumeNetworkUsesDurableGraphAfterInterruptedPromotion(t *testing.T) {
	ctx := t.Context()
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	config := captureInputFixture()
	if err := saveAppliedNetwork(paths, config); err != nil {
		t.Fatal(err)
	}
	recovered, err := readResumeNetwork(ctx, paths)
	if err != nil || !reflect.DeepEqual(recovered.Base, config.Base) {
		t.Fatal("legacy recovery could not restore its acknowledged configuration", err)
	}
	config.SubscriptionURL = "https://source.invalid/legacy"
	config.Subscriptions[0].URL = "https://source.invalid/scheduled"
	config.Subscriptions[0].UpdateMode = "daily"
	config.Subscriptions = append(config.Subscriptions, settings.Subscription{
		ID: "manual", Kind: "manual", InputRef: "ed135010c3a771b3c0ab716012fee87061890162f15be6a45beb0874aab4b0c5", UpdateMode: "manual",
	})

	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}
	connections := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: xray.AdmitOwnOutbound}
	ref, err := connections.Build(ctx, connectioncatalog.Draft{Targets: []connectioncatalog.Target{{
		Source: connectioncatalog.LocalSource,
		Graph:  connectiongraph.Target{ID: "local-block", Kind: connectiongraph.Block},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	key := xray.GraphRouteKey{Policy: config.Base.DefaultPolicy}
	layout, routes, err := graphRouteLayout(config.Base, map[xray.GraphRouteKey]string{key: "selected"})
	if err != nil {
		t.Fatal(err)
	}
	config.Base.GraphRoutes = layout
	manifest, err := graphNetworkManifest(config, config.Base, routes, nil, json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	manifest.Connections = ref
	manifest.Bindings = connectioncatalog.Bindings{"selected": "local-block"}
	state, err := store.PrepareState(ctx, manifest, validateGraphNetworkState)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	head, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	publication, err := store.NewStatePublication(head, state)
	if err != nil {
		t.Fatal(err)
	}
	defer publication.Close()
	if _, err := publication.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	// A crash before the separate recovery file is rewritten must recover
	// the graph and its configuration from the same durable pointer.
	old, err := readAppliedNetwork(paths)
	if err != nil || len(old.Base.GraphRoutes) != 0 {
		t.Fatal("fixture did not retain stale legacy recovery metadata", err)
	}
	recovered, err = readResumeNetwork(ctx, paths)
	if err != nil || !reflect.DeepEqual(recovered.Base, config.Base) || recovered.SubscriptionURL != "" || len(recovered.Subscriptions) != 2 {
		t.Fatal("recovery mixed the graph with a different configuration", err)
	}
	for i, source := range recovered.Subscriptions {
		if source.ID != config.Subscriptions[i].ID || source.UpdateMode != "manual" || source.URL != "" || source.InputRef != "" ||
			sourceRefreshDue(source, time.Now(), time.Time{}, true) {
			t.Fatal("graph recovery lost source identity or still allowed an update")
		}
	}
	boot, _, _, err := graphStartup(ctx, store, recovered, true)
	if err != nil || boot == nil {
		t.Fatal("normal recovery rejected the recovered graph", err)
	}
	boot.Close()

	if err := os.WriteFile(filepath.Join(paths.DataRoot, "CURRENT-STATE"), []byte("invalid state"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readResumeNetwork(ctx, paths); err == nil {
		t.Fatal("corrupt graph allowed recovery from the legacy shadow")
	}
}

func TestAppliedNetworkRejectsDifferentRoutingWithinSameCaptureScope(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	config := captureInputFixture()
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "strict", Action: "proxy", ProxyOutageAction: "block", Domains: []string{"full:strict.test"}},
		{ID: "ordinary", Action: "direct", Domains: []string{"ordinary.test"}},
	}
	if err := saveAppliedNetwork(paths, config); err != nil {
		t.Fatal(err)
	}
	state, err := readNetworkRecovery(paths)
	if err != nil {
		t.Fatal(err)
	}
	// A different ordered match resolves successfully, with the same
	// effective kernel scope. It still invalidates the saved application.
	state.Resolved.Policies[0].Rules[0].Domains = []string{"full:unrelated.test"}
	if err := saveAppliedNetwork(paths, config, *state.Resolved); err == nil {
		t.Fatal("inconsistent resolved routing was accepted for publication")
	}
	if err := writeNetworkRecovery(paths, state); err != nil {
		t.Fatal(err)
	}
	if _, err := readAppliedNetwork(paths); err == nil {
		t.Fatal("inconsistent resolved routing was accepted for recovery")
	}
}

func TestRecoveredCoreKeepsResolvedDomainsWhenRulesetCacheIsLost(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	config := captureInputFixture()
	config.Base.Policies[0].Rules = []xray.RouteRule{{ID: "local-sites", Action: "direct", Country: "ru", UseGeosite: true, ProxyOutageAction: "block"}}
	snapshot := rulesets.Snapshot{Version: rulesets.SnapshotVersion, Countries: map[string]rulesets.CountryRules{"ru": {Geosite: rulesets.Rules{Suffix: []string{"direct.lab"}}}}}
	assets := filepath.Join(paths.DataRoot, "geoip-assets")
	resolved, err := withRulesets(config.Base, config.Policies, snapshot, assets)
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved.Policies[0].Rules[0].CountryDomains) != 1 {
		t.Fatal("fixture did not compile downloaded domains")
	}
	ref := resolved.Policies[0].Rules[0].CountryDomains[0]
	if err := saveAppliedNetwork(paths, config, resolved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesetSnapshotPath(paths), []byte("broken future cache"), 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := readAppliedNetwork(paths)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		base, err := runtimeRoutingBase(recovered, loadRulesetSnapshot(paths), assets, true)
		if err != nil || !reflect.DeepEqual(base, resolved) {
			t.Fatal("core recovery rebuilt the acknowledged rules from a different cache", base, err)
		}
		recovered.Base = base
	}
	name, ok := geoipasset.DomainReferenceName(ref)
	if !ok {
		t.Fatal("domain fixture did not use an immutable asset", ref)
	}
	if err := os.Chtimes(filepath.Join(assets, name), time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := geoipasset.Prune(assets, []string{captureRecoveryPath(paths)}, nil, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := geoipasset.VerifyDomain(assets, ref); err != nil {
		t.Fatal("last working domain asset was pruned", err)
	}
}

func TestRecoveredWhatsAppRoutingAcceptsReviewedPortMatchesOnly(t *testing.T) {
	config := captureInputFixture()
	config.Base.Policies[0].Rules = []xray.RouteRule{{ID: "whatsapp", Action: "direct", ServicePacks: []string{"whatsapp"}}}
	resolved, err := withRulesets(config.Base, config.Policies, rulesets.Snapshot{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rule := &resolved.Policies[0].Rules[0]
	if len(rule.ServicePortMatches) == 0 || !sameRecoveredRoutingIntent(config.Base, resolved) {
		t.Fatalf("current catalog enrichment rejected: %+v", rule.ServicePortMatches)
	}
	rule.ServicePortMatches[0].Ports = "80,443,5222"
	if sameRecoveredRoutingIntent(config.Base, resolved) {
		t.Fatal("accepted an unreviewed expansion of the saved rule")
	}
}

func TestSignedServiceNetworkRecovery(t *testing.T) {
	fixture := os.Getenv("XROUTE_SIGNED_NETWORKS_TEST")
	if fixture == "" {
		t.Skip("XROUTE_SIGNED_NETWORKS_TEST is not set")
	}
	body, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var proof rulesets.ServiceNetworkDocument
	if err := json.Unmarshal(body, &proof); err != nil {
		t.Fatal(err)
	}
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	snapshot := rulesets.Snapshot{Version: rulesets.SnapshotVersion, ServiceNetworks: &proof}
	if err := rulesets.Save(rulesetSnapshotPath(paths), snapshot); err != nil {
		t.Fatal(err)
	}
	config := captureInputFixture()
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "meta", Action: "direct", ServicePacks: []string{"meta"}},
		{ID: "telegram", Action: "proxy", ServicePacks: []string{"telegram"}},
	}
	resolved, err := withRulesets(config.Base, config.Policies, loadRulesetSnapshot(paths))
	if err != nil || len(resolved.Policies[0].Rules[0].ServicePortMatches) == 0 || len(resolved.Policies[0].Rules[1].CIDRs) == 0 {
		t.Fatalf("signed service networks were not compiled: %v", err)
	}
	if err := saveAppliedNetwork(paths, config, resolved); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rulesetSnapshotPath(paths)); err != nil {
		t.Fatal(err)
	}
	recovered, err := readAppliedNetwork(paths)
	if err != nil || !reflect.DeepEqual(recovered.Base, resolved) {
		t.Fatalf("recovery lost the acknowledged signed network catalog: %v", err)
	}
	resolved.Policies[0].Rules[0].ServicePortMatches[0].Ports = "80"
	if sameRecoveredRoutingIntent(config.Base, resolved) {
		t.Fatal("recovery accepted a transport outside the signed proof")
	}
	resolved = recovered.Base
	resolved.ServiceNetworkProof.Signature[0] ^= 1
	if sameRecoveredRoutingIntent(config.Base, resolved) {
		t.Fatal("recovery accepted a tampered proof")
	}
}

func TestDirectServiceNetworkRecovery(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	snapshot := rulesets.Snapshot{Version: rulesets.SnapshotVersion, ServiceNetworkSources: map[string][]string{
		"discord":  {"104.16.0.0/12", "138.128.136.0/21"},
		"telegram": {"2001:b28:f23d::/48", "91.108.56.0/22"},
	}}
	if err := rulesets.Save(rulesetSnapshotPath(paths), snapshot); err != nil {
		t.Fatal(err)
	}
	config := captureInputFixture()
	config.Base.Policies[0].Rules = []xray.RouteRule{
		{ID: "discord", Action: "direct", ServicePacks: []string{"discord"}},
		{ID: "telegram", Action: "proxy", ServicePacks: []string{"telegram"}},
	}
	resolved, err := withRulesets(config.Base, config.Policies, loadRulesetSnapshot(paths))
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAppliedNetwork(paths, config, resolved); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rulesetSnapshotPath(paths)); err != nil {
		t.Fatal(err)
	}
	recovered, err := readAppliedNetwork(paths)
	if err != nil || !reflect.DeepEqual(recovered.Base, resolved) {
		t.Fatalf("recovery lost the applied upstream rules: %v", err)
	}
	if len(resolved.Policies[0].Rules[0].ServicePortMatches) != 2 || len(resolved.Policies[0].Rules[1].CIDRs) != 2 {
		t.Fatal("upstream matches missing from the applied rules")
	}
	resolved.Policies[0].Rules[0].ServicePortMatches[0].Ports = "80"
	if sameRecoveredRoutingIntent(config.Base, resolved) {
		t.Fatal("recovery accepted a route outside the cached upstream data")
	}
}
