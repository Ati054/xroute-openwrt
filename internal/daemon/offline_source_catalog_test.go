package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/settings"
)

func TestColdSourceCatalogIsolatedFromRoutingUntilStartup(t *testing.T) {
	ctx := t.Context()
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}
	config := captureInputFixture()
	config.Enabled = false
	config.Policies[0].SelectionOrder = []string{"all:*"}
	config.Subscriptions = []settings.Subscription{{ID: "first", Kind: "manual"}, {ID: "chain", Kind: "manual"}}
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	bridge := `{"protocol":"socks","tag":"bridge","settings":{"address":"bridge.example.test","port":1080}}`
	proxy := `{"protocol":"socks","tag":"proxy","settings":{"address":"exit.example.test","port":2080},"streamSettings":{"sockopt":{"dialerProxy":"bridge"}}}`
	chain := `{"outbounds":[` + bridge + "," + proxy + `]}`
	feed := map[string]string{"first": "socks5://192.0.2.1:1080#First", "chain": chain}
	verify := func(context.Context, settings.Subscription) error { return nil }
	importSource := func(id string) error {
		return importOffline(ctx, config, paths, id, updates, func(_ context.Context, s settings.Subscription) ([]byte, error) { return []byte(feed[s.ID]), nil }, verify)
	}
	if err := importSource("first"); err != nil {
		t.Fatal(err)
	}
	historical, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	_, flat, err := store.CurrentMetadata()
	if err != nil || len(flat) != 1 {
		t.Fatal("missing initial flat source", err)
	}
	if err := importSource("chain"); err != nil {
		t.Fatal(err)
	}
	nodes, err := CatalogInventory(ctx, paths)
	if err != nil || len(nodes) != 3 {
		t.Fatalf("cold inventory %d: %v", len(nodes), err)
	}
	transit := 0
	for _, row := range nodes {
		if row.ProviderID == "first" && row.SelectionIdentity != flat[0].SelectionIdentity {
			t.Fatal("changed prior flat location")
		}
		if row.HasTransit {
			transit++
		}
	}
	if transit != 1 || updates.values["chain"].Nodes != 2 {
		t.Fatal("lost the transit or the source receipt")
	}
	identity := func(rows []catalog.Node) map[string]string {
		result := map[string]string{}
		for _, n := range rows {
			result[n.SelectionIdentity] = n.ID
		}
		return result
	}
	stable := identity(nodes)
	feed["chain"] = `{"outbounds":[` + proxy + "," + bridge + `]}`
	if err := importSource("chain"); err != nil {
		t.Fatal(err)
	}
	after, err := CatalogInventory(ctx, paths)
	if err != nil || !reflect.DeepEqual(stable, identity(after)) {
		t.Fatal("reorder changed selected identities", err)
	}
	calls := 0
	verify = func(context.Context, settings.Subscription) error {
		calls++
		if calls == 2 {
			return errSubscriptionSettingsChanged
		}
		return nil
	}
	feed["chain"] = strings.Replace(chain, "exit.example.test", "edited.example.test", 1)
	if err := importSource("chain"); !errors.Is(err, errSubscriptionSettingsChanged) {
		t.Fatalf("lost late settings verification: %v", err)
	}
	head, err := store.CaptureStateHead()
	if err != nil || head.Token() != historical.Token() || head.StateID() != "" {
		t.Fatal("offline import altered network or legacy publication", err)
	}
	restored, err := CatalogInventory(ctx, paths)
	if err != nil || !reflect.DeepEqual(after, restored) {
		t.Fatal("failed refresh changed the catalog", err)
	}
	for _, name := range []string{"xray.json", "daemon.pid", "dnsmasq-handoff.json", "firewall.nft"} {
		if _, err := os.Stat(filepath.Join(paths.RunRoot, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected runtime file", name, err)
		}
	}
	config.Enabled = true
	config.RouteEnabled = false
	state, _, _, pub, err := prepareGraphStartup(ctx, store, config, paths)
	if state != nil || pub != nil || err != nil {
		t.Fatal("router with no routing policy promoted offline catalog", err)
	}
	config.RouteEnabled = true
	config.Subscriptions = config.Subscriptions[1:]
	state, _, resolved, pub, err := prepareGraphStartup(ctx, store, config, paths)
	if err != nil || state == nil || pub == nil || !completeGraphRoutes(resolved) {
		t.Fatal("failed to prepare actual authorized graph", err)
	}
	defer state.Close()
	defer pub.Close()
	promoted, err := state.SelectionNodes([]string{"first", "chain"})
	if err != nil || len(promoted) != 2 {
		t.Fatal("removed source survived promotion", err)
	}
	for _, node := range promoted {
		if node.ProviderID != "chain" || stable[node.SelectionIdentity] != node.ID {
			t.Fatal("promoted different source or target")
		}
	}
	head, err = store.CaptureStateHead()
	if err != nil || head.Token() != historical.Token() {
		t.Fatal("staging committed routing before readiness", err)
	}
	if _, err := pub.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneOfflineCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(store.OfflineConnectionsRoot())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if len(entry.Name()) == 64 {
			t.Fatal("offline generation left after activation")
		}
	}
	committed, err := CatalogInventory(ctx, paths)
	if err != nil || !reflect.DeepEqual(promoted, committed) {
		t.Fatal("active inventory shadowed by stale cold catalog", err)
	}
}

func TestUnmanagedFlatProfilesMatchDuplicateAdmission(t *testing.T) {
	ctx := t.Context()
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "profiles", Kind: "manual"}}}
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	node := `{"protocol":"socks","tag":"p","settings":{"address":"192.0.2.1","port":1080}}`
	direct := `{"protocol":"freedom","tag":"direct"}`
	profile := `{"remarks":"one","outbounds":[` + node + "," + direct + `]}`
	copy := `{"remarks":"one","dns":{},"outbounds":[` + direct + "," + node + `]}`
	distinct := strings.Replace(profile, "192.0.2.1", "192.0.2.2", 1)
	if err := importOffline(ctx, config, paths, "profiles", updates, func(context.Context, settings.Subscription) ([]byte, error) {
		return []byte("[" + profile + "," + copy + "," + distinct + "]"), nil
	}, func(context.Context, settings.Subscription) error { return nil }); err != nil {
		t.Fatal(err)
	}
	nodes, err := CatalogInventory(ctx, paths)
	if err != nil || len(nodes) != 2 || nodes[0].SelectionIdentity == nodes[1].SelectionIdentity || updates.values["profiles"].Nodes != 2 {
		t.Fatal("duplicate profile survived first flat refresh", len(nodes), err)
	}
}

func TestColdSourceCatalogFirstImportWithoutDataDirectory(t *testing.T) {
	ctx := t.Context()
	paths := Paths{RunRoot: t.TempDir(), DataRoot: filepath.Join(t.TempDir(), "not-created")}
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "fresh", Kind: "manual"}}}
	body := []byte(`{"outbounds":[{"tag":"upstream","protocol":"socks","settings":{"address":"192.0.2.1","port":1080}},{"tag":"exit","protocol":"socks","settings":{"address":"192.0.2.2","port":1080},"streamSettings":{"sockopt":{"dialerProxy":"upstream"}}}]}`)
	err := importOffline(ctx, config, paths, "fresh", newSubscriptionUpdates(paths, config.Subscriptions),
		func(context.Context, settings.Subscription) ([]byte, error) { return body, nil },
		func(context.Context, settings.Subscription) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := CatalogInventory(ctx, paths)
	if err != nil || len(nodes) != 2 || nodes[0].HasTransit == nodes[1].HasTransit {
		t.Fatal("first graph import did not publish the complete path", err)
	}
}
