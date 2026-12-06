package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestOfflineImportPreparesCountriesWithoutStartingService(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir(), Binary: filepath.Join(t.TempDir(), "must-not-start")}
	config := settings.Config{Subscriptions: []settings.Subscription{
		{ID: "first", URL: "https://first.example.test/feed", MaxNodes: 10},
		{ID: "other", URL: "https://other.example.test/feed", MaxNodes: 10},
	}}
	feeds := map[string]string{
		"first": "vless://2f1c08fc-3f43-4e95-8f57-f8bded750a1a@ca.example.test:443?security=tls#CA%20Toronto",
		"other": "vless://96f81313-e2c0-4a16-bbb6-9e54d393761b@us.example.test:443?security=tls#US%20Chicago",
	}
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	fetch := func(_ context.Context, source settings.Subscription) ([]byte, error) {
		return []byte(feeds[source.ID]), nil
	}
	verify := func(context.Context, settings.Subscription) error { return nil }
	for _, id := range []string{"first", "other"} {
		if err := importOffline(context.Background(), config, paths, id, updates, fetch, verify); err != nil {
			t.Fatal(err)
		}
	}
	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}
	id, nodes, err := store.Current()
	if err != nil || len(nodes) != 2 {
		t.Fatalf("offline catalog: %d nodes, %v", len(nodes), err)
	}
	inventory := selection.PublicInventory(nodes)
	if len(inventory.Nodes) != 2 {
		t.Fatalf("prepared inventory missing nodes: %+v", inventory)
	}
	for _, source := range config.Subscriptions {
		if state := SubscriptionUpdates(paths, nodes)[source.ID]; state.State != "success" || state.Nodes != 1 {
			t.Fatalf("incorrect offline status: %+v", state)
		}
	}
	for _, path := range []string{"xray.json", "daemon.pid", "reload.sock", "xray-ready", "dnsmasq-handoff.json", "dns-handoff.json"} {
		for _, root := range []string{paths.RunRoot, paths.DataRoot} {
			if _, err := os.Stat(filepath.Join(root, path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("offline import created runtime/network state %s: %v", path, err)
			}
		}
	}
	// A bad subscription or a changed source must preserve both providers.
	for _, changed := range []bool{false, true} {
		if changed {
			feeds["first"] = "vless://2f1c08fc-3f43-4e95-8f57-f8bded750a1a@ca.example.test:443?security=tls#CA%20Toronto"
			verify = func(context.Context, settings.Subscription) error { return errors.New("settings changed") }
		} else {
			feeds["first"] = "invalid subscription"
		}
		if err := importOffline(context.Background(), config, paths, "first", updates, fetch, verify); err == nil {
			t.Fatal("invalid/changed subscription was accepted")
		}
		current, nodes, err := store.Current()
		if err != nil || current != id || len(nodes) != 2 || updates.values["first"].State != "error" {
			t.Fatalf("failed import replaced good catalog: %s %d %v", current, len(nodes), err)
		}
	}
}

func TestOfflineRestoreRebuildsMissingManualNodesWithoutFetchingURLs(t *testing.T) {
	ctx := t.Context()
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "remote", URL: "https://unused.test/feed"}}}
	for _, id := range []string{"one", "two"} {
		ref, err := subscription.PutInput(ctx, filepath.Join(paths.DataRoot, "inputs"), strings.NewReader("socks5://192.0.2.10:1080#"+id))
		if err != nil {
			t.Fatal(err)
		}
		config.Subscriptions = append(config.Subscriptions, settings.Subscription{ID: id, Kind: "manual", InputRef: string(ref), MaxNodes: 10})
	}
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	fetch := func(ctx context.Context, source settings.Subscription) ([]byte, error) {
		if source.Kind != "manual" {
			t.Fatalf("restore fetched an unrelated URL: %q", source.ID)
		}
		body, _, _, err := fetchSourceInput(ctx, source, paths, subscription.NewHTTPClient(0), "")
		return body, err
	}
	if err := importOffline(ctx, config, paths, ManualRefreshSources, updates, fetch,
		func(context.Context, settings.Subscription) error { return nil }); err != nil {
		t.Fatal(err)
	}
	nodes, err := CatalogInventory(ctx, paths)
	if err != nil || len(nodes) != 2 || updates.values["one"].Nodes != 1 || updates.values["two"].Nodes != 1 || updates.values["remote"].State != "" {
		t.Fatalf("restore did not rebuild both manual sources: %v", err)
	}
}

func TestOfflineImportRejectsProxyOnlyAndEnabledService(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "first", MaxNodes: 10, FetchVia: "proxy-only"}}}
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	for _, enabled := range []bool{false, true} {
		config.Enabled = enabled
		err := importOffline(context.Background(), config, paths, "first", updates,
			func(context.Context, settings.Subscription) ([]byte, error) {
				t.Fatal("forbidden fetch")
				return nil, nil
			},
			func(context.Context, settings.Subscription) error { t.Fatal("unexpected validation"); return nil })
		if err == nil {
			t.Fatal("enabled/proxy-only import allowed")
		}
	}
}

func TestCatalogLockPreventsConcurrentDaemonAndOfflineImport(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir()}
	lock, err := acquireCatalog(paths)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := acquireCatalog(paths); err == nil {
		duplicate.Close()
		t.Fatal("concurrent catalog writer allowed")
	}
	lock.Close()
	lock, err = acquireCatalog(paths)
	if err != nil {
		t.Fatal("closed owner retained catalog lock:", err)
	}
	lock.Close()
}

func TestOfflineRefreshWaitsForPreviousCatalogOwner(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir()}
	owner, err := acquireCatalog(paths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	short, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if duplicate, err := waitForCatalog(short, paths); !errors.Is(err, context.DeadlineExceeded) {
		if duplicate != nil {
			duplicate.Close()
		}
		t.Fatalf("wait for active catalog owner returned %v", err)
	}
	released := make(chan error, 1)
	time.AfterFunc(40*time.Millisecond, func() { released <- owner.Close() })
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	lock, err := waitForCatalog(ctx, paths)
	if err != nil {
		t.Fatal("queued refresh did not acquire catalog after cleanup:", err)
	}
	defer lock.Close()
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if duplicate, err := acquireCatalog(paths); !errors.Is(err, errCatalogBusy) {
		if duplicate != nil {
			duplicate.Close()
		}
		t.Fatalf("queued refresh did not retain exclusive catalog ownership: %v", err)
	}
}

func TestFirstOfflineInventoryMatchesGraphCascadeAdmission(t *testing.T) {
	ctx := t.Context()
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "native", Kind: "manual"}}}
	feed := []byte(`{"outbounds":[
		{"tag":"h2-fragment","protocol":"masque","settings":{"address":"192.0.2.10","port":443},
		 "streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"fixture.test","alpn":["h2"]},
		 "masqueSettings":{"user":"fixture","pass":"private-cascade-fixture"},
		 "finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"16-32","delay":"0-2"}}]}}},
		{"tag":"h3-masks","protocol":"masque","settings":{"address":"192.0.2.11","port":443},
		 "streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"fixture.test","alpn":["h3"]},
		 "masqueSettings":{"user":"fixture","pass":"private-cascade-fixture"},
		 "finalmask":{"udp":[{"type":"noise","settings":{"reset":"300-600","noise":[{"rand":"40-90","delay":"0-3"}]}},
		 {"type":"udphop","settings":{"mode":"perConnRemote","remotePorts":"4443,8443"}}]}}},
		{"tag":"wireguard-masks","protocol":"wireguard",
		 "settings":{"secretKey":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","address":["10.0.0.2/32"],
		 "peers":[{"publicKey":"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":"192.0.2.12:51820","allowedIPs":["0.0.0.0/0"]}],"noKernelTun":true},
		 "streamSettings":{"finalmask":{"udp":[{"type":"noise","settings":{"reset":"300-600","noise":[{"rand":"40-90","delay":"0-3"}]}},
		 {"type":"udphop","settings":{"mode":"perConnRemote","remotePorts":"51821,51822"}}]}}}
	]}`)
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	err := importOffline(ctx, config, paths, ManualRefreshSources, updates,
		func(context.Context, settings.Subscription) ([]byte, error) { return feed, nil },
		func(context.Context, settings.Subscription) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := CatalogInventory(ctx, paths)
	if err != nil || len(nodes) != 3 {
		t.Fatalf("expected all three usable direct connections, got %d: %v", len(nodes), err)
	}
	expected := map[string]bool{"h2-fragment": false, "h3-masks": true, "wireguard-masks": true}
	legacy := make([]catalog.Node, len(nodes))
	for index, node := range nodes {
		want, known := expected[node.Label]
		capability, err := xray.AdmitNodeOutbound(ctx, node)
		if !known || !node.CascadeExitChecked || node.CascadeExitUnsupported != want || err != nil || capability.UnresolvedDetour != want {
			t.Fatalf("inconsistent cascade capability for %s: checked=%t flat=%t graph=%t err=%v",
				node.Label, node.CascadeExitChecked, node.CascadeExitUnsupported, capability.UnresolvedDetour, err)
		}
		legacy[index] = node
		legacy[index].CascadeExitChecked, legacy[index].CascadeExitUnsupported = false, false
	}
	check := func(view selection.Inventory) {
		t.Helper()
		if len(view.Nodes) != len(expected) {
			t.Fatalf("expected %d public choices, got %d", len(expected), len(view.Nodes))
		}
		for _, choice := range view.Nodes {
			if want, known := expected[choice.Label]; !known || choice.CascadeExitUnsupported != want {
				t.Errorf("wrong public cascade capability for %s: %t", choice.Label, choice.CascadeExitUnsupported)
			}
		}
	}
	body, err := os.ReadFile(filepath.Join(paths.RunRoot, "location-inventory-v2.json"))
	var first selection.Inventory
	if err != nil || json.Unmarshal(body, &first) != nil || strings.Contains(string(body), "private-cascade-fixture") {
		t.Fatal("cannot read the first public inventory", err)
	}
	check(first)
	fallback, err := PublicLocationInventory(ctx, legacy)
	if err != nil {
		t.Fatal(err)
	}
	check(fallback)
	for _, node := range legacy {
		if node.CascadeExitUnsupported {
			t.Fatal("public projection modified shared catalog metadata")
		}
	}
}
