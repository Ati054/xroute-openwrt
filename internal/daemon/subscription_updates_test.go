package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/settings"
)

func TestSubscriptionResultsFollowPublishedSource(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir(), DataRoot: t.TempDir()}
	sources := []settings.Subscription{{ID: "one"}, {ID: "two"}}
	u := newSubscriptionUpdates(paths, sources)
	before := []catalog.Node{{ID: "a", ProviderID: "one"}, {ID: "foreign", ProviderID: "two"}}
	after := []catalog.Node{{ID: "b", ProviderID: "one"}, {ID: "c", ProviderID: "one"}, {ID: "foreign", ProviderID: "two"}}
	attempt := u.begin("one", before, "")
	if s := SubscriptionUpdates(paths, before)["one"]; s.State != "loading" || s.Nodes != 1 || s.Attempt != attempt {
		t.Fatal(s)
	}
	u.finish("one", attempt, before, after, nil)
	success := SubscriptionUpdates(paths, after)["one"]
	if success.State != "success" || success.Nodes != 2 || success.Added != 2 || success.Removed != 1 || success.UpdatedAt.IsZero() {
		t.Fatal(success)
	}
	attempt = u.begin("one", after, "")
	u.finish("one", attempt, after, after, errors.New("no reachable node in batch"))
	failed := SubscriptionUpdates(paths, after)["one"]
	if failed.State != "error" || failed.Error != "unreachable" || failed.Nodes != 2 || !failed.UpdatedAt.Equal(success.UpdatedAt) {
		t.Fatal(failed)
	}
	if SubscriptionUpdates(paths, after)["two"].Nodes != 1 {
		t.Fatal("foreign source count changed")
	}
	if entries, _ := os.ReadDir(paths.DataRoot); len(entries) != 0 {
		t.Fatal("status wrote to persistent storage")
	}
}

func TestSubscriptionStatusRestartAndDeletion(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir()}
	u := newSubscriptionUpdates(paths, []settings.Subscription{{ID: "one"}, {ID: "removed"}})
	u.begin("one", nil, "")
	restored := newSubscriptionUpdates(paths, []settings.Subscription{{ID: "one"}})
	if restored.values["one"].Error != "interrupted" || len(restored.values) != 1 {
		t.Fatal(restored.values)
	}
	body, _ := os.ReadFile(filepath.Join(paths.RunRoot, "subscription-status.json"))
	if len(body) > 1024 {
		t.Fatal("unbounded result record")
	}
	// Catalog counts remain available even when volatile metadata is lost on reboot.
	os.Remove(filepath.Join(paths.RunRoot, "subscription-status.json"))
	if SubscriptionUpdates(paths, []catalog.Node{{ID: "a", ProviderID: "one"}})["one"].Nodes != 1 {
		t.Fatal("lost catalog count")
	}
}

func TestSubscriptionDeltaDoesNotFollowAnEqualCountReplacement(t *testing.T) {
	paths := Paths{RunRoot: t.TempDir()}
	u := newSubscriptionUpdates(paths, []settings.Subscription{{ID: "manual"}})
	before := []catalog.Node{{ID: "first", ProviderID: "manual"}}
	after := []catalog.Node{{ID: "restored", ProviderID: "manual"}}
	u.finish("manual", "attempt", nil, before, nil)
	if current := SubscriptionUpdates(paths, before)["manual"]; current.Nodes != 1 || current.Added != 1 {
		t.Fatal(current)
	}
	publishCatalogSummary(paths.RunRoot, after)
	if restored := SubscriptionUpdates(paths, after)["manual"]; restored.Nodes != 1 || restored.Added != 0 || restored.Removed != 0 {
		t.Fatal(restored)
	}
}

func TestRequestedSubscriptionResultSurvivesAutomaticRefresh(t *testing.T) {
	const ticket = "0123456789abcdef0123456789abcdef"
	paths := Paths{RunRoot: t.TempDir()}
	sources := []settings.Subscription{{ID: "one"}}
	updates := newSubscriptionUpdates(paths, sources)
	old := updates.begin("one", nil, "")
	updates.finish("one", old, nil, nil, errSubscriptionSettingsChanged)
	if state := updates.values["one"]; state.State == "error" || len(state.Requests) != 0 {
		t.Fatalf("an old automatic refresh appeared as a failed request: %+v", state)
	}
	updates.begin("one", nil, ticket)
	updates.finish("one", ticket, nil, nil, nil)
	auto := updates.begin("one", nil, "")
	updates.finish("one", auto, nil, nil, errors.New("subscription HTTPS request failed"))
	result := readSubscriptionUpdates(paths)["one"]
	if result.Error != "network" || len(result.Requests) != 1 ||
		result.Requests[0] != (SubscriptionAttempt{ID: ticket, State: "success"}) {
		t.Fatalf("automatic refresh replaced the requested result: %+v", result)
	}
}

func TestCatalogSummaryTracksActualGenerationWithoutCredentials(t *testing.T) {
	root := t.TempDir()
	paths := Paths{RunRoot: root}
	u := newSubscriptionUpdates(paths, []settings.Subscription{{ID: "one"}, {ID: "two"}})
	before := []catalog.Node{{ID: "a", ProviderID: "one", Credentials: map[string]string{"password": "secret"}}}
	after := []catalog.Node{{ID: "b", ProviderID: "two"}}
	check := func(total int, counts map[string]int) {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(root, "catalog-summary.json"))
		if err != nil {
			t.Fatal(err)
		}
		var summary struct {
			Nodes     int               `json:"nodes"`
			Counts    map[string]int    `json:"counts"`
			Revisions map[string]string `json:"revisions"`
		}
		if err := json.Unmarshal(body, &summary); err != nil {
			t.Fatal(err)
		}
		if summary.Nodes != total || len(summary.Counts) != len(counts) || len(summary.Revisions) != len(counts) {
			t.Fatal(summary)
		}
		for id, count := range counts {
			if summary.Counts[id] != count || len(summary.Revisions[id]) != 32 {
				t.Fatal(summary)
			}
		}
		var fields map[string]any
		json.Unmarshal(body, &fields)
		if len(fields) != 3 || strings.Contains(string(body), "secret") {
			t.Fatal("summary exposed catalog internals", fields)
		}
	}
	publishCatalogSummary(root, before)
	check(1, map[string]int{"one": 1})
	u.finish("one", "attempt", before, before, errors.New("network"))
	check(1, map[string]int{"one": 1})
	u.finish("one", "attempt", before, after, nil)
	check(1, map[string]int{"two": 1})
	publishCatalogSummary(root, nil)
	check(0, map[string]int{})
}

func TestLocationInventoryPublishesOnlyTheCurrentPublicCatalog(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "location-inventory-v2.json")
	nodes := []catalog.Node{{ID: "first", ProviderID: "feed", Label: "Visible node", SelectionIdentity: "identity-one",
		Credentials: map[string]string{"password": "private-token"}}}
	publishCatalogSummary(root, nodes)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Nodes []struct{ Label, Value string }
	}
	if err := json.Unmarshal(body, &inventory); err != nil || len(inventory.Nodes) != 1 ||
		inventory.Nodes[0].Label != "Visible node" || inventory.Nodes[0].Value != "location:identity-one" ||
		strings.Contains(string(body), "private-token") {
		t.Fatal("invalid public picker inventory", err)
	}
	publishCatalogSummary(root, make([]catalog.Node, 4097))
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the previous cache survived a larger catalog", err)
	}
}
