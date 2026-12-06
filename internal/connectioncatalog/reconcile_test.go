package connectioncatalog

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func logicalFor(t *testing.T, b Bindings, physical string) string {
	t.Helper()
	for logical, id := range b {
		if id == physical {
			return logical
		}
	}
	t.Fatal("missing binding")
	return ""
}

func initialBindings(t *testing.T, s *Snapshot) Bindings {
	t.Helper()
	b, delta, err := Reconcile(t.Context(), nil, s, nil)
	if err != nil || len(b) != len(s.targets) || len(delta.Added) != len(s.targets) {
		t.Fatal(b, delta, err)
	}
	return b
}

func TestReconcileKeepsLogicalIDsAcrossAliasRenameAndReorder(t *testing.T) {
	d := fixture()
	_, old := openFixture(t, d)
	bindings := initialBindings(t, old)
	d.Targets[1].Graph.ID = "renamed"
	d.Targets[1].Label = "New label"
	d.Targets[2].Graph.Transit = "renamed"
	d.Targets[3].Graph.Members[0] = "renamed"
	d.Targets[0], d.Targets[3] = d.Targets[3], d.Targets[0]
	_, next := openFixture(t, d)
	got, delta, err := Reconcile(t.Context(), old, next, bindings)
	if err != nil || len(delta.Added) != 0 || len(delta.Removed) != 0 || len(delta.Changed) != 0 || len(delta.MetadataChanged) != 1 {
		t.Fatal(delta, err)
	}
	if logicalFor(t, got, "renamed") != logicalFor(t, bindings, "a") {
		t.Fatal("provider alias became the selected identity")
	}
}

func TestReconcileCredentialRotationKeepsSelectionButVersionsDescendants(t *testing.T) {
	d := fixture()
	_, old := openFixture(t, d)
	bindings := initialBindings(t, old)
	d.Bases[0].ID = "new-base-revision"
	d.Bases[0].Definition = json.RawMessage(`{"protocol":"vless","settings":{"secret":"rotated"}}`)
	for i := range d.Targets {
		if d.Targets[i].Base != "" {
			d.Targets[i].Base = "new-base-revision"
		}
	}
	_, next := openFixture(t, d)
	got, delta, err := Reconcile(t.Context(), old, next, bindings)
	if err != nil || len(delta.Added) != 0 || len(delta.Removed) != 0 || len(delta.Changed) != 3 {
		t.Fatal(delta, err)
	}
	for _, id := range []string{"a", "b", "pool", "wan"} {
		if logicalFor(t, got, id) != logicalFor(t, bindings, id) {
			t.Fatal("credential change lost logical selection", id)
		}
	}
}

func TestReconcileDoesNotGuessWhenDuplicatesAppearOrDisappear(t *testing.T) {
	d := fixture()
	_, old := openFixture(t, d)
	bindings := initialBindings(t, old)
	duplicate := d.Targets[1]
	duplicate.Graph.ID = "duplicate"
	d.Targets = append(d.Targets, duplicate)
	_, next := openFixture(t, d)
	got, delta, err := Reconcile(t.Context(), old, next, bindings)
	if err != nil || len(delta.Added) != 2 || len(delta.Removed) != 1 || delta.Removed[0] != logicalFor(t, bindings, "a") {
		t.Fatal(delta, err)
	}
	if logicalFor(t, got, "a") == logicalFor(t, bindings, "a") || logicalFor(t, got, "duplicate") == logicalFor(t, bindings, "a") {
		t.Fatal("ambiguous endpoint retained a guessed account")
	}
	_, single := openFixture(t, fixture())
	_, delta, err = Reconcile(t.Context(), next, single, got)
	if err != nil || len(delta.Added) != 1 || len(delta.Removed) != 2 {
		t.Fatal("consumed duplicates became unique", delta, err)
	}
}

func TestReplaceSourceRetainsLocationWhenIdenticalBridgesCollapse(t *testing.T) {
	const location = "0123456789abcdef01234567"
	d := fixture()
	bridge := d.Targets[1]
	bridge.Node = &NodeClassification{Protocol: "vless", SelectionIdentity: location}
	duplicate := bridge
	duplicate.Graph.ID = "duplicate"
	d.Targets = []Target{bridge, duplicate}
	store, old := openFixture(t, d)
	before := initialBindings(t, old)

	bridge.Graph.ID = "shared"
	bridge.Node = &NodeClassification{Protocol: "vless", SelectionIdentity: "fedcba9876543210fedcba98"}
	d.Targets = []Target{bridge}
	ref, err := store.ReplaceSource(t.Context(), old, bridge.Source, d)
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	bindings, delta, err := Reconcile(t.Context(), old, next, before)
	if err != nil || len(delta.Added) != 0 || len(delta.Removed) != 1 {
		t.Fatal(delta, err)
	}
	nodes, err := next.SelectionNodes(bindings, []string{bridge.Source})
	if err != nil || len(nodes) != 1 || nodes[0].SelectionIdentity != location || nodes[0].ID != logicalFor(t, before, "a") {
		t.Fatal("equivalent bridge migration lost its original selection", err)
	}
}

func TestReconcileRejectsForeignMatchesAndIncompleteAliasManifests(t *testing.T) {
	d := fixture()
	_, old := openFixture(t, d)
	bindings := initialBindings(t, old)
	d.Bases[0].Source = "foreign"
	for i := range d.Targets {
		d.Targets[i].Source = "foreign"
	}
	_, next := openFixture(t, d)
	_, delta, err := Reconcile(t.Context(), old, next, bindings)
	if err != nil || len(delta.Added) != len(next.targets) || len(delta.Removed) != len(old.targets) {
		t.Fatal(delta, err)
	}
	bad := Bindings{}
	for k, v := range bindings {
		bad[k] = v
		break
	}
	if _, _, err := Reconcile(t.Context(), old, next, bad); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Reconcile(ctx, old, next, bindings); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Reconcile(t.Context(), old, next, bindings); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
