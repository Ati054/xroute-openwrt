package generation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

func createTestPublication(t *testing.T, store Store, head StateHead, manifest StateManifest, validate StateValidator) *StatePublication {
	t.Helper()
	manifest.Previous = head.StateID()
	state, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	publication, err := store.NewStatePublication(head, state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := publication.Close(); err != nil {
			t.Error(err)
		}
	})
	return publication
}

func TestStatePublicationRetryKeepsItsOperationIdentity(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	start, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	first := createTestPublication(t, store, start, manifest, validate)
	foreign := createTestPublication(t, store, start, manifest, validate)
	if before, err := first.Confirm(t.Context()); !errors.Is(err, ErrStateConflict) || before.Token() != start.Token() {
		t.Fatal("confirmation activated an unpublished state", err)
	}
	failure := errors.New("injected directory sync failure")
	visible, err := first.publish(t.Context(), func(*os.Root) error { return failure })
	var uncertain *PublicationError
	if !errors.As(err, &uncertain) || !errors.Is(err, failure) || !uncertain.Visible || visible.StateID() != first.ref.Generation {
		t.Fatal("renamed state did not return a visible but uncertain receipt", visible.StateID(), err)
	}
	path := filepath.Join(store.Root, statePointer)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	synced, err := first.Confirm(t.Context())
	if err != nil || synced.Token() != visible.Token() {
		t.Fatal("retry did not confirm its own publication", err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("directory sync retry rewrote flash pointer", err)
	}
	if _, err := foreign.Publish(t.Context()); !errors.Is(err, ErrStateConflict) {
		t.Fatal("different operation adopted an identical candidate", err)
	}
	if _, err := foreign.Confirm(t.Context()); !errors.Is(err, ErrStateConflict) {
		t.Fatal("different operation confirmed an identical candidate", err)
	}

	manifest.PoolChoices["automatic"] = "second"
	next := createTestPublication(t, store, synced, manifest, validate)
	newHead, err := next.Publish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Publish(t.Context()); !errors.Is(err, ErrStateConflict) {
		t.Fatal("old retry overrode a later configuration", err)
	}
	head, state, err := store.CurrentState(t.Context(), validate)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	view, err := state.Manifest()
	if err != nil || head.Token() != newHead.Token() || view.Previous != synced.StateID() || view.PoolChoices["automatic"] != "second" {
		t.Fatal("current state did not pair the latest graph with its settings", err)
	}
}

func TestStatePublicationFencesMigrationAgainstLegacyWriters(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	store.MetadataRoot = t.TempDir()
	old, err := store.Stage([]catalog.Node{indexedTestNode("old")})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(old); err != nil {
		t.Fatal(err)
	}
	start, err := store.CaptureStateHead()
	if err != nil || start.LegacyCatalogID() != old {
		t.Fatal("legacy generation not captured", err)
	}
	stale := createTestPublication(t, store, start, manifest, validate)
	newer, err := store.StageIndexed(t.Context(), []catalog.Node{indexedTestNode("newer")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(newer); err != nil {
		t.Fatal(err)
	}
	if _, err := stale.Publish(t.Context()); !errors.Is(err, ErrStateConflict) {
		t.Fatal("migration consumed stale legacy pointers", err)
	}
	head, err := store.CaptureStateHead()
	if err != nil || head.LegacyCatalogID() != newer {
		t.Fatal("new legacy pointer was lost", err)
	}
	candidate := createTestPublication(t, store, head, manifest, validate)
	lock, err := store.lockLegacyMutation(false)
	if err != nil {
		t.Fatal(err)
	}
	_, busy := candidate.Publish(t.Context())
	lock.Close()
	if !errors.Is(busy, ErrStateBusy) {
		t.Fatal("migration ignored the legacy publication lock", busy)
	}
	if _, err := candidate.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func() error{
		"publish": func() error { return store.Publish(old) },
		"labels":  func() error { return store.PublishMetadata(old, []catalog.Node{indexedTestNode("old")}) },
		"clear":   store.ClearCurrent,
		"prune":   func() error { return store.Prune(2) },
	} {
		if err := mutate(); !errors.Is(err, ErrStateManaged) {
			t.Fatalf("legacy %s touched state-managed storage: %v", name, err)
		}
	}
	if _, _, err := store.CurrentMetadata(); !errors.Is(err, ErrStateManaged) {
		t.Fatal("legacy consumer opened a shadow catalog", err)
	}
	if _, err := store.LoadMetadata(old); err != nil {
		t.Fatal("legacy rollback data was not retained", err)
	}
	if err := os.WriteFile(filepath.Join(store.Root, statePointer), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CurrentState(t.Context(), validate); !errors.Is(err, ErrInvalidState) {
		t.Fatal("corrupt state pointer was interpreted as an absent state", err)
	}
	if _, _, err := store.Current(); !errors.Is(err, ErrStateManaged) {
		t.Fatal("corruption allowed fallback to a legacy catalog", err)
	}
}

func TestStatePublicationHoldsCandidateThroughCancelledRetry(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	head, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	publication := createTestPublication(t, store, head, manifest, validate)
	if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.StateRoot(), publication.ref); !errors.Is(err, subscriptioncatalog.ErrBusy) {
		t.Fatal("publication failed to retain candidate after caller closed its snapshot", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := publication.Publish(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled publication was admitted", err)
	}
	actual, err := store.CaptureStateHead()
	if err != nil || actual.Token() != head.Token() {
		t.Fatal("cancelled writer changed the active pointer", err)
	}
	if err := publication.Close(); err != nil {
		t.Fatal(err)
	}
	if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.StateRoot(), publication.ref); err != nil {
		t.Fatal("closed operation retained an unpublished candidate", err)
	}
}
