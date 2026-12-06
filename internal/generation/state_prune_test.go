package generation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

func validatePruneState(_ context.Context, m StateManifest, _ StateGraph) error {
	if len(m.Routes) != 1 || m.Routes[0] != (StateRoute{Policy: "all", Target: "wan", Outage: "wan"}) {
		return ErrInvalidState
	}
	return nil
}

type pruneStateFixture struct {
	state       subscriptioncatalog.Ref
	connections subscriptioncatalog.Ref
}

func stagePruneFixture(t *testing.T, store Store, name, lastGood string, publish bool) pruneStateFixture {
	t.Helper()
	ctx := t.Context()
	connections := connectioncatalog.Store{
		Root: store.ConnectionsRoot(),
		Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
			return connectiongraph.Transport{}, ErrInvalidState
		},
	}
	ref, err := connections.Build(ctx, connectioncatalog.Draft{Targets: []connectioncatalog.Target{{
		Source: connectioncatalog.LocalSource, Label: name,
		Graph: connectiongraph.Target{ID: "owned-wan", Kind: connectiongraph.WAN, TCP: true, UDP: true},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	head, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.PrepareState(ctx, StateManifest{
		Schema: StateSchema, Connections: ref,
		Applied: json.RawMessage(`{}`), Resolved: json.RawMessage(`{}`), Capture: json.RawMessage(`{}`),
		Authorization: json.RawMessage(`{}`), Assets: json.RawMessage(`{}`),
		Bindings: connectioncatalog.Bindings{"wan": "owned-wan"},
		Routes:   []StateRoute{{Policy: "all", Target: "wan", Outage: "wan"}},
		Previous: head.StateID(), LastGood: lastGood,
	}, validatePruneState)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if publish {
		publication, err := store.NewStatePublication(head, state)
		if err != nil {
			t.Fatal(err)
		}
		defer publication.Close()
		if _, err := publication.Publish(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return pruneStateFixture{state: state.Ref(), connections: ref}
}

func TestPruneStateRetainsExactRollbackAndLeasedGraphs(t *testing.T) {
	ctx := t.Context()
	store := Store{Root: t.TempDir()}
	lastGood := stagePruneFixture(t, store, "last good", "", true)
	obsolete := stagePruneFixture(t, store, "obsolete ancestor", "", true)
	previous := stagePruneFixture(t, store, "previous", "", true)
	current := stagePruneFixture(t, store, "current", lastGood.state.Generation, true)
	leased := stagePruneFixture(t, store, "leased old view", "", false)
	// A state-only lease protects the reader without pinning its connections.
	reader, err := subscriptioncatalog.Open(store.StateRoot(), leased.state)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	other := filepath.Join(store.ConnectionsRoot(), ".unrelated")
	if err := os.WriteFile(other, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	headsEqual := func(want StateHead) {
		t.Helper()
		got, err := store.CaptureStateHead()
		if err != nil || got.Token() != want.Token() || got.StateID() != current.state.Generation {
			t.Fatal("pruning mutated the published pointer", err)
		}
	}
	entry := func(p pruneStateFixture, present bool) {
		t.Helper()
		for _, path := range []string{
			filepath.Join(store.StateRoot(), p.state.Generation),
			filepath.Join(store.ConnectionsRoot(), p.connections.Generation),
		} {
			_, err := os.Lstat(path)
			if present && err != nil || !present && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected prune result for %s: kept=%t, stat=%v", path, present, err)
			}
		}
	}
	before, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PruneState(ctx, validatePruneState); err != nil {
		t.Fatal(err)
	}
	headsEqual(before)
	for _, retained := range []pruneStateFixture{current, previous, lastGood, leased} {
		entry(retained, true)
	}
	entry(obsolete, false)
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneState(ctx, validatePruneState); err != nil {
		t.Fatal(err)
	}
	headsEqual(before)
	entry(leased, false)
	if body, err := os.ReadFile(other); err != nil || string(body) != "keep" {
		t.Fatal("unrelated file changed", err)
	}
}

func TestPruneStateReclaimsFailedFirstEnrollment(t *testing.T) {
	ctx := t.Context()
	store := Store{Root: t.TempDir()}
	if err := store.PruneState(ctx, validatePruneState); err != nil {
		t.Fatal("pruning an empty store", err)
	}
	fixture := stagePruneFixture(t, store, "unconfirmed", "", false)
	state, err := store.OpenState(ctx, fixture.state, validatePruneState)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if err := store.PruneState(ctx, validatePruneState); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneState(ctx, validatePruneState); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(store.StateRoot(), fixture.state.Generation), filepath.Join(store.ConnectionsRoot(), fixture.connections.Generation)} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unconfirmed generation %s was retained: %v", path, err)
		}
	}
}

func TestPruneStateKeepsConnectionsWhenRollbackCannotBeVerified(t *testing.T) {
	ctx := t.Context()
	store := Store{Root: t.TempDir()}
	orphan := stagePruneFixture(t, store, "no published state", "", false)
	if err := subscriptioncatalog.RemoveGeneration(ctx, store.StateRoot(), orphan.state); err != nil {
		t.Fatal(err)
	}
	stagePruneFixture(t, store, "current", strings.Repeat("a", 64), true)
	if err := store.PruneState(ctx, validatePruneState); err == nil {
		t.Fatal("missing rollback generation was accepted")
	}
	if ref, err := subscriptioncatalog.Inspect(store.ConnectionsRoot(), orphan.connections.Generation); err != nil || ref != orphan.connections {
		t.Fatal("connection definitions changed despite uncertain rollback references", err)
	}
}
