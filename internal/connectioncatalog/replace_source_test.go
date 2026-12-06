package connectioncatalog

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

func TestReplaceSourceRetainsOtherSourcesAndRouterPools(t *testing.T) {
	original := fixture()
	foreign := Base{ID: "foreign-base", Source: "other-feed", Definition: json.RawMessage(`{"protocol":"trojan","settings":{"password":"test-only"}}`)}
	original.Bases = append(original.Bases, foreign)
	original.Targets = append(original.Targets,
		Target{Source: foreign.Source, Base: foreign.ID, Graph: connectiongraph.Target{ID: "other-exit", Kind: connectiongraph.Node, TCP: true}},
		Target{Source: LocalSource, Pool: &PoolOptions{Mode: "select", Preferred: "b"}, Graph: connectiongraph.Target{ID: "router-pool", Kind: connectiongraph.Pool, Members: []string{"b", "other-exit"}}},
	)
	store, old := openFixture(t, original)
	incoming := fixture()
	incoming.Bases[0].Definition = json.RawMessage(`{"protocol":"vless","settings":{"secret":"updated-private-value"}}`)
	ref, err := store.ReplaceSource(t.Context(), old, "feed", incoming)
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	p, err := next.Plan(t.Context(), "router-pool")
	if err != nil || len(p.Bases) != 2 || len(p.Targets) != 4 {
		t.Fatalf("dependent router pool lost a member after an unrelated source refresh: %+v, %v", p.Root, err)
	}
	for _, id := range []string{"other-exit", "router-pool", "b"} {
		a, beforeErr := old.Fingerprint(id)
		b, afterErr := next.Fingerprint(id)
		if beforeErr != nil || afterErr != nil || (a == b) != (id == "other-exit") {
			t.Fatalf("wrong path revision for %q: %v / %v", id, beforeErr, afterErr)
		}
	}
	oldPlan, err := old.Plan(t.Context(), "router-pool")
	if err != nil || oldPlan.Fingerprint == p.Fingerprint {
		t.Fatal("previous published view was changed", err)
	}

	// A dangling locally configured reference neither disappears nor
	// silently switches the user to the other pool member.
	missing := fixture()
	missing.Targets = missing.Targets[:2]
	if _, err := store.ReplaceSource(t.Context(), old, "feed", missing); !errors.Is(err, ErrInvalid) {
		t.Fatal("source removal left a dangling router pool", err)
	}
	if _, err := old.Plan(t.Context(), "router-pool"); err != nil {
		t.Fatal("refused update damaged the current graph", err)
	}
}

func TestReplaceSourceRejectsCrossSourceReferencesAndReservedOwner(t *testing.T) {
	store, old := openFixture(t, fixture())
	foreign := Draft{Targets: []Target{{Source: "other", Pool: &PoolOptions{Mode: "select"}, Graph: connectiongraph.Target{ID: "foreign-pool", Kind: connectiongraph.Pool, Members: []string{"b"}}}}}
	if _, err := store.ReplaceSource(t.Context(), old, "other", foreign); !errors.Is(err, ErrInvalid) {
		t.Fatal("import claimed another source's private target", err)
	}
	foreign.Targets[0].Source = LocalSource
	if _, err := store.ReplaceSource(t.Context(), old, LocalSource, foreign); !errors.Is(err, ErrInvalid) {
		t.Fatal("import claimed the router settings namespace", err)
	}
}

func TestReplaceSourceRebindsLocalDependenciesAcrossProviderAliasReuse(t *testing.T) {
	original := fixture()
	original.Targets = append(original.Targets,
		Target{Source: LocalSource, Pool: &PoolOptions{Mode: "select", Preferred: "b"}, Graph: connectiongraph.Target{ID: "local-pool", Kind: connectiongraph.Pool, Members: []string{"b"}}},
	)
	store, previous := openFixture(t, original)
	incoming := fixture()
	incoming.Targets[2].Graph.ID = "renamed"
	incoming.Targets[3].Graph.Members[1] = "renamed"
	incoming.Targets[3].Pool.Preferred = "renamed"
	// The original alias now names a WAN exit. Only the matching relocated
	// proxy may keep the user's route into the locally owned pool.
	incoming.Targets[0].Graph.ID = "b"
	ref, err := store.ReplaceSource(t.Context(), previous, "feed", incoming)
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	plan, err := next.Plan(t.Context(), "local-pool")
	if err != nil {
		t.Fatal(err)
	}
	target := plan.Targets[len(plan.Targets)-1]
	if len(target.Graph.Members) != 1 || target.Graph.Members[0] != "renamed" || target.Pool.Preferred != "renamed" {
		t.Fatal("the local pool adopted an unrelated definition by a reused alias")
	}
	current, err := previous.Plan(t.Context(), "local-pool")
	if err != nil || current.Fingerprint != plan.Fingerprint {
		t.Fatal("alias rename changed the local pool's effective path", err)
	}
	incoming.Targets = incoming.Targets[:2]
	if _, err := store.ReplaceSource(t.Context(), previous, "feed", incoming); !errors.Is(err, ErrInvalid) {
		t.Fatal("reused alias substituted WAN for a deleted proxy", err)
	}
}
