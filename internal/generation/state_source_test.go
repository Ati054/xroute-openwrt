package generation

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

func TestPrepareRetiredDerivedGraphPreservesSelectedExitAndDropsRetiredPool(t *testing.T) {
	ctx := t.Context()
	store, manifest, validate := stateFixture(t)
	manifest.Nodes = nil
	admit := func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true}, nil
	}
	connections := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: admit}
	active := connectioncatalog.Target{
		Source: connectioncatalog.LocalSource,
		Graph:  connectiongraph.Target{ID: "derived:active", Kind: connectiongraph.Pool, Members: []string{"node"}},
		Pool:   &connectioncatalog.PoolOptions{Mode: "select"},
	}
	retired := active
	retired.Graph.ID = "derived:retired"
	ref, err := connections.Build(ctx, connectioncatalog.Draft{
		Bases: []connectioncatalog.Base{{ID: "node", Source: "feed", Definition: json.RawMessage(`{"protocol":"socks"}`)}},
		Targets: []connectioncatalog.Target{
			{Source: "feed", Base: "node", Graph: connectiongraph.Target{ID: "node", Kind: connectiongraph.Node, TCP: true}},
			active, retired,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest.Connections = ref
	manifest.Bindings = connectioncatalog.Bindings{"active": active.Graph.ID, "retired": retired.Graph.ID, "exit": "node"}
	manifest.PoolChoices = map[string]string{"active": "exit", "retired": "exit"}
	manifest.Routes = []StateRoute{{Policy: "common", Target: "active", Outage: "block"}, {Policy: "device", Target: "retired", Outage: "wan"}}
	previous, err := store.PrepareState(ctx, manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	derived := &connectioncatalog.DerivedTargets{
		Prefix: "derived:",
		Build: func([]connectioncatalog.Target) ([]connectioncatalog.Target, error) {
			return []connectioncatalog.Target{active}, nil
		},
	}
	candidate, err := store.PrepareRetiredDerivedGraph(ctx, previous, map[string]bool{"feed": true}, map[string]bool{retired.Graph.ID: true},
		func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
			t.Fatal("pure state retirement re-admitted an unchanged definition")
			return connectiongraph.Transport{}, ErrInvalidState
		}, derived, func(_ connectioncatalog.Bindings, _ map[string]string) (StateManifest, error) {
			updated := manifest
			updated.Routes = []StateRoute{manifest.Routes[0]}
			return updated, nil
		}, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	reopened, err := store.OpenState(ctx, candidate.Ref(), validate)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next, err := reopened.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Routes) != 1 || next.Routes[0] != manifest.Routes[0] || next.PoolChoices["active"] != "exit" || next.Bindings["retired"] != "" {
		t.Fatalf("unexpected retired graph route or bindings: %+v %+v", next.Routes, next.Bindings)
	}
	pools, err := reopened.Connections().Pools(next.Bindings)
	if err != nil || len(pools) != 1 || pools[0].ID != "active" {
		t.Fatalf("retired pool remains visible to monitor: %+v %v", pools, err)
	}
	if _, err := previous.Connections().Fingerprint(retired.Graph.ID); err != nil {
		t.Fatalf("acknowledged prior graph is unavailable for rollback: %v", err)
	}
}

func TestPrepareDerivedGraphTransfersVerifiedReader(t *testing.T) {
	refused := errors.New("candidate validation refused")
	for _, test := range []struct {
		name   string
		reject error
	}{
		{name: "candidate owns reader"},
		{name: "failed validation releases reader", reject: refused},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			store, manifest, validate := stateFixture(t)
			manifest.Nodes = nil
			previous, err := store.PrepareState(ctx, manifest, validate)
			if err != nil {
				t.Fatal(err)
			}
			defer previous.Close()
			admit := func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
				return connectiongraph.Transport{TCP: true, UDP: true, Endpoint: strings.Repeat("1", 64)}, nil
			}
			const derivedID = "derived:no-exit"
			derived := &connectioncatalog.DerivedTargets{
				Prefix: "derived:",
				Build: func([]connectioncatalog.Target) ([]connectioncatalog.Target, error) {
					return []connectioncatalog.Target{{
						Source: connectioncatalog.LocalSource,
						Graph:  connectiongraph.Target{ID: derivedID, Kind: connectiongraph.Block},
					}}, nil
				},
			}
			var verified *connectioncatalog.Snapshot
			candidate, err := store.PrepareDerivedGraph(ctx, previous, manifest.Applied, nil, nil, admit, derived,
				func(_ context.Context, graph *connectioncatalog.Snapshot, _ connectioncatalog.Bindings, _ map[string]string) error {
					verified = graph
					return nil
				},
				func(ctx context.Context, m StateManifest, graph StateGraph) error {
					if graph != verified || graph == previous.graph {
						t.Error("validation did not receive the newly verified graph")
					}
					if err := validate(ctx, m, graph); err != nil {
						return err
					}
					return test.reject
				})
			if candidate != nil {
				defer candidate.Close()
			}
			if verified == nil || verified.Ref() == manifest.Connections {
				t.Fatal("test did not prepare a distinct graph")
			}
			if test.reject != nil {
				if !errors.Is(err, test.reject) || candidate != nil {
					t.Fatal("rejected candidate was sealed", err)
				}
			} else {
				if err != nil || candidate == nil || candidate.graph != verified {
					t.Fatal("verified graph did not transfer to the candidate", err)
				}
				if _, err := verified.Fingerprint(derivedID); err != nil {
					t.Fatal("candidate returned with an unusable reader", err)
				}
				if err := subscriptioncatalog.RemoveGeneration(ctx, store.ConnectionsRoot(), verified.Ref()); !errors.Is(err, subscriptioncatalog.ErrBusy) {
					t.Fatal("candidate failed to retain the catalog lease", err)
				}
				if err := candidate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := subscriptioncatalog.RemoveGeneration(ctx, store.ConnectionsRoot(), verified.Ref()); err != nil {
				t.Fatal("candidate graph lease was not released", err)
			}
			if _, err := previous.graph.Fingerprint("a"); err != nil {
				t.Fatal("candidate cleanup closed the previous graph", err)
			}
		})
	}
}

func TestPrepareRetiredDerivedGraphSharesCatalogAcrossOwners(t *testing.T) {
	ctx := t.Context()
	store, m, validate := stateFixture(t)
	m.Nodes = nil
	const kept = connectioncatalog.DerivedPolicyPoolPrefix + "common"
	const removed = connectioncatalog.DerivedPolicyPoolPrefix + "device"
	const removedAgain = connectioncatalog.DerivedPolicyPoolPrefix + "other"
	admit := func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true}, nil
	}
	pool := func(id string) connectioncatalog.Target {
		return connectioncatalog.Target{Source: connectioncatalog.LocalSource,
			Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Pool, Members: []string{"node"}},
			Pool:  &connectioncatalog.PoolOptions{Mode: "url-test", Dialect: "xroute"}}
	}
	draft := connectioncatalog.Draft{
		Bases: []connectioncatalog.Base{{ID: "node", Source: "feed", Definition: json.RawMessage(`{"protocol":"socks"}`)}},
		Targets: []connectioncatalog.Target{
			{Source: "feed", Base: "node", Graph: connectiongraph.Target{ID: "node", Kind: connectiongraph.Node, TCP: true}},
			pool(kept), pool(removed), pool(removedAgain),
		},
	}
	catalog := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: admit}
	ref, err := catalog.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	m.Connections = ref
	m.Bindings = connectioncatalog.Bindings{"common": kept, "device": removed, "other": removedAgain, "exit": "node"}
	m.PoolChoices = map[string]string{"common": "exit", "device": "exit", "other": "exit"}
	m.Routes = []StateRoute{{Policy: "common", Target: "common", Outage: "block"},
		{Policy: "device", Target: "device", Outage: "block"}, {Policy: "other", Target: "other", Outage: "block"}}
	previous, err := store.PrepareState(ctx, m, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	reuse := func(previous *StateSnapshot, retired map[string]bool, targets []connectioncatalog.Target, routes []StateRoute) (*StateSnapshot, error) {
		t.Helper()
		return store.PrepareRetiredDerivedGraph(ctx, previous, map[string]bool{"feed": true}, retired,
			func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
				t.Fatal("route-only publication readmitted a verified definition")
				return connectiongraph.Transport{}, ErrInvalidState
			}, &connectioncatalog.DerivedTargets{Prefix: connectioncatalog.DerivedPolicyPoolPrefix, Build: func([]connectioncatalog.Target) ([]connectioncatalog.Target, error) {
				return targets, nil
			}}, func(_ connectioncatalog.Bindings, _ map[string]string) (StateManifest, error) {
				updated := m
				updated.Routes = routes
				return updated, nil
			}, validate)
	}
	allowFirst := map[string]bool{removed: true}
	keptRoutes := []StateRoute{m.Routes[0], m.Routes[2]}
	badRoutes := []StateRoute{{Policy: "common", Target: "common", FallbackTarget: "device", Outage: "block"}}
	if rejected, err := reuse(previous, allowFirst, []connectioncatalog.Target{pool(kept), pool(removedAgain)}, badRoutes); !errors.Is(err, ErrInvalidState) {
		if rejected != nil {
			rejected.Close()
		}
		t.Fatal("retired route remained reachable as a fallback", err)
	}
	first, err := reuse(previous, allowFirst, []connectioncatalog.Target{pool(kept), pool(removedAgain)}, keptRoutes)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	check := func(state *StateSnapshot, retiredOther bool) {
		t.Helper()
		next, err := state.Manifest()
		if err != nil || next.Connections != ref || next.Bindings["device"] != removed || next.PoolChoices["device"] != "" ||
			next.PoolChoices["common"] != "exit" || (next.PoolChoices["other"] == "") != retiredOther {
			t.Fatal("catalog reuse changed the inventory or live choice, or retained a retired choice", err)
		}
		_, choices, err := state.Connections().ResolveBindings(next.Bindings, next.PoolChoices)
		if err != nil {
			t.Fatal(err)
		}
		evaluation, err := state.Connections().Evaluate(1, nil, choices)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := state.Connections().Resolve(ctx, evaluation, kept, "tcp", 443); err != nil {
			t.Fatal("the candidate lost its shared reader after the prior owner closed", err)
		}
	}
	previous.Close()
	check(first, false)
	second, err := reuse(first, map[string]bool{removed: true, removedAgain: true}, []connectioncatalog.Target{pool(kept)}, m.Routes[:1])
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	first.Close()
	check(second, true)
	reopened, err := store.OpenState(ctx, second.Ref(), validate)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	second.Close()
	check(reopened, true)
	derived := &connectioncatalog.DerivedTargets{Prefix: connectioncatalog.DerivedPolicyPoolPrefix, Build: func([]connectioncatalog.Target) ([]connectioncatalog.Target, error) {
		return []connectioncatalog.Target{pool(kept)}, nil
	}}
	refresh, _, err := store.PrepareSourceUpdate(ctx, reopened, "feed",
		connectioncatalog.Draft{Bases: draft.Bases, Targets: draft.Targets[:1]}, nil, admit, derived, validate)
	if err != nil || refresh == nil {
		t.Fatal("normal source publication did not compact the retained catalog", err)
	}
	defer refresh.Close()
	compacted, err := refresh.Manifest()
	if err != nil || compacted.Connections == ref || compacted.Bindings["device"] != "" || compacted.Bindings["other"] != "" ||
		compacted.PoolChoices["common"] != "exit" {
		t.Fatal("normal source publication retained dormant IDs or lost the active selection", err)
	}
}

func TestPrepareStateRejectsVerifiedGraphIdentityMismatch(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	other, _, _ := stateFixture(t)
	connections := connectioncatalog.Store{
		Root: other.ConnectionsRoot(),
		Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
			return connectiongraph.Transport{TCP: true}, nil
		},
	}
	graph, err := connections.Open(t.Context(), manifest.Connections)
	if err != nil {
		t.Fatal(err)
	}
	defer graph.Close()
	if candidate, err := store.prepareState(t.Context(), manifest, validate, graph); candidate != nil || !errors.Is(err, ErrInvalidState) {
		t.Fatal("accepted identical catalog content from another root", err)
	}
	manifest.Connections, err = connections.Build(t.Context(), connectioncatalog.Draft{Targets: []connectioncatalog.Target{{
		Source: connectioncatalog.LocalSource,
		Graph:  connectiongraph.Target{ID: "block", Kind: connectiongraph.Block},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if candidate, err := other.prepareState(t.Context(), manifest, validate, graph); candidate != nil || !errors.Is(err, ErrInvalidState) {
		t.Fatal("accepted a different catalog reference from the same root", err)
	}
	if _, err := graph.Fingerprint("a"); err != nil {
		t.Fatal("failed preparation took ownership of the caller's reader", err)
	}
}

func TestStateManifestSourceUpdateKeepsLocalPoolAndChoice(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	ctx := t.Context()
	admit := func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true, Endpoint: "1111111111111111111111111111111111111111111111111111111111111111"}, nil
	}
	connections := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: admit}
	updated := connectioncatalog.Draft{
		Bases: []connectioncatalog.Base{{ID: "primary", Source: "feed", Definition: json.RawMessage(`{"protocol":"vless","settings":{"port":443}}`)}},
		Targets: []connectioncatalog.Target{
			{Source: "feed", Base: "primary", Graph: connectiongraph.Target{ID: "a", Kind: connectiongraph.Node, TCP: true}},
		},
	}
	original := connectioncatalog.Draft{
		Bases:   append([]connectioncatalog.Base{}, updated.Bases...),
		Targets: append([]connectioncatalog.Target{}, updated.Targets...),
	}
	original.Bases = append(original.Bases, connectioncatalog.Base{ID: "other", Source: "other-feed", Definition: json.RawMessage(`{"protocol":"trojan"}`)})
	original.Targets = append(original.Targets,
		connectioncatalog.Target{Source: "other-feed", Base: "other", Graph: connectiongraph.Target{ID: "b", Kind: connectiongraph.Node, TCP: true}},
		connectioncatalog.Target{Source: connectioncatalog.LocalSource, Graph: connectiongraph.Target{ID: "wan", Kind: connectiongraph.WAN, TCP: true}},
		connectioncatalog.Target{Source: connectioncatalog.LocalSource, Pool: &connectioncatalog.PoolOptions{Mode: "select"}, Graph: connectiongraph.Target{ID: "pool", Kind: connectiongraph.Pool, Members: []string{"a", "b"}}},
	)
	ref, err := connections.Build(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Connections, manifest.Nodes = ref, nil
	old, err := store.PrepareState(ctx, manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	empty, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	activate, err := store.NewStatePublication(empty, old)
	if err != nil {
		t.Fatal(err)
	}
	defer activate.Close()
	head, err := activate.Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}

	updated.Bases[0].Definition = json.RawMessage(`{"protocol":"vless","settings":{"port":443,"password":"changed-test-key"}}`)
	updated.Targets[0].Graph.ID = "renamed-a"
	candidate, delta, err := store.PrepareSourceUpdate(ctx, old, "feed", updated, nil, admit, nil, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	current, err := store.CaptureStateHead()
	if err != nil || current.Token() != head.Token() {
		t.Fatal("preparing a subscription published it before runtime activation", err)
	}
	view, err := candidate.Manifest()
	if err != nil || view.Bindings["automatic"] != "pool" || view.Bindings["first"] != "renamed-a" || view.Bindings["second"] != "b" || view.PoolChoices["automatic"] != "first" || view.Previous != old.Ref().Generation || len(delta.Changed) != 2 {
		t.Fatal("source refresh lost existing routes, choice or source identity", delta, err)
	}
	pub, err := store.NewStatePublication(head, candidate)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	if _, err := pub.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	current, reopened, err := store.CurrentState(ctx, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if current.StateID() != candidate.Ref().Generation || reopened.PolicyDigest() != old.PolicyDigest() {
		t.Fatal("reopened graph or unchanged authorization did not match the confirmed source update")
	}
	if unchanged, _, err := store.PrepareSourceUpdate(ctx, reopened, "feed", updated, nil, admit, nil, validate); err != nil || unchanged != nil {
		t.Fatal("unchanged source built a new routing state", err)
	}

	// Removing a provider target still referenced by a router-owned pool
	// rejects the candidate while all prior targets stay usable.
	updated.Bases = nil
	updated.Targets = []connectioncatalog.Target{{Source: "feed", Graph: connectiongraph.Target{ID: "gone", Kind: connectiongraph.Block}}}
	if _, _, err := store.PrepareSourceUpdate(ctx, reopened, "feed", updated, nil, admit, nil, validate); !errors.Is(err, connectioncatalog.ErrInvalid) {
		t.Fatal("source update silently removed a required pool member", err)
	}
	after, err := store.CaptureStateHead()
	if err != nil || after.Token() != current.Token() {
		t.Fatal("refused subscription changed active state", err)
	}
}

func TestStateManifestRejectsHiddenWANExitForStrictRoute(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	connections := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true}, nil
	}}
	const local = connectioncatalog.LocalSource
	ref, err := connections.Build(t.Context(), connectioncatalog.Draft{
		Bases: []connectioncatalog.Base{{ID: "remote", Source: local, Definition: json.RawMessage(`{"protocol":"vless"}`)}},
		Targets: []connectioncatalog.Target{
			{Source: local, Graph: connectiongraph.Target{ID: "wan", Kind: connectiongraph.WAN, TCP: true}},
			{Source: local, Base: "remote", Graph: connectiongraph.Target{ID: "remote", Kind: connectiongraph.Node, TCP: true, Transit: "wan"}},
			{Source: local, Pool: &connectioncatalog.PoolOptions{Mode: "select"}, Graph: connectiongraph.Target{ID: "child", Kind: connectiongraph.Pool, Members: []string{"wan"}}},
			{Source: local, Pool: &connectioncatalog.PoolOptions{Mode: "select"}, Graph: connectiongraph.Target{ID: "parent", Kind: connectiongraph.Pool, Members: []string{"child", "remote"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest.Connections, manifest.Nodes = ref, nil
	manifest.Bindings = connectioncatalog.Bindings{"direct": "wan", "proxy": "remote", "inner": "child", "outer": "parent"}
	manifest.PoolChoices = map[string]string{"inner": "direct", "outer": "inner"}
	manifest.Routes = []StateRoute{{Policy: "main", Target: "outer", Outage: "block"}}
	if state, err := store.PrepareState(t.Context(), manifest, validate); !errors.Is(err, ErrInvalidState) {
		if state != nil {
			state.Close()
		}
		t.Fatal("strict route adopted direct WAN through nested pool choices", err)
	}
	manifest.Routes[0].Outage = "wan"
	direct, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal("explicitly allowed WAN exit was refused", err)
	}
	defer direct.Close()
	manifest.Routes[0].Outage = "block"
	manifest.PoolChoices["outer"] = "proxy"
	proxy, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal("a strict proxy could not use WAN to reach its upstream server", err)
	}
	defer proxy.Close()
}
