package connectioncatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

const derivedRebuildNodes = 702
const retiredDerivedPool = DerivedPolicyPoolPrefix + "retired"

func BenchmarkReuseDerived702Nodes(b *testing.B) {
	store, previous := derivedRebuildFixture(b)
	sources := map[string]bool{"feed": true}
	removable := map[string]bool{retiredDerivedPool: true}
	b.ReportAllocs()
	for b.Loop() {
		next, removed, err := store.ReuseDerived(b.Context(), previous, sources, removable)
		if err != nil || len(removed) != 1 || !removed[retiredDerivedPool] {
			b.Fatalf("reuse failed: %v, %v", removed, err)
		}
		if err := next.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDerivationInputDoesNotShareMutableMetadata(t *testing.T) {
	target := Target{
		Node: &NodeClassification{Protocol: "vless"},
		Pool: &PoolOptions{Mode: "url-test", IntervalMS: new(int64(60000)), ToleranceMS: new(uint32(20)),
			IdleTimeoutMS: new(int64(1000)), TimeoutMS: new(uint32(200)), MaxFailures: new(uint32(2)), Lazy: new(true)},
		InterfaceDNS: []string{"192.0.2.53"},
		Graph: connectiongraph.Target{Members: []string{"a"}, Fallback: []string{"b"}, UDP443: new(true),
			Requirements: &connectiongraph.FlowRequirements{
				TCP:    []connectiongraph.Requirement{{Network: "tcp", Port: 443}},
				UDP:    []connectiongraph.Requirement{{Network: "udp", Port: 53}},
				UDP443: []connectiongraph.Requirement{{Network: "udp", Port: 443}},
			}},
	}
	want, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	detached := detachDerivedInput(target)
	if !reflect.DeepEqual(target, detached) {
		t.Fatal("detaching a target changed its metadata")
	}
	detached.Node.Protocol = "socks"
	detached.Pool.Mode = "fallback"
	*detached.Pool.IntervalMS = 1
	*detached.Pool.ToleranceMS = 1
	*detached.Pool.IdleTimeoutMS = 1
	*detached.Pool.TimeoutMS = 1
	*detached.Pool.MaxFailures = 1
	*detached.Pool.Lazy = false
	detached.InterfaceDNS[0] = "192.0.2.54"
	detached.Graph.Members[0] = "c"
	detached.Graph.Fallback[0] = "d"
	*detached.Graph.UDP443 = false
	detached.Graph.Requirements.TCP[0].Port = 80
	detached.Graph.Requirements.UDP[0].Port = 123
	detached.Graph.Requirements.UDP443[0].Port = 123
	if actual, err := json.Marshal(target); err != nil || string(actual) != string(want) {
		t.Fatal("changing a derived builder input modified the stored target")
	}
}

func derivedRebuildFixture(t testing.TB) (Store, *Snapshot) {
	t.Helper()
	draft := Draft{}
	var members []string
	for index := range derivedRebuildNodes {
		id := fmt.Sprintf("node-%03d", index)
		body := json.RawMessage(fmt.Sprintf(`{"protocol":"socks","settings":{"address":"198.51.100.184","port":%d}}`, 11000+index))
		draft.Bases = append(draft.Bases, Base{ID: id, Source: "feed", Definition: body})
		draft.Targets = append(draft.Targets, Target{Source: "feed", Base: id, Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Node, TCP: true}})
		members = append(members, id)
	}
	draft.Targets = append(draft.Targets, Target{
		Source: LocalSource,
		Graph:  connectiongraph.Target{ID: retiredDerivedPool, Kind: connectiongraph.Pool, Members: members},
		Pool:   &PoolOptions{Mode: "select", Dialect: "xroute"},
	})
	store := Store{Root: filepath.Join(t.TempDir(), "old"), Admit: fixtureAdmission}
	ref, err := store.Build(t.Context(), draft)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = previous.Close() })
	store.DerivedTargets = &DerivedTargets{
		Prefix: DerivedPolicyPoolPrefix,
		Build:  func([]Target) ([]Target, error) { return nil, nil },
	}
	return store, previous
}

func rebuildDerivedByPointLookup(ctx context.Context, store Store, previous *Snapshot) (subscriptioncatalog.Ref, error) {
	draft, err := previous.retainTargets(ctx, func(target Target) bool { return !store.DerivedTargets.owns(target) })
	if err != nil {
		return subscriptioncatalog.Ref{}, err
	}
	return store.Build(ctx, draft)
}

func TestDerivedRebuildMatchesPointLookupFor702Nodes(t *testing.T) {
	store, previous := derivedRebuildFixture(t)
	store.Root = filepath.Join(t.TempDir(), "legacy")
	want, err := rebuildDerivedByPointLookup(t.Context(), store, previous)
	if err != nil {
		t.Fatal(err)
	}
	admitted := 0
	store.Admit = func(ctx context.Context, body json.RawMessage) (connectiongraph.Transport, error) {
		admitted++
		return fixtureAdmission(ctx, body)
	}
	store.Root = filepath.Join(t.TempDir(), "batch")
	got, err := store.RebuildDerived(t.Context(), previous, map[string]bool{"feed": true})
	if err != nil || got != want || admitted != derivedRebuildNodes {
		t.Fatalf("rebuild differs: same catalog=%t admitted=%d err=%v", got == want, admitted, err)
	}
	graph, err := store.Open(t.Context(), got)
	if err != nil {
		t.Fatal(err)
	}
	defer graph.Close()
	if _, err := graph.Fingerprint(retiredDerivedPool); !errors.Is(err, subscriptioncatalog.ErrNotFound) {
		t.Fatalf("retired pool still present: %v", err)
	}
	if _, err := previous.Fingerprint(retiredDerivedPool); err != nil {
		t.Fatalf("old graph did not remain pinned for rollback: %v", err)
	}

	canceled, cancel := context.WithCancel(t.Context())
	defer cancel()
	store.Root = filepath.Join(t.TempDir(), "canceled")
	store.Admit = func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		cancel()
		return connectiongraph.Transport{}, errors.New("private error fixture")
	}
	if ref, err := store.RebuildDerived(canceled, previous, nil); ref.Generation != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled admission was not reported safely: ref=%s err=%v", ref.Generation, err)
	}
}

func TestRetireDerivedReusesAcknowledged702NodeCatalog(t *testing.T) {
	store, previous := derivedRebuildFixture(t)
	baseline := store
	baseline.Root = filepath.Join(t.TempDir(), "full-rebuild")
	want, err := baseline.RebuildDerived(t.Context(), previous, map[string]bool{"feed": true})
	if err != nil {
		t.Fatal(err)
	}
	store.Admit = func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		t.Fatal("pure retirement re-admitted an unchanged connection")
		return connectiongraph.Transport{}, ErrInvalid
	}
	ref, retired, err := store.RetireDerived(t.Context(), previous, map[string]bool{"feed": true}, map[string]bool{retiredDerivedPool: true})
	if err != nil || ref.Count != want.Count || len(retired) != 1 || !retired[retiredDerivedPool] {
		t.Fatalf("retirement differs from rebuilt catalog: count=%d removed=%v err=%v", ref.Count, retired, err)
	}
	next, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	rebuilt, err := baseline.Open(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	defer rebuilt.Close()
	if next.TargetCount() != derivedRebuildNodes {
		t.Fatalf("retirement changed the node inventory: %d targets", next.TargetCount())
	}
	if _, err := next.Fingerprint(retiredDerivedPool); !errors.Is(err, subscriptioncatalog.ErrNotFound) {
		t.Fatalf("retired alias remains usable: %v", err)
	}
	if _, err := previous.Fingerprint(retiredDerivedPool); err != nil {
		t.Fatalf("acknowledged rollback generation changed: %v", err)
	}
	for index := range derivedRebuildNodes {
		id := fmt.Sprintf("node-%03d", index)
		active, err := next.Fingerprint(id)
		ordinary, rebuildErr := rebuilt.Fingerprint(id)
		acknowledged, previousErr := previous.Fingerprint(id)
		if err != nil || rebuildErr != nil || previousErr != nil || active != ordinary || active != acknowledged {
			t.Fatalf("retained node %s changed transport or path: %v %v %v", id, err, rebuildErr, previousErr)
		}
		baseID := "base:" + id
		before, err := previous.reader.Get(t.Context(), baseID)
		after, nextErr := next.reader.Get(t.Context(), baseID)
		if err != nil || nextErr != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("retained base definition changed: %v %v", err, nextErr)
		}
	}
}

func TestRetireDerivedRejectsUnapprovedOrChangedTargets(t *testing.T) {
	store, previous := derivedRebuildFixture(t)
	sources := map[string]bool{"feed": true}
	allowed := map[string]bool{retiredDerivedPool: true}
	if ref, _, err := store.RetireDerived(t.Context(), previous, sources, map[string]bool{"another-local-pool": true}); ref.Generation != "" || !errors.Is(err, ErrDerivedRetirementNotApplicable) {
		t.Fatalf("unapproved retirement was sealed: %v", err)
	}
	if ref, _, err := store.RetireDerived(t.Context(), previous, map[string]bool{}, allowed); ref.Generation != "" || !errors.Is(err, ErrDerivedRetirementNotApplicable) {
		t.Fatalf("source removal reused the old source: %v", err)
	}
	store.DerivedTargets.Build = func(input []Target) ([]Target, error) {
		return []Target{{
			Source: LocalSource,
			Graph:  connectiongraph.Target{ID: retiredDerivedPool, Kind: connectiongraph.Pool, Members: []string{input[0].Graph.ID}},
			Pool:   &PoolOptions{Mode: "select", Dialect: "xroute"},
		}}, nil
	}
	if ref, _, err := store.RetireDerived(t.Context(), previous, sources, allowed); ref.Generation != "" || !errors.Is(err, ErrDerivedRetirementNotApplicable) {
		t.Fatalf("changed pool membership was accepted as an unchanged target: %v", err)
	}
}

func BenchmarkDerivedRebuild702Nodes(b *testing.B) {
	store, previous := derivedRebuildFixture(b)
	b.Run("point-lookups", func(b *testing.B) {
		for b.Loop() {
			b.StopTimer()
			store.Root = filepath.Join(b.TempDir(), "catalog")
			b.StartTimer()
			if _, err := rebuildDerivedByPointLookup(b.Context(), store, previous); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("bounded-batch", func(b *testing.B) {
		for b.Loop() {
			b.StopTimer()
			store.Root = filepath.Join(b.TempDir(), "catalog")
			b.StartTimer()
			if _, err := store.RebuildDerived(b.Context(), previous, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("retire-acknowledged", func(b *testing.B) {
		store.Root = previous.Root()
		allowed := map[string]bool{retiredDerivedPool: true}
		for b.Loop() {
			ref, _, err := store.RetireDerived(b.Context(), previous, nil, allowed)
			if err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			if err := subscriptioncatalog.RemoveGeneration(b.Context(), store.Root, ref); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	})
	b.Run("reuse-acknowledged", func(b *testing.B) {
		store.Root = previous.Root()
		allowed := map[string]bool{retiredDerivedPool: true}
		for b.Loop() {
			next, _, err := store.ReuseDerived(b.Context(), previous, nil, allowed)
			if err != nil {
				b.Fatal(err)
			}
			if next.Ref() != previous.Ref() {
				b.Fatal("reopened a different catalog generation")
			}
			if err := next.Close(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
