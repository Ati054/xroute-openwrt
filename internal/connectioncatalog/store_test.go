package connectioncatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

func fixture() Draft {
	return Draft{
		Bases: []Base{{ID: "shared", Source: "feed", Definition: json.RawMessage(`{"protocol":"vless","settings":{"secret":"test-only-private-value"}}`)}},
		Targets: []Target{
			{Source: "feed", Graph: connectiongraph.Target{ID: "wan", Kind: connectiongraph.WAN, TCP: true, UDP: true}},
			{Source: "feed", Base: "shared", Graph: connectiongraph.Target{ID: "a", Kind: connectiongraph.Node, TCP: true, UDP: true}},
			{Source: "feed", Base: "shared", Graph: connectiongraph.Target{ID: "b", Kind: connectiongraph.Node, Transit: "a", TCP: true, UDP: true}},
			{Source: "feed", Pool: &PoolOptions{Mode: "select", Preferred: "b"}, Graph: connectiongraph.Target{ID: "pool", Kind: connectiongraph.Pool, Members: []string{"a", "b"}}},
		},
	}
}

// Storage tests use a fixed admission contract. Actual pinned-core compilation
// and protocol-derived summaries are exercised by the xray integration tests.
func fixtureAdmission(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
	return connectiongraph.Transport{TCP: true, UDP: true, Endpoint: digest([]byte("fixture-endpoint"))}, nil
}

func openFixture(t *testing.T, d Draft) (Store, *Snapshot) {
	t.Helper()
	store := Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: fixtureAdmission}
	ref, err := store.Build(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return store, s
}

func TestOpenCacheRetainsValidationAndIndependentReaders(t *testing.T) {
	store, first := openFixture(t, fixture())
	store.OpenCache = &OpenCache{}
	current, err := store.Open(t.Context(), first.Ref())
	if err != nil {
		t.Fatal(err)
	}
	reused, err := store.Open(t.Context(), first.Ref())
	if err != nil {
		t.Fatal(err)
	}
	defer reused.Close()
	if current.graph != reused.graph || current.reader == reused.reader {
		t.Fatal("expected shared verified metadata with separate file leases")
	}
	if err := current.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reused.Plan(t.Context(), "pool"); err != nil {
		t.Fatalf("closing one snapshot closed another: %v", err)
	}
	changed := fixture()
	changed.Targets[1].Label = "different catalog"
	ref, err := store.Build(t.Context(), changed)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer newer.Close()
	if newer.graph == reused.graph || newer.Labels()["a"] != "different catalog" {
		t.Fatal("reused metadata from a different content reference")
	}
	// A cached parse cannot replace checksum verification of any open file.
	records := filepath.Join(store.Root, ref.Generation, "records.bin")
	body, err := os.ReadFile(records)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)-1] ^= 1
	if err := os.WriteFile(records, body, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(t.Context(), ref); !errors.Is(err, subscriptioncatalog.ErrIntegrity) {
		t.Fatalf("corrupt records accepted with cached metadata: %v", err)
	}
}

func BenchmarkOpenVerifiedCatalog(b *testing.B) {
	draft := Draft{}
	for i := range 702 {
		id := fmt.Sprintf("node-%d", i)
		draft.Bases = append(draft.Bases, Base{ID: id, Source: "feed",
			Definition: json.RawMessage(fmt.Sprintf(`{"protocol":"socks","settings":{"address":"192.0.2.10","port":%d}}`, 11000+i))})
		draft.Targets = append(draft.Targets, Target{Source: "feed", Label: id, Base: id,
			Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Node, TCP: true, UDP: true}})
	}
	store := Store{Root: filepath.Join(b.TempDir(), "catalog"), Admit: fixtureAdmission}
	ref, err := store.Build(b.Context(), draft)
	if err != nil {
		b.Fatal(err)
	}
	for _, name := range []string{"parse", "cached"} {
		b.Run(name, func(b *testing.B) {
			reader := store
			if name == "cached" {
				reader.OpenCache = &OpenCache{}
			}
			b.ReportAllocs()
			for b.Loop() {
				snapshot, err := reader.Open(b.Context(), ref)
				if err != nil {
					b.Fatal(err)
				}
				if err := snapshot.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSharedBaseIsStoredOnceAndPlansRemainDetached(t *testing.T) {
	store, s := openFixture(t, fixture())
	if s.Ref().Count != 5 {
		t.Fatalf("physical records: %d", s.Ref().Count)
	}
	data, err := os.ReadFile(filepath.Join(store.Root, s.Ref().Generation, "records.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "test-only-private-value") != 1 {
		t.Fatal("shared secret was duplicated")
	}
	meta, err := os.ReadFile(filepath.Join(store.Root, s.Ref().Generation, "metadata.bin"))
	if err != nil || strings.Contains(string(meta), "test-only-private-value") {
		t.Fatal("private data in metadata", err)
	}
	p, err := s.Plan(context.Background(), "pool")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Bases) != 1 || len(p.Targets) != 3 || p.Targets[0].Graph.ID != "a" || p.Targets[1].Graph.ID != "b" || p.Targets[2].Graph.ID != "pool" {
		t.Fatalf("not a shared topological DAG: %+v", p)
	}
	p.Targets[2].Graph.Members[0] = "mutated"
	p.Targets[2].Pool.Preferred = "mutated"
	p.Bases[0].Definition[0] = 'x'
	q, err := s.Plan(context.Background(), "pool")
	if err != nil || q.Targets[2].Graph.Members[0] != "a" || q.Targets[2].Pool.Preferred != "b" || q.Bases[0].Definition[0] != '{' {
		t.Fatal("plan aliases snapshot", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(q.Bases[0].Definition) {
		t.Fatal("closed snapshot invalidated a detached plan")
	}
	if _, err := s.Plan(context.Background(), "pool"); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestGraphRejectsInvalidCandidateBeforeCreatingStorage(t *testing.T) {
	cases := map[string]func(*Draft){
		"missing":         func(d *Draft) { d.Targets[2].Graph.Transit = "missing" },
		"foreign":         func(d *Draft) { d.Targets[0].Source = "other"; d.Targets[1].Graph.Transit = "wan" },
		"cycle":           func(d *Draft) { d.Targets[1].Graph.Transit = "b" },
		"pool-mode":       func(d *Draft) { d.Targets[3].Pool.Mode = "ignored-mode" },
		"pool-preference": func(d *Draft) { d.Targets[3].Pool.Preferred = "wan" },
		"provider-interface": func(d *Draft) {
			d.Targets[0].Graph.Kind = connectiongraph.Interface
			d.Targets[0].Interface = "wg-admin"
		},
		"hidden-detour": func(d *Draft) {
			d.Bases[0].Definition = json.RawMessage(`{"protocol":"vless","streamSettings":{"sockopt":{"dialerProxy":"wan"}}}`)
		},
		"hidden-download-detour": func(d *Draft) {
			d.Bases[0].Definition = json.RawMessage(`{"protocol":"vless","streamSettings":{"xhttpSettings":{"extra":{"downloadSettings":{"sockopt":{"dialerProxy":"wan"}}}}}}`)
		},
		"orphan-base": func(d *Draft) {
			d.Bases = append(d.Bases, Base{ID: "unused", Source: "feed", Definition: json.RawMessage(`{"protocol":"trojan"}`)})
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			d := fixture()
			change(&d)
			store := Store{Root: filepath.Join(t.TempDir(), "absent"), Admit: fixtureAdmission}
			if _, err := store.Build(context.Background(), d); err == nil {
				t.Fatal("invalid candidate accepted")
			}
			if _, err := os.Stat(store.Root); !os.IsNotExist(err) {
				t.Fatal("invalid candidate touched storage", err)
			}
		})
	}
}

func TestResolvedPlanSealsLocalInterfaceAndSource(t *testing.T) {
	draft := Draft{Targets: []Target{{Source: LocalSource, Interface: "vpn-home",
		Graph: connectiongraph.Target{ID: "vpn", Kind: connectiongraph.Interface, TCP: true, UDP: true}}}}
	_, catalog := openFixture(t, draft)
	evaluation, err := catalog.Evaluate(1, nil, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Target){
		func(target *Target) { target.Interface = "wan" },
		func(target *Target) { target.Source = "feed" },
	} {
		plan, err := catalog.Resolve(t.Context(), evaluation, "vpn", "tcp", 443)
		if err != nil || plan.Validate() != nil {
			t.Fatalf("local VPN did not form a valid witness: %v", err)
		}
		change(&plan.Targets[0])
		if !errors.Is(plan.Validate(), ErrIntegrity) {
			t.Fatal("resolved path accepted changed interface authority")
		}
	}
}

func TestAliasRenamePreservesSemanticsAndParentChangeInvalidatesChildren(t *testing.T) {
	d := fixture()
	_, a := openFixture(t, d)
	fp, err := a.Fingerprint("pool")
	if err != nil {
		t.Fatal(err)
	}
	d.Targets[1].Label = "Renamed"
	d.Targets[1].Graph.ID = "renamed"
	d.Targets[2].Graph.Transit = "renamed"
	d.Targets[3].Graph.Members[0] = "renamed"
	_, b := openFixture(t, d)
	got, _ := b.Fingerprint("pool")
	if got != fp {
		t.Fatal("label/alias changed runtime fingerprint")
	}
	d.Bases[0].Definition = json.RawMessage(`{"protocol":"vless","settings":{"secret":"rotated"}}`)
	_, c := openFixture(t, d)
	got, _ = c.Fingerprint("pool")
	if got == fp {
		t.Fatal("parent credential change was hidden")
	}
}

func TestSnapshotLeasePreventsCollectionAndConcurrentCloseIsSafe(t *testing.T) {
	store, s := openFixture(t, fixture())
	ref := s.Ref()
	if err := subscriptioncatalog.RemoveGeneration(context.Background(), store.Root, ref); !errors.Is(err, subscriptioncatalog.ErrBusy) {
		t.Fatal("leased generation was collectible", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 30 {
				_, err := s.Plan(context.Background(), "pool")
				if err != nil && !errors.Is(err, ErrClosed) {
					t.Error(err)
					return
				}
			}
		})
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if err := subscriptioncatalog.RemoveGeneration(context.Background(), store.Root, ref); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataAndPlanHaveSeparateByteBudgets(t *testing.T) {
	store, s := openFixture(t, fixture())
	ref := s.Ref()
	if _, err := (Store{Root: store.Root, Limits: Limits{GraphBytes: ref.Metadata.Bytes - 1}}).Open(context.Background(), ref); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	small, err := (Store{Root: store.Root, Limits: Limits{PlanBytes: 1}}).Open(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	if _, err := small.Plan(context.Background(), "pool"); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Plan(ctx, "pool"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestUntrustedTypedMetadataCannotPanicOrHideReference(t *testing.T) {
	for _, bad := range []string{
		`{"schema":1,"kind":"base","base":{"source":"feed","revision":"` + strings.Repeat("a", 64) + `"}}`,
		`{"schema":2,"kind":"target"}`,
		`{"schema":1,"kind":"base","unexpected":true}`,
	} {
		t.Run(digest([]byte(bad))[:8], func(t *testing.T) {
			store := Store{Root: filepath.Join(t.TempDir(), "catalog")}
			b, err := subscriptioncatalog.NewBuilder(store.Root, subscriptioncatalog.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			defer b.Abort()
			if err := b.Append(context.Background(), subscriptioncatalog.Record{ID: "x", Metadata: json.RawMessage(bad), Node: json.RawMessage(`{}`)}); err != nil {
				t.Fatal(err)
			}
			ref, err := b.Seal(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if s, err := store.Open(context.Background(), ref); err == nil {
				_ = s.Close()
				t.Fatal("accepted invalid typed generation")
			}
		})
	}
}

func TestPrivateDefinitionBudgetRejectsBeforeAdmissionAndStorage(t *testing.T) {
	called := false
	store := Store{Root: filepath.Join(t.TempDir(), "absent"), Limits: Limits{Storage: subscriptioncatalog.Limits{MaxRecordBytes: 32}}, Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		called = true
		return connectiongraph.Transport{TCP: true, UDP: true}, nil
	}}
	if _, err := store.Build(context.Background(), fixture()); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	if called {
		t.Fatal("oversized definition reached core compiler")
	}
	if _, err := os.Stat(store.Root); !os.IsNotExist(err) {
		t.Fatal("oversized definition touched storage", err)
	}
}

func TestAdmissionSummaryMayBeRestrictedButNotInvented(t *testing.T) {
	for _, change := range []func(*connectiongraph.Target){
		func(t *connectiongraph.Target) { t.UDP = true },
		func(t *connectiongraph.Target) { t.OuterUDP = true },
		func(t *connectiongraph.Target) { t.OuterPort = 53 },
	} {
		d := fixture()
		d.Targets = d.Targets[1:2]
		d.Targets[0].Graph.UDP = false
		change(&d.Targets[0].Graph)
		store := Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
			return connectiongraph.Transport{TCP: true}, nil
		}}
		if _, err := store.Build(context.Background(), d); err == nil {
			t.Fatal("target invented a transport capability")
		}
	}
}

func TestEqualRouterPoolsKeepIndependentRecordKeysAndBindings(t *testing.T) {
	ctx := t.Context()
	draft := fixture()
	for _, id := range []string{"router-a", "router-b"} {
		draft.Targets = append(draft.Targets, Target{
			Source: LocalSource, Pool: &PoolOptions{Mode: "url-test"},
			Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Pool, Members: []string{"a", "b"}},
		})
	}
	store, before := openFixture(t, draft)
	bindings, _, err := Reconcile(ctx, nil, before, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := before.reader.Get(ctx, "target:router-a")
	if err != nil {
		t.Fatal(err)
	}
	second, err := before.reader.Get(ctx, "target:router-b")
	if err != nil || first.Stable == second.Stable {
		t.Fatal("independent router pools share a record key", err)
	}
	for _, record := range []subscriptioncatalog.Record{first, second} {
		match, err := before.reader.LookupUnique(ctx, subscriptioncatalog.Stable, record.Stable)
		if err != nil || match.ID != record.ID {
			t.Fatal("pool key did not resolve uniquely", err)
		}
	}
	updated := fixture()
	updated.Bases[0].Definition = json.RawMessage("{\"protocol\":\"vless\",\"settings\":{\"secret\":\"fixture-rotation\"}}")
	ref, err := store.ReplaceSource(ctx, before, "feed", updated)
	if err != nil {
		t.Fatal(err)
	}
	after, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	next, _, err := Reconcile(ctx, before, after, bindings)
	if err != nil {
		t.Fatal(err)
	}
	byAlias := map[string]string{}
	for logical, alias := range bindings {
		byAlias[alias] = logical
	}
	choices, err := after.RebasePoolChoices(next, map[string]string{
		byAlias["router-a"]: byAlias["a"], byAlias["router-b"]: byAlias["b"],
	})
	if err != nil {
		t.Fatal(err)
	}
	_, selected, err := after.ResolveBindings(next, choices)
	if err != nil || selected["router-a"] != "a" || selected["router-b"] != "b" {
		t.Fatalf("refresh crossed the two pool selections: %v, %v", selected, err)
	}
	choices[byAlias["router-a"]] = byAlias["b"]
	choices[byAlias["router-b"]] = byAlias["a"]
	_, selected, err = after.ResolveBindings(next, choices)
	if err != nil || selected["router-a"] != "b" || selected["router-b"] != "a" {
		t.Fatalf("independent selection changes did not survive: %v, %v", selected, err)
	}
}
