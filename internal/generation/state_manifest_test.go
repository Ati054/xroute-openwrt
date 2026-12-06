package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// These tests qualify storage and ownership only. Actual protocol admission is
// covered by the pinned-core tests; the daemon's typed state validator remains
// a required integration boundary, never an optional permissive fallback.
func stateFixture(t *testing.T) (Store, StateManifest, StateValidator) {
	t.Helper()
	store := Store{Root: t.TempDir()}
	graph := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true, UDP: true, Endpoint: strings.Repeat("1", 64)}, nil
	}}
	ref, err := graph.Build(t.Context(), connectioncatalog.Draft{
		Bases: []connectioncatalog.Base{{ID: "shared", Source: "feed", Definition: json.RawMessage(`{"protocol":"freedom"}`)}},
		Targets: []connectioncatalog.Target{
			{Source: "feed", Graph: connectiongraph.Target{ID: "wan", Kind: connectiongraph.WAN, TCP: true, UDP: true}},
			{Source: "feed", Base: "shared", Graph: connectiongraph.Target{ID: "a", Kind: connectiongraph.Node, TCP: true, UDP: true}},
			{Source: "feed", Base: "shared", Graph: connectiongraph.Target{ID: "b", Kind: connectiongraph.Node, TCP: true, UDP: true}},
			{Source: "feed", Pool: &connectioncatalog.PoolOptions{Mode: "select"}, Graph: connectiongraph.Target{ID: "pool", Kind: connectiongraph.Pool, Members: []string{"a", "b"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.StageIndexed(t.Context(), []catalog.Node{indexedTestNode("state-view")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	nodeRef, err := subscriptioncatalog.Inspect(store.IndexedRoot(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	manifest := StateManifest{
		Schema: StateSchema, Connections: ref, Nodes: &nodeRef,
		Applied:       json.RawMessage(`{"Enabled":true,"PrivateInput":"state-test-secret"}`),
		Resolved:      json.RawMessage(`{"routing":{"order":["bank","default"]}}`),
		Capture:       json.RawMessage(`{"interface":"br-lan"}`),
		Authorization: json.RawMessage(`{"strict":["all"],"wan":["bank"]}`),
		Assets:        json.RawMessage(`{"rules":[]}`),
		Bindings:      connectioncatalog.Bindings{"direct": "wan", "first": "a", "second": "b", "automatic": "pool"},
		Routes:        []StateRoute{{Policy: "all", Target: "automatic", Outage: "block"}, {Policy: "all", Rule: "bank", Target: "direct", Outage: "wan"}},
		PoolChoices:   map[string]string{"automatic": "first"},
	}
	validate := func(ctx context.Context, m StateManifest, _ StateGraph) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var config struct {
			Enabled      bool
			PrivateInput string
		}
		if json.Unmarshal(m.Applied, &config) != nil || !config.Enabled || config.PrivateInput != "state-test-secret" {
			return ErrInvalidState
		}
		return nil
	}
	return store, manifest, validate
}

func TestOpenStateRejectsSealedNoncanonicalManifest(t *testing.T) {
	store, input, validate := stateFixture(t)
	manifest, canonical, err := normalizeState(input)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(map[string]any{"schema": StateSchema, "policy_digest": manifest.PolicyDigest})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"duplicate top-level field", `"schema":1`, `"schema":1,"schema":1`},
		{"duplicate typed binding", `"first":"a"`, `"first":"a","first":"a"`},
		{"duplicate opaque field", `"Enabled":true`, `"Enabled":true,"Enabled":true`},
		{"noncanonical key", `"schema":1`, `"Schema":1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.Replace(canonical, []byte(tc.from), []byte(tc.to), 1)
			if bytes.Equal(body, canonical) {
				t.Fatal("manifest fixture was unchanged")
			}
			builder, err := subscriptioncatalog.NewBuilder(store.StateRoot(), subscriptioncatalog.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			defer builder.Abort()
			if err := builder.Append(t.Context(), subscriptioncatalog.Record{ID: "state", Metadata: metadata, Node: body}); err != nil {
				t.Fatal(err)
			}
			ref, err := builder.Seal(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			state, err := store.OpenState(t.Context(), ref, validate)
			if state != nil {
				_ = state.Close()
			}
			if !errors.Is(err, ErrInvalidState) {
				t.Fatalf("sealed manifest was not rejected: %v", err)
			}
		})
	}
}

func TestStateManifestPinsStateGraphAndNodeGenerationsUntilFinalHold(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	state, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	ref := state.Ref()
	hold, err := state.Hold()
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	if _, _, err := store.CurrentMetadata(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preparing a graph state changed the live catalog pointer", err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Hold(); !errors.Is(err, subscriptioncatalog.ErrClosed) {
		t.Fatal("withdrawn state accepted a new hold", err)
	}
	for _, pair := range []struct {
		root string
		ref  subscriptioncatalog.Ref
	}{{store.StateRoot(), ref}, {store.ConnectionsRoot(), manifest.Connections}, {store.IndexedRoot(), *manifest.Nodes}} {
		if err := subscriptioncatalog.RemoveGeneration(t.Context(), pair.root, pair.ref); !errors.Is(err, subscriptioncatalog.ErrBusy) {
			t.Fatal("a complete state hold did not retain its referenced generation", err)
		}
	}
	if _, err := state.Manifest(); err != nil {
		t.Fatal("existing reader lost its withdrawn state", err)
	}
	if err := hold(); err != nil {
		t.Fatal(err)
	}
	if err := hold(); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Manifest(); !errors.Is(err, subscriptioncatalog.ErrClosed) {
		t.Fatal("final hold did not close state", err)
	}
	if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.ConnectionsRoot(), manifest.Connections); err != nil {
		t.Fatal(err)
	}
	if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.IndexedRoot(), *manifest.Nodes); err != nil {
		t.Fatal(err)
	}
	if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.StateRoot(), ref); err != nil {
		t.Fatal(err)
	}
}

func TestStateManifestSeparatesPlannedChoicesFromAuthorization(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	first, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	manifest.PoolChoices["automatic"] = "second"
	second, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if first.Ref() == second.Ref() || first.PolicyDigest() != second.PolicyDigest() {
		t.Fatal("planned exit change revoked permissions or failed to change state identity")
	}
	manifest.Routes[0].Outage = "wan"
	third, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if third.PolicyDigest() == second.PolicyDigest() {
		t.Fatal("strict-to-WAN change reused old authorization")
	}
	view, err := first.Manifest()
	if err != nil || view.PoolChoices["automatic"] != "first" || view.Routes[0].Outage != "block" {
		t.Fatal("caller mutated a sealed state", err)
	}
	view.Bindings["first"] = "wan"
	view.Applied[0] = '['
	reopened, err := store.OpenState(t.Context(), first.Ref(), validate)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	view, err = reopened.Manifest()
	if err != nil || view.Bindings["first"] != "a" {
		t.Fatal("detached manifest modified the sealed state", err)
	}
	metadata, err := os.ReadFile(filepath.Join(store.StateRoot(), first.Ref().Generation, "metadata.bin"))
	if err != nil || bytes.Contains(metadata, []byte("state-test-secret")) || bytes.Contains(metadata, []byte("PrivateInput")) {
		t.Fatal("private configuration escaped into metadata", err)
	}
}

func TestStateManifestRejectsPartialOrAmbiguousCandidates(t *testing.T) {
	store, original, validate := stateFixture(t)
	for _, test := range []struct {
		name string
		edit func(*StateManifest)
	}{
		{"duplicate-settings-key", func(m *StateManifest) { m.Applied = json.RawMessage(`{"Enabled":true,"Enabled":false}`) }},
		{"nested-duplicate", func(m *StateManifest) { m.Capture = json.RawMessage(`{"routes":{"strict":true,"strict":false}}`) }},
		{"trailing-document", func(m *StateManifest) { m.Assets = json.RawMessage(`{} {}`) }},
		{"unknown-schema", func(m *StateManifest) { m.Schema++ }},
		{"foreign-target", func(m *StateManifest) { m.Bindings["automatic"] = "deleted" }},
		{"missing-nonselected-target-binding", func(m *StateManifest) { delete(m.Bindings, "second") }},
		{"duplicate-physical-target-binding", func(m *StateManifest) { m.Bindings["second"] = "a" }},
		{"missing-pool-choice", func(m *StateManifest) { delete(m.PoolChoices, "automatic") }},
		{"foreign-member", func(m *StateManifest) { m.PoolChoices["automatic"] = "direct" }},
		{"WAN-must-remain-WAN", func(m *StateManifest) { m.Routes[1].Outage = "block" }},
		{"duplicate-route", func(m *StateManifest) { m.Routes = append(m.Routes, m.Routes[0]) }},
		{"rollback-path", func(m *StateManifest) { m.LastGood = "../../foreign" }},
		{"aggregate-budget", func(m *StateManifest) {
			m.Applied = json.RawMessage(`{"large":"` + strings.Repeat("a", maxStateBytes) + `"}`)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, _ := json.Marshal(original)
			var candidate StateManifest
			if err := json.Unmarshal(body, &candidate); err != nil {
				t.Fatal(err)
			}
			test.edit(&candidate)
			if result, err := store.PrepareState(t.Context(), candidate, validate); err == nil {
				result.Close()
				t.Fatal("invalid state was sealed")
			}
		})
	}
	if state, err := store.PrepareState(t.Context(), original, nil); !errors.Is(err, ErrInvalidState) {
		if state != nil {
			state.Close()
		}
		t.Fatal("missing typed admission accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if state, err := store.PrepareState(ctx, original, validate); err == nil {
		state.Close()
		t.Fatal("cancelled state candidate admitted")
	}
}

func TestStateManifestConcurrentHoldsFinishAfterWithdrawal(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	state, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	var holders sync.WaitGroup
	begin := make(chan struct{})
	for i := 0; i < 32; i++ {
		release, err := state.Hold()
		if err != nil {
			t.Fatal(err)
		}
		holders.Add(1)
		go func() {
			defer holders.Done()
			defer release()
			<-begin
			if _, err := state.Manifest(); err != nil {
				t.Error("withdrawal cancelled an existing reader", err)
			}
		}()
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	close(begin)
	holders.Wait()
	if _, err := state.Manifest(); !errors.Is(err, subscriptioncatalog.ErrClosed) {
		t.Fatal("reader holds survived their final release", err)
	}
}

func TestStateManifestRejectionAndLateCancellationReleaseAllInputs(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		name := "typed-rejection"
		if cancelled {
			name = "cancelled-by-validator"
		}
		t.Run(name, func(t *testing.T) {
			store, manifest, _ := stateFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rejected := errors.New("synthetic typed state rejection")
			validate := func(context.Context, StateManifest, StateGraph) error {
				if cancelled {
					cancel()
					return nil
				}
				return rejected
			}
			state, err := store.PrepareState(ctx, manifest, validate)
			expected := rejected
			if cancelled {
				expected = context.Canceled
			}
			if state != nil || !errors.Is(err, expected) {
				if state != nil {
					state.Close()
				}
				t.Fatal("failed candidate remained admitted", err)
			}
			if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.ConnectionsRoot(), manifest.Connections); err != nil {
				t.Fatal("failed candidate leaked its graph reader", err)
			}
			if err := subscriptioncatalog.RemoveGeneration(t.Context(), store.IndexedRoot(), *manifest.Nodes); err != nil {
				t.Fatal("failed candidate leaked its node reader", err)
			}
		})
	}
}

func TestStateManifestCorruptionCannotBecomeAnotherWorkingSnapshot(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	state, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	path := filepath.Join(store.StateRoot(), state.Ref().Generation, "records.bin")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("state-test-secret")) {
		t.Fatal("fixture private record absent")
	}
	body = bytes.Replace(body, []byte("state-test-secret"), []byte("state-test-FAKE!!"), 1)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	other, err := store.OpenState(t.Context(), state.Ref(), validate)
	if err == nil {
		other.Close()
		t.Fatal("corrupt state was accepted with the old reference")
	}
	view, err := state.Manifest()
	if err != nil || !bytes.Contains(view.Applied, []byte("state-test-secret")) {
		t.Fatal("disk damage rewrote a previously captured private state", err)
	}
	if _, _, err := store.CurrentMetadata(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state validation failure selected an unrelated legacy catalog", err)
	}
}

func TestStateManifestValidatorCannotApproveMutatedAliases(t *testing.T) {
	for _, mutation := range []struct {
		name string
		edit func(StateManifest)
	}{
		{"nested-raw-json", func(m StateManifest) { m.Authorization[bytes.Index(m.Authorization, []byte("strict"))] = 'x' }},
		{"logical-map", func(m StateManifest) { m.Bindings["first"] = "wan" }},
		{"route-slice", func(m StateManifest) { m.Routes[0].Outage = "wan" }},
		{"planned-choice-map", func(m StateManifest) { m.PoolChoices["automatic"] = "second" }},
		{"node-reference", func(m StateManifest) { m.Nodes.Generation = strings.Repeat("2", 64) }},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			store, manifest, validate := stateFixture(t)
			state, err := store.PrepareState(t.Context(), manifest, validate)
			if err != nil {
				t.Fatal(err)
			}
			defer state.Close()
			mutating := func(_ context.Context, m StateManifest, _ StateGraph) error { mutation.edit(m); return nil }
			for _, open := range []func() (*StateSnapshot, error){
				func() (*StateSnapshot, error) { return store.PrepareState(t.Context(), manifest, mutating) },
				func() (*StateSnapshot, error) { return store.OpenState(t.Context(), state.Ref(), mutating) },
			} {
				result, err := open()
				if result != nil || !errors.Is(err, ErrInvalidState) {
					if result != nil {
						result.Close()
					}
					t.Fatal("validator approved a document different from frozen state", err)
				}
			}
			view, err := state.Manifest()
			if err != nil || view.Bindings["first"] != "a" || view.Routes[0].Outage != "block" || view.PoolChoices["automatic"] != "first" {
				t.Fatal("rejected validator damaged an existing reader", err)
			}
		})
	}
}

func TestStateManifestReadBudgetsPrecedeCatalogChecksumIO(t *testing.T) {
	store, manifest, validate := stateFixture(t)
	state, err := store.PrepareState(t.Context(), manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	for _, metadata := range []bool{false, true} {
		ref := state.Ref()
		if metadata {
			ref.Metadata.Bytes = 4097
		} else {
			ref.Records.Bytes = maxStateBytes + 4101
		}
		other, err := store.OpenState(t.Context(), ref, validate)
		if other != nil || !errors.Is(err, ErrInvalidState) {
			if other != nil {
				other.Close()
			}
			t.Fatal("oversized descriptor reached checksum I/O instead of state admission", metadata, err)
		}
	}
}
