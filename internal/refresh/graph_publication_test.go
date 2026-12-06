package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
)

func TestCommitGraphInteractiveReusesStagedCandidate(t *testing.T) {
	ctx := t.Context()
	store := generation.Store{Root: t.TempDir()}
	connections := connectioncatalog.Store{Root: store.ConnectionsRoot(), Admit: func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{}, generation.ErrInvalidState
	}}
	ref, err := connections.Build(ctx, connectioncatalog.Draft{Targets: []connectioncatalog.Target{{
		Source: connectioncatalog.LocalSource, Graph: connectiongraph.Target{ID: "wan", Kind: connectiongraph.WAN, TCP: true, UDP: true},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	validate := func(context.Context, generation.StateManifest, generation.StateGraph) error { return nil }
	empty := json.RawMessage(`{}`)
	manifest := generation.StateManifest{Schema: generation.StateSchema, Connections: ref, Applied: empty, Resolved: empty,
		Capture: empty, Authorization: empty, Assets: empty, Bindings: connectioncatalog.Bindings{"wan": "wan"},
		Routes: []generation.StateRoute{{Policy: "common", Target: "wan", Outage: "wan"}}}
	previous, err := store.PrepareState(ctx, manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	head, err := store.CaptureStateHead()
	if err != nil {
		t.Fatal(err)
	}
	publish, err := store.NewStatePublication(head, previous)
	if err != nil {
		t.Fatal(err)
	}
	defer publish.Close()
	head, err = publish.Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Previous = head.StateID()
	manifest.Applied = json.RawMessage(`{"new":true}`)
	candidate, err := store.PrepareState(ctx, manifest, validate)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	service := Service{Store: store}
	defer service.Close()
	restoreCount := 0
	stageErr := errors.New("candidate connection failed to load")
	exited := make(chan struct{})
	defer close(exited)
	_, err = service.CommitGraph(ctx, head, previous, candidate, func(context.Context, *generation.StateSnapshot) (GraphRuntimePublication, error) {
		return &testSwitchPublication{coreExited: exited, rollback: func() error { restoreCount++; return nil }}, stageErr
	})
	if !errors.Is(err, ErrGraphActivationRejected) || !errors.Is(err, stageErr) || restoreCount != 1 {
		t.Fatalf("failed activation lost its verified rollback: %v, restored %d times", err, restoreCount)
	}

	// Pruning takes the real pointer lock before invoking the validator.
	entered, release := make(chan struct{}), make(chan struct{})
	var stopped sync.Once
	releasePrune := func() { stopped.Do(func() { close(release) }) }
	defer releasePrune()
	pruned := make(chan error, 1)
	var hold sync.Once
	go func() {
		pruned <- store.PruneState(ctx, func(context.Context, generation.StateManifest, generation.StateGraph) error {
			hold.Do(func() {
				close(entered)
				<-release
			})
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-pruned:
		t.Fatalf("pruning failed to take the head lock: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	activated := 0
	activate := func(_ context.Context, got *generation.StateSnapshot) (GraphRuntimePublication, error) {
		activated++
		if got != candidate {
			t.Fatal("runtime did not receive the original staged candidate")
		}
		return &testSwitchPublication{coreExited: exited, commit: func() error { return nil }, rollback: func() error { return nil }}, nil
	}
	if _, err := service.CommitGraph(ctx, head, previous, candidate, activate); !errors.Is(err, generation.ErrStateBusy) || activated != 0 {
		t.Fatalf("ordinary publication did not fail fast before activation: activations=%d err=%v", activated, err)
	}
	timer := time.AfterFunc(90*time.Millisecond, releasePrune)
	defer timer.Stop()
	actual, err := service.CommitGraphInteractive(ctx, head, previous, candidate, activate)
	if err != nil || activated != 1 || actual.StateID() != candidate.Ref().Generation {
		t.Fatalf("interactive publication did not activate the same candidate once: activations=%d err=%v", activated, err)
	}
	if err := <-pruned; err != nil {
		t.Fatal(err)
	}
	if _, err := service.CommitGraphInteractive(ctx, head, previous, candidate, activate); !errors.Is(err, generation.ErrStateConflict) || activated != 1 {
		t.Fatalf("interactive publication accepted a superseded head: activations=%d err=%v", activated, err)
	}
}

func TestWaitForGraphHeadStopsOnConflictHardErrorOrCancellation(t *testing.T) {
	hard := errors.New("head cannot be read")
	for _, tc := range []struct {
		name string
		errs []error
		want error
	}{
		{name: "hard", errs: []error{hard}, want: hard},
		{name: "busy then hard", errs: []error{generation.ErrStateBusy, hard}, want: hard},
		{name: "busy then different token", errs: []error{generation.ErrStateBusy, generation.ErrStateConflict}, want: generation.ErrStateConflict},
		{name: "busy then expected token", errs: []error{generation.ErrStateBusy, nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := waitForGraphHead(t.Context(), func() error {
				if calls == len(tc.errs) {
					t.Fatal("retried a terminal head result")
				}
				err := tc.errs[calls]
				calls++
				return err
			})
			if !errors.Is(err, tc.want) || calls != len(tc.errs) {
				t.Fatalf("unexpected retry result: calls=%d err=%v", calls, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	err := waitForGraphHead(ctx, func() error {
		calls++
		cancel()
		return generation.ErrStateBusy
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("canceled publication did not release its candidate promptly: calls=%d err=%v", calls, err)
	}
}
