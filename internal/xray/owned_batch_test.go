package xray

import (
	"context"
	"errors"
	"testing"
)

func TestOwnedRouteBatchRetainsEverySelectorUntilDecision(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	ctx := t.Context()
	scope, err := NewCoreScope(runtime, ctx, func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("unexpected legacy command")
	})
	if err != nil {
		t.Fatal(err)
	}
	const main, probe = "resproxy-main", "outbound-health-probe"
	previousMain := commitOwned(t, runtime, main, "A", 441)
	previousProbe := commitOwned(t, runtime, probe, "B", 442)
	writePlan := func(stage func(OwnedRouteChoice) error) error {
		if err := stage(OwnedRouteChoice{Selector: main, Node: "C", Definition: ownedBare(t, 443, "")}); err != nil {
			return err
		}
		return stage(OwnedRouteChoice{Selector: probe, Node: "D", Definition: ownedBare(t, 444, "")})
	}
	batch, err := scope.BeginOwnedRouteBatch(ctx, func(stage func(OwnedRouteChoice) error) error {
		if err := writePlan(stage); err != nil {
			return err
		}
		return stage(OwnedRouteChoice{Selector: main, StaticTag: "block"})
	})
	if err == nil || batch == nil || batch.BeforePublish() == nil {
		t.Fatal("failed route plan could publish or lost its staged selectors", err)
	}
	if tags := batch.CommittedTags(); tags != nil {
		t.Fatal("provisional path exposed confirmed selector tags", tags)
	}
	for _, selector := range []string{main, probe} {
		if _, err := scope.ConfirmedSelection(ctx, selector); !errors.Is(err, ErrOwnedSelectionPending) {
			t.Fatal("part of a pending graph became independently visible", err)
		}
	}
	if err := batch.Rollback(); err != nil {
		t.Fatal(err)
	}
	if tags := batch.CommittedTags(); tags != nil {
		t.Fatal("rolled-back path exposed confirmed selector tags", tags)
	}
	for selector, previous := range map[string]string{main: previousMain, probe: previousProbe} {
		if current, err := scope.ConfirmedSelection(ctx, selector); err != nil || current.Tag != previous {
			t.Fatal("partial graph rollback did not restore the selected path", err)
		}
	}
	batch, err = scope.BeginOwnedRouteBatch(ctx, writePlan)
	if err != nil || batch == nil || batch.BeforePublish() != nil {
		t.Fatal("valid graph was not staged", err)
	}
	if err := batch.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := batch.Commit(); err != nil {
		t.Fatal("recovered graph commit was not idempotent", err)
	}
	tags := batch.CommittedTags()
	for selector, node := range map[string]string{main: "C", probe: "D"} {
		if current, err := scope.ConfirmedSelection(ctx, selector); err != nil || current.Node != node || tags[selector] != current.Tag {
			t.Fatal("committed graph lost the logical route binding", err)
		}
	}
}
