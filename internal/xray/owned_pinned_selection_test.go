package xray

import (
	"context"
	"testing"
	"time"
)

func TestOwnedPinnedSelectionRetainsSharedRootWithoutLosingPrimaryIdentity(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	const primary, probe = "resproxy-main", "outbound-health-probe"
	first := commitOwned(t, runtime, primary, "A", 441)
	stateA := runtime.SelectionState(primary)
	source, err := runtime.Pin(first)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Release()
	// Public cached display text is not authority for the selected core tag.
	source.Tag = "block"
	tx, err := runtime.BeginPinnedSelection(t.Context(), probe, source)
	if err != nil {
		t.Fatal(err)
	}
	if tx.SelectedTag() != first {
		t.Fatal("mutable display tag redirected pinned selection")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	second := commitOwned(t, runtime, primary, "B", 442)
	source.Release()
	if actual, err := runtime.Current(t.Context(), probe); err != nil || actual != first {
		t.Fatal("auxiliary lost old root when primary moved", err)
	}
	if state := runtime.SelectionState(primary); state.Tag != second || state.Node != "B" {
		t.Fatal("probe changed primary logical selection")
	}
	if _, err := runtime.BeginPinnedSelection(t.Context(), probe, source); err == nil {
		t.Fatal("released source lease was reused")
	}
	restored, err := runtime.BeginExistingSelection(t.Context(), primary, first)
	if err != nil {
		t.Fatal("auxiliary did not keep original root restorable", err)
	}
	if err := restored.Commit(); err != nil {
		t.Fatal(err)
	}
	if state := runtime.SelectionState(primary); state.Node != stateA.Node || state.Fingerprint != stateA.Fingerprint {
		t.Fatal("auxiliary adoption overwrote original logical binding")
	}
	blockOwned(t, runtime, primary)
	blockOwned(t, runtime, probe)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("shared auxiliary root did not drain", err)
	}
}

func TestOwnedPinnedSelectionPreservesVerifiedPrimaryAndRefusesForeignBinding(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	const primary = "resproxy-main"
	first := commitOwned(t, runtime, primary, "A", 441)
	before := runtime.SelectionState(primary)
	lease, err := runtime.Pin(first)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	tx, err := runtime.BeginPinnedSelection(t.Context(), primary, lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if after := runtime.SelectionState(primary); after.Node != before.Node || after.Fingerprint != before.Fingerprint {
		t.Fatal("same-primary pinned adoption erased verified logical identity")
	}
	before = runtime.SelectionState(primary)
	other, err := runtime.Acquire(t.Context(), ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	if tx, err := runtime.BeginPinnedSelection(t.Context(), primary, other); err == nil || tx != nil {
		t.Fatal("unbound auxiliary adoption replaced a verified primary")
	}
	if after := runtime.SelectionState(primary); after != before {
		t.Fatal("rejected adoption changed primary state")
	}
	blockOwned(t, runtime, primary)
	lease.Release()
	other.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("rejected adoption leaked a retained reference", err)
	}
}
