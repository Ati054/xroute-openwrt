package xray

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOwnedManagerCurrentRestoreAndRetireNeverUseRawMutation(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	scope, err := NewCoreScope(runtime, t.Context(), engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager("unused", "unused", t.TempDir())
	manager.CoreScope = func() (*CoreScope, error) { return scope, nil }
	manager.Run = func(context.Context, string, ...string) ([]byte, error) {
		t.Error("owned operation used mutable/raw command runner")
		return nil, nil
	}
	const selector = "resproxy-main"
	if err := manager.Restore(t.Context(), selector, "block"); err != nil {
		t.Fatal(err)
	}
	first, err := manager.Switch(t.Context(), selector, "A", ownedBare(t, 441, ""))
	if err != nil {
		t.Fatal(err)
	}
	pinA, err := runtime.PinDNSPath(first.SelectedTag)
	if err != nil {
		t.Fatal(err)
	}
	defer pinA.Release()
	firstState := runtime.SelectionState(selector)
	if err := manager.Restore(t.Context(), selector, first.SelectedTag); err != nil {
		t.Fatal(err)
	}
	if same := runtime.SelectionState(selector); same.Node != firstState.Node || same.Fingerprint != firstState.Fingerprint {
		t.Fatal("same-tag restore lost verified logical selection")
	}
	second, err := manager.Switch(t.Context(), selector, "B", ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	pinB, err := runtime.PinDNSPath(second.SelectedTag)
	if err != nil {
		t.Fatal(err)
	}
	defer pinB.Release()
	if current, err := manager.Current(t.Context(), selector); err != nil || current != second.SelectedTag {
		t.Fatalf("wrong owned current: %q %v", current, err)
	}
	if err := manager.Retire(t.Context(), selector, first.SelectedTag); !errors.Is(err, ErrOwnedRetirementManaged) {
		t.Fatal("unmigrated cleanup was silently acknowledged", err)
	}
	if !pinA.Valid() {
		t.Fatal("legacy cleanup retired DNS owner")
	}
	if err := manager.Restore(t.Context(), selector, first.SelectedTag); err != nil {
		t.Fatal(err)
	}
	if current, err := manager.Current(t.Context(), selector); err != nil || current != first.SelectedTag {
		t.Fatalf("exact owned restore failed: %q %v", current, err)
	}
	if restored := runtime.SelectionState(selector); restored.Node != firstState.Node || restored.Fingerprint != firstState.Fingerprint {
		t.Fatal("retained-tag restore guessed or lost original logical identity")
	}
	if err := manager.Retire(t.Context(), selector, first.SelectedTag); err == nil {
		t.Fatal("selected root retirement accepted")
	}
	for _, foreign := range []string{"legacy-handler", "xroute-owned-" + strings.Repeat("0", 32) + "-0000000000000000"} {
		if err := manager.Restore(t.Context(), selector, foreign); err == nil {
			t.Fatal("foreign restore was accepted")
		}
	}
	if err := manager.Restore(t.Context(), selector, "block"); err != nil {
		t.Fatal(err)
	}
	pinA.Release()
	pinB.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("control compatibility retained roots", err)
	}
	if err := manager.Restore(t.Context(), selector, first.SelectedTag); err == nil {
		t.Fatal("expired physical tag was recreated")
	}
}
