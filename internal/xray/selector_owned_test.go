package xray

import (
	"context"
	"errors"
	"testing"
)

func TestOwnedTransactionManagerSwitchKeepsWANAndPrimaryInOnePublication(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	scope, err := NewCoreScope(runtime, t.Context(), engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	const primary, aux = "resproxy-main", "outbound-health-probe"
	failed, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "block", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := failed.Commit(); err != nil {
		t.Fatal(err)
	}
	binding := OwnedPolicyBinding{Generation: "current-policy", Auxiliary: aux}
	manager := &Manager{
		CoreScope: func() (*CoreScope, error) { return scope, nil },
		OwnedPolicy: func(selector string) OwnedPolicyBinding {
			if selector != primary {
				return OwnedPolicyBinding{}
			}
			return binding
		},
	}
	result, err := manager.BeginSwitch(t.Context(), primary, "next", ownedBare(t, 441, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{primary, aux} {
		actual, err := runtime.Current(t.Context(), selector)
		if err != nil || actual != result.SelectedTag || !runtime.SelectionState(selector).Pending {
			t.Fatalf("%s was outside the pending switch: %q, %v", selector, actual, err)
		}
	}
	binding.Generation = "newer-policy"
	if err := result.Publication.(interface{ BeforePublish() error }).BeforePublish(); !errors.Is(err, ErrOwnedSelectionStale) {
		t.Fatal("publication accepted a changed policy", err)
	}
	if err := result.Publication.Rollback(); err != nil {
		t.Fatal(err)
	}
	for selector, target := range map[string]string{primary: "block", aux: "direct-wan"} {
		actual, err := runtime.Current(t.Context(), selector)
		if err != nil || actual != target || runtime.SelectionState(selector).Pending {
			t.Fatalf("%s did not restore %q: %q, %v", selector, target, actual, err)
		}
	}
	if result, err := manager.BeginSwitch(t.Context(), aux, "next", ownedBare(t, 442, "")); !errors.Is(err, ErrOwnedSelectionStale) || result.Publication != nil {
		t.Fatal("unknown policy was treated as an independent selector", err)
	}
}

func TestOwnedTransactionManagerRollbackKeepsCapturedCoreAndFreshContext(t *testing.T) {
	engine, old := ownedSelectorFixture(t)
	_, replacement := ownedSelectorFixture(t)
	oldScope, err := NewCoreScope(old, t.Context(), engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	newScope, err := NewCoreScope(replacement, t.Context(), engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	current := oldScope
	manager := &Manager{CoreScope: func() (*CoreScope, error) { return current, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	result, err := manager.BeginSwitch(ctx, "resproxy-main", "one", ownedBare(t, 443, ""))
	if err != nil || result.Publication == nil {
		t.Fatal(result, err)
	}
	cancel()
	current = newScope
	if err := result.Publication.Rollback(); err != nil {
		t.Fatal(err)
	}
	if actual, err := old.Current(t.Context(), "resproxy-main"); err != nil || actual != result.PreviousTag {
		t.Fatal("old core was not rolled back", actual, err)
	}
	if actual, err := replacement.Current(t.Context(), "resproxy-main"); err != nil || actual != "" {
		t.Fatal("rollback touched replacement core", actual, err)
	}
}
