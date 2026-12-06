package connectioncatalog

import (
	"errors"
	"testing"
)

func TestBindingsRejectOrphansAndIncompatiblePoolSelections(t *testing.T) {
	_, snapshot := openFixture(t, fixture())
	bindings := Bindings{"direct": "wan", "first": "a", "second": "b", "automatic": "pool"}
	for _, test := range []struct {
		name     string
		bindings Bindings
		choices  map[string]string
	}{
		{"missing-target", Bindings{"removed": "absent"}, nil},
		{"missing-pool-selection", bindings, nil},
		{"foreign-member", bindings, map[string]string{"automatic": "direct"}},
		{"deleted-member", bindings, map[string]string{"automatic": "absent"}},
		{"not-a-pool", bindings, map[string]string{"first": "second"}},
		{"contradictory-aliases", Bindings{"first": "a", "second": "b", "one": "pool", "two": "pool"}, map[string]string{"one": "first", "two": "second"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := snapshot.ResolveBindings(test.bindings, test.choices); !errors.Is(err, ErrInvalid) {
				t.Fatal("ambiguous or orphaned binding was admitted", err)
			}
		})
	}
	for _, member := range []string{"first", "second", ""} {
		targets, choices, err := snapshot.ResolveBindings(bindings, map[string]string{"automatic": member})
		if err != nil || len(targets) != 4 || len(choices) != 1 || choices["pool"] != bindings[member] {
			t.Fatal("valid selection changed identity", member, choices, err)
		}
		// Neither callers nor another operation can mutate the captured graph.
		pool := targets["automatic"]
		pool.Members[0] = "wan"
		bindingsCopy := bindings["first"]
		bindings["first"] = "wan"
		if targets["first"].ID != "a" {
			t.Fatal("caller changed a captured target")
		}
		bindings["first"] = bindingsCopy
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := snapshot.ResolveBindings(bindings, map[string]string{"automatic": "first"}); !errors.Is(err, ErrClosed) {
		t.Fatal("closed snapshot accepted bindings", err)
	}
}
