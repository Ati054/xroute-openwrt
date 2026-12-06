package xray

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestSharedPathParentsSurviveProbeRetirementAndFailedInstall(t *testing.T) {
	first := pathFixture(t, "transit.example.test", "")
	second := pathFixture(t, "exit.example.test", first.Tag)
	live := map[string]bool{}
	failTag := ""
	ops := PathOperations{
		Drained: func(context.Context, string) (bool, error) { return true, nil },
		Present: func(_ context.Context, tag string) (bool, error) { return live[tag], nil },
		Add: func(_ context.Context, tag string, _ json.RawMessage) error {
			if tag == failTag {
				return errors.New("PRIVATE")
			}
			live[tag] = true
			return nil
		},
		Remove: func(_ context.Context, tag string) error { delete(live, tag); return nil },
	}
	for _, root := range []string{"active", "probe"} {
		if _, err := AcquirePath(t.Context(), t.Name(), root, []PathHandler{first}, ops); err != nil {
			t.Fatal(err)
		}
	}
	if err := ReleasePath(t.Context(), t.Name(), "probe", ops); err != nil || !live[first.Tag] {
		t.Fatal("probe retirement killed active transit", err)
	}
	failTag = second.Tag
	if _, err := AcquirePath(t.Context(), t.Name(), "replacement", []PathHandler{first, second}, ops); err == nil || !live[first.Tag] {
		t.Fatal("failed replacement lost active transit")
	}
	if err := ReleasePath(t.Context(), t.Name(), "active", ops); err != nil || len(live) != 0 {
		t.Fatal("last owner leaked transit", err)
	}
}

func TestPathLostAcknowledgementsUseReadbackAndUncertainCleanupStopsGrowth(t *testing.T) {
	first := pathFixture(t, "first.example.test", "")
	second := pathFixture(t, "second.example.test", first.Tag)
	live := map[string]bool{}
	adds := 0
	removeBlocked := false
	ops := PathOperations{
		Drained: func(context.Context, string) (bool, error) { return true, nil },
		Present: func(_ context.Context, tag string) (bool, error) { return live[tag], nil },
		Add: func(_ context.Context, tag string, _ json.RawMessage) error {
			adds++
			live[tag] = true
			return errors.New("acknowledgement lost")
		},
		Remove: func(_ context.Context, tag string) error {
			if removeBlocked {
				return errors.New("unavailable")
			}
			delete(live, tag)
			return errors.New("acknowledgement lost")
		},
	}
	rollback, err := AcquirePath(t.Context(), t.Name(), "probe", []PathHandler{first}, ops)
	if err != nil || adds != 1 {
		t.Fatal("confirmed add was repeated or rejected", err)
	}
	removeBlocked = true
	if err := rollback(); err == nil || !live[first.Tag] {
		t.Fatal("uncertain cleanup discarded ownership")
	}
	if _, err := AcquirePath(t.Context(), t.Name(), "new", []PathHandler{second}, ops); err == nil || adds != 1 {
		t.Fatal("failed cleanup admitted more handlers")
	}
	removeBlocked = false
	if err := ReleasePath(t.Context(), t.Name(), "probe", ops); err != nil || len(live) != 0 {
		t.Fatal("cleanup could not recover", err)
	}
}

func TestPathLookupRemovalIsNotProofOfDrain(t *testing.T) {
	parent := pathFixture(t, "transit.example.test", "")
	live := map[string]bool{}
	drained := false
	ops := PathOperations{
		Drained: func(context.Context, string) (bool, error) { return drained, nil },
		Present: func(_ context.Context, tag string) (bool, error) { return live[tag], nil },
		Add:     func(_ context.Context, tag string, _ json.RawMessage) error { live[tag] = true; return nil },
		Remove:  func(_ context.Context, tag string) error { delete(live, tag); return nil },
	}
	if _, err := AcquirePath(t.Context(), t.Name(), "retired-root", []PathHandler{parent}, ops); err != nil {
		t.Fatal(err)
	}
	// The root is already absent from the lookup table. Existing sessions
	// still hold it, and can require this transit until actual core drain.
	if err := ReleasePath(t.Context(), t.Name(), "retired-root", ops); err == nil || !live[parent.Tag] {
		t.Fatal("lookup absence released a live transit")
	}
	drained = true
	if err := ReleasePath(t.Context(), t.Name(), "retired-root", ops); err != nil || len(live) != 0 {
		t.Fatal("completed drain did not release transit", err)
	}
}
