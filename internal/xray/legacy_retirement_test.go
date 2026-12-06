package xray

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCapturedLegacyRetirementNeverRebindsToReplacementCore(t *testing.T) {
	oldLife, exitOld := context.WithCancel(t.Context())
	defer exitOld()
	admission, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	paths := &OwnedRuntime{ctx: oldLife, coreID: strings.Repeat("1", 32), admissionStopped: make(chan struct{}), coreChanged: make(chan struct{}), changed: make(chan struct{})}
	old := &fakeXray{selected: "old-tag"}
	scope, err := NewCoreScope(paths, admission, old.run)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager("xray", "127.0.0.1:1", t.TempDir())
	current := scope
	m.LegacyScope = func() (*CoreScope, error) { return current, nil }
	oldReleased, foreignReleased := 0, 0
	m.ReleaseOutbound = func(string) { oldReleased++ }
	result, err := m.BeginSwitch(t.Context(), "resproxy-main", "next", json.RawMessage(`{"protocol":"freedom"}`))
	if err != nil || !result.Changed || result.Publication == nil || result.Retirement == nil || result.Retirement.Tag() != "old-tag" {
		t.Fatal("legacy switch lost its captured cleanup", result, err)
	}
	if err := result.Retirement.Retire(t.Context()); err == nil || len(old.removed) != 0 {
		t.Fatal("uncommitted publication allowed retiring the old handler", err)
	}
	if err := result.Publication.Commit(); err != nil {
		t.Fatal(err)
	}
	foreign := &fakeXray{selected: "old-tag"}
	foreignPaths := &OwnedRuntime{ctx: t.Context(), coreID: strings.Repeat("2", 32), admissionStopped: make(chan struct{}), coreChanged: make(chan struct{}), changed: make(chan struct{})}
	current, err = NewCoreScope(foreignPaths, t.Context(), foreign.run)
	if err != nil {
		t.Fatal(err)
	}
	m.Run = foreign.run
	m.ReleaseOutbound = func(string) { foreignReleased++ }
	if selected, err := result.Retirement.Current(t.Context()); err != nil || selected != result.SelectedTag {
		t.Fatal("deferred cleanup borrowed the replacement selection", selected, err)
	}
	if err := result.Retirement.Retire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(old.removed) != 1 || old.removed[0] != "old-tag" || len(foreign.operations) != 0 || oldReleased != 1 || foreignReleased != 0 {
		t.Fatal("deferred cleanup touched replacement commands or callbacks", old.removed, foreign.operations, oldReleased, foreignReleased)
	}
	withdraw()
	if result.Retirement.BeforePublish() == nil {
		t.Fatal("withdrawn core still admits publication")
	}
	select {
	case <-result.Retirement.CoreExited():
		t.Fatal("withdrawal became actual core exit")
	default:
	}
	if _, err := result.Retirement.Current(t.Context()); err == nil {
		t.Fatal("withdrawn command was admitted")
	}
	exitOld()
	select {
	case <-result.Retirement.CoreExited():
	default:
		t.Fatal("captured exit receipt remained open")
	}
	if len(foreign.operations) != 0 {
		t.Fatal("stale cleanup reached replacement core")
	}
}

func TestCapturedLegacyRollbackKeepsOriginalObserverAndRefusesForeignSelection(t *testing.T) {
	for _, foreignSelection := range []bool{false, true} {
		name := "restore-original"
		if foreignSelection {
			name = "refuse-later-selection"
		}
		t.Run(name, func(t *testing.T) {
			paths := &OwnedRuntime{ctx: t.Context(), coreID: strings.Repeat("3", 32), admissionStopped: make(chan struct{}), coreChanged: make(chan struct{}), changed: make(chan struct{})}
			old := &fakeXray{selected: "old-tag"}
			scope, err := NewCoreScope(paths, t.Context(), old.run)
			if err != nil {
				t.Fatal(err)
			}
			m := NewManager("xray", "127.0.0.1:1", t.TempDir())
			m.LegacyScope = func() (*CoreScope, error) { return scope, nil }
			var observed []string
			m.RouteObserver = func() func(string, string) { return func(_ string, tag string) { observed = append(observed, tag) } }
			result, err := m.BeginSwitch(t.Context(), "resproxy-main", "next", json.RawMessage(`{"protocol":"freedom"}`))
			if err != nil {
				t.Fatal(err)
			}
			foreign := &fakeXray{selected: "old-tag"}
			m.Run = foreign.run
			m.RouteObserver = func() func(string, string) { t.Error("rollback borrowed replacement observer"); return nil }
			if foreignSelection {
				old.selected = "future-tag"
			}
			err = result.Publication.Rollback()
			if foreignSelection {
				if !errors.Is(err, ErrOwnedSelectionStale) || old.selected != "future-tag" {
					t.Fatal("rollback overwrote later selection", err, old.selected)
				}
				old.selected = result.SelectedTag
				if !errors.Is(result.Publication.Rollback(), ErrOwnedSelectionStale) {
					t.Fatal("stale rollback was revived")
				}
			} else if err != nil || old.selected != "old-tag" || len(observed) != 2 || observed[1] != "old-tag" {
				t.Fatal("rollback lost original core/observer", err, old.selected, observed)
			}
			if err := result.Publication.Commit(); err == nil {
				t.Fatal("commit accepted a started rollback")
			}
			if len(foreign.operations) != 0 {
				t.Fatal("rollback touched replacement core")
			}
		})
	}
}
