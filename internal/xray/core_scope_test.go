package xray

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestCapturedCorePublicationExitReceiptExcludesWithdrawalAndAPINonceChange(t *testing.T) {
	life, exit := context.WithCancel(t.Context())
	defer exit()
	admission, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	paths := &OwnedRuntime{ctx: life, coreID: "11111111111111111111111111111111", admissionStopped: make(chan struct{}), coreChanged: make(chan struct{}), changed: make(chan struct{})}
	scope, err := NewCoreScope(paths, admission, func(context.Context, string, ...string) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	publication := &ownedSwitchPublication{scope: scope, selection: &OwnedSelection{runtime: paths}}
	withdraw()
	if publication.BeforePublish() == nil {
		t.Fatal("withdrawn scope still admits publication")
	}
	select {
	case <-publication.CoreExited():
		t.Fatal("admission withdrawal became an actual exit receipt")
	default:
	}
	paths.markCoreChanged()
	select {
	case <-publication.CoreExited():
		t.Fatal("API nonce change became an actual exit receipt")
	default:
	}
	exit()
	select {
	case <-publication.CoreExited():
	default:
		t.Fatal("actual lifetime did not close publication exit receipt")
	}
}

func TestCapturedCoreScopeDoesNotMoveOldCommandsToReplacement(t *testing.T) {
	_, oldPaths := ownedSelectorFixture(t)
	_, newPaths := ownedSelectorFixture(t)
	oldGeneration, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	var oldCalls, newCalls atomic.Int32
	old, err := NewCoreScope(oldPaths, oldGeneration, func(context.Context, string, ...string) ([]byte, error) { oldCalls.Add(1); return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := NewCoreScope(newPaths, t.Context(), func(context.Context, string, ...string) ([]byte, error) { newCalls.Add(1); return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	withdraw()
	if _, err := old.Command(t.Context(), "ignored"); !errors.Is(err, context.Canceled) {
		t.Fatal("old transaction survived withdrawal", err)
	}
	if oldCalls.Load() != 0 || newCalls.Load() != 0 {
		t.Fatal("old transaction called a replaced core")
	}
	if _, err := fresh.Command(t.Context(), "ignored"); err != nil || newCalls.Load() != 1 {
		t.Fatal("new core scope unavailable", err)
	}
	if old.ID == fresh.ID {
		t.Fatal("embedded core reincarnation kept same identity")
	}
}

func TestCoreScopeWithdrawalCancelsOnlyAdmissionNotPathLifetime(t *testing.T) {
	_, paths := ownedSelectorFixture(t)
	lease, err := paths.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	generation, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	started := make(chan struct{})
	scope, err := NewCoreScope(paths, generation, func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := scope.Command(t.Context(), "ignored"); result <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("captured command did not start")
	}
	withdraw()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("old admission context not cancelled")
	}
	if paths.ctx.Err() != nil {
		t.Fatal("admission withdrawal ended live core lifetime")
	}
	lease.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := paths.WaitIdle(wait); err != nil {
		t.Fatal("old path cleanup could not finish", err)
	}
}

func TestCoreScopeConfirmsOnlyCommittedSelection(t *testing.T) {
	_, paths := ownedSelectorFixture(t)
	admission, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	scope, err := NewCoreScope(paths, admission, func(context.Context, string, ...string) ([]byte, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	const selector = "resproxy-main"
	body := ownedBare(t, 443, "")
	fingerprint, err := PathFingerprint(body)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := paths.BeginSelection(t.Context(), selector, "candidate", body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.ConfirmedSelection(t.Context(), selector); !errors.Is(err, ErrOwnedSelectionPending) {
		t.Fatal("uncommitted override became an active choice", err)
	}
	if err := pending.Commit(); err != nil {
		t.Fatal(err)
	}
	confirmed, err := scope.ConfirmedSelection(t.Context(), selector)
	if err != nil || confirmed.Node != "candidate" || confirmed.Fingerprint != fingerprint || confirmed.Tag != pending.SelectedTag() || confirmed.CoreID != scope.ID {
		t.Fatal("committed choice was not verified against the captured runtime", err)
	}
	withdraw()
	if _, err := scope.ConfirmedSelection(t.Context(), selector); !errors.Is(err, context.Canceled) {
		t.Fatal("withdrawn runtime remained visible to the preprobe", err)
	}
}
