package xray

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func commitOwned(t *testing.T, runtime *OwnedRuntime, selector, node string, port int) string {
	t.Helper()
	transaction, err := runtime.BeginSelection(t.Context(), selector, node, ownedBare(t, port, ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	return transaction.SelectedTag()
}

func blockOwned(t *testing.T, runtime *OwnedRuntime, selector string) {
	t.Helper()
	transaction, err := runtime.BeginStaticSelection(t.Context(), selector, "block")
	if err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedTransactionRetainsPreviousUntilPublicationAndRollsBack(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const selector = "resproxy-main"
	previous := commitOwned(t, runtime, selector, "one", 441)
	tx, err := runtime.BeginSelection(t.Context(), selector, "two", ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	state := runtime.SelectionState(selector)
	if !state.Pending || state.Node != "one" || state.Tag != previous {
		t.Fatal("provisional publication replaced committed logical state", state)
	}
	old, err := command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "status", CoreID: runtime.CoreID(), Tag: previous})
	if err != nil || !old.Installed || old.State != "installed" {
		t.Fatal("previous path retired before persistence", old, err)
	}
	if other, err := runtime.BeginSelection(t.Context(), selector, "three", ownedBare(t, 443, "")); !errors.Is(err, ErrOwnedSelectionPending) || other != nil {
		t.Fatal("competing manager entered pending selector", err)
	}
	// A distinct selector remains usable; there is no network-wide mutation lock.
	blockOwned(t, runtime, "outbound-health-probe")
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if actual, err := runtime.Current(t.Context(), selector); err != nil || actual != previous {
		t.Fatal("failed persistence did not restore old route", actual, err)
	}
	if state := runtime.SelectionState(selector); state.Pending || state.Node != "one" {
		t.Fatal("rollback changed committed identity", state)
	}
	// Retrying the logical change works after the previous transaction completed.
	commitOwned(t, runtime, selector, "two", 442)
	blockOwned(t, runtime, selector)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("transaction leaked handlers or ancestor ownership", err)
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.used != 0 || len(runtime.selectors) != 0 {
		t.Fatal("selector controller charge leaked", runtime.used, len(runtime.selectors))
	}
}

type uncertainOwnedSelectionAPI struct {
	OwnedPathAPI
	loseSelect atomic.Bool
	failReads  atomic.Bool
	cancel     context.CancelFunc
}

func (a *uncertainOwnedSelectionAPI) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	if (request.Action == "current" || request.Action == "select-fence") && a.failReads.Load() {
		return command.PathControlResponse{}, status.Error(codes.Unavailable, "test read unavailable")
	}
	result, err := a.OwnedPathAPI.OwnedControl(ctx, request)
	if err == nil && request.Action == "select" && a.loseSelect.CompareAndSwap(true, false) {
		a.failReads.Store(true)
		if a.cancel != nil {
			a.cancel()
		}
		return command.PathControlResponse{}, status.Error(codes.Unavailable, "test acknowledgement lost")
	}
	return result, err
}

func TestOwnedTransactionLostPublicationAndReadbackRetainsBothForFreshRollback(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const selector = "resproxy-main"
	previous := commitOwned(t, runtime, selector, "old", 441)
	api := &uncertainOwnedSelectionAPI{OwnedPathAPI: engine.APIClient}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	api.cancel = cancel
	api.loseSelect.Store(true)
	runtime.api = api
	tx, err := runtime.BeginSelection(ctx, selector, "next", ownedBare(t, 442, ""))
	if !errors.Is(err, ErrOwnedSelectionUncertain) || tx == nil || ctx.Err() == nil {
		t.Fatal("fixture did not produce ambiguous cancelled publication", tx, err)
	}
	if err := tx.Commit(); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("uncertain publication could be committed", err)
	}
	if err := tx.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("unavailable readback claimed rollback", err)
	}
	for _, tag := range []string{previous, tx.SelectedTag()} {
		state, err := command.ControlOwnedPath(t.Context(), engine.conn, command.PathControlRequest{Action: "status", CoreID: runtime.CoreID(), Tag: tag})
		if err != nil || !state.Installed || state.State != "installed" {
			t.Fatal("uncertain transaction lost an owned path", state, err)
		}
	}
	api.failReads.Store(false)
	// Cleanup does not reuse the cancelled apply context, or re-read a mutable
	// supervisor and accidentally change a replacement core.
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if actual, err := runtime.Current(t.Context(), selector); err != nil || actual != previous {
		t.Fatal("recovered API did not restore the original path", actual, err)
	}
	blockOwned(t, runtime, selector)
	wait, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedTransactionLostAcknowledgementCanCommitConfirmedSelection(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	api := &lostOwnedAcknowledgement{OwnedPathAPI: engine.APIClient, action: "select"}
	runtime.api = api
	tx, err := runtime.BeginSelection(t.Context(), "resproxy-main", "one", ownedBare(t, 443, ""))
	if err != nil || !api.lost.Load() {
		t.Fatal("same-core readback did not recover lost acknowledgement", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal("commit retry was not idempotent", err)
	}
	// Completed Rollback must not undo a later selection.
	newTag := commitOwned(t, runtime, "resproxy-main", "two", 444)
	if err := tx.Rollback(t.Context()); err == nil {
		t.Fatal("rollback of committed transaction accepted")
	}
	if actual, err := runtime.Current(t.Context(), "resproxy-main"); err != nil || actual != newTag {
		t.Fatal("finished transaction undid newer selection", actual, err)
	}
	blockOwned(t, runtime, "resproxy-main")
}

func TestOwnedTransactionUnchangedSelectionDoesNotRetireItsRoot(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	first := commitOwned(t, runtime, "resproxy-main", "one", 443)
	second := commitOwned(t, runtime, "resproxy-main", "one", 443)
	if first != second {
		t.Fatal("unchanged path created a different incarnation", first, second)
	}
	if pin, err := runtime.Pin(first); err != nil {
		t.Fatal("unchanged publication retired selected root", err)
	} else {
		pin.Release()
	}
	blockOwned(t, runtime, "resproxy-main")
}
