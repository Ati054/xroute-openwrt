package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type delayedOwnedSelectionAPI struct {
	OwnedPathAPI
	delay atomic.Bool
	allow chan struct{}
	done  chan error
}

func (a *delayedOwnedSelectionAPI) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	if request.Action == "select" && a.delay.CompareAndSwap(true, false) {
		// Model a request which has not reached the server, despite a client
		// transport error. Readback can still report the previous target.
		go func() {
			<-a.allow
			delivery, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, err := a.OwnedPathAPI.OwnedControl(delivery, request)
			a.done <- err
		}()
		return command.PathControlResponse{}, status.Error(codes.Unavailable, "test select delivery delayed")
	}
	return a.OwnedPathAPI.OwnedControl(ctx, request)
}

func TestOwnedTransactionFenceRejectsSelectDeliveredAfterRollbackDecision(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const selector = "resproxy-main"
	old := commitOwned(t, runtime, selector, "one", 441)
	api := &delayedOwnedSelectionAPI{OwnedPathAPI: engine.APIClient, allow: make(chan struct{}), done: make(chan error, 1)}
	api.delay.Store(true)
	runtime.api = api
	tx, err := runtime.BeginSelection(t.Context(), selector, "two", ownedBare(t, 442, ""))
	if tx != nil || status.Code(err) != codes.Unavailable {
		t.Fatal("fenced unexecuted select was not safely cancelled", tx, err)
	}
	// A newer publication may now proceed. The old late request must never
	// resurrect its candidate, including an A -> B -> A selector cycle.
	blockOwned(t, runtime, selector)
	commitOwned(t, runtime, selector, "one", 441)
	close(api.allow)
	if err := <-api.done; status.Code(err) != codes.Aborted {
		t.Fatal("late selection crossed its terminal fence", err)
	}
	actual, err := runtime.Current(t.Context(), selector)
	state := runtime.SelectionState(selector)
	if err != nil || actual != state.Tag || state.Node != "one" || state.Pending {
		t.Fatal("late select changed the current binding", old, actual, state, err)
	}
	blockOwned(t, runtime, selector)
}

func TestOwnedTransactionFenceRejectsLateRollbackBeforeFinalizing(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const selector = "resproxy-main"
	old := commitOwned(t, runtime, selector, "one", 441)
	tx, err := runtime.BeginSelection(t.Context(), selector, "two", ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	api := &delayedOwnedSelectionAPI{OwnedPathAPI: engine.APIClient, allow: make(chan struct{}), done: make(chan error, 1)}
	api.delay.Store(true)
	runtime.api = api
	if err := tx.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("unexecuted rollback was reported completed", err)
	}
	close(api.allow)
	if err := <-api.done; status.Code(err) != codes.Aborted {
		t.Fatal("late rollback was not fenced", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal("fresh rollback did not recover", err)
	}
	if actual, err := runtime.Current(t.Context(), selector); err != nil || actual != old {
		t.Fatal("rollback lost the previous binding", actual, err)
	}
	blockOwned(t, runtime, selector)
}

func TestOwnedTransactionRollbackAdoptsPreviousWithoutStrandingSelectedRoot(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	const selector = "resproxy-main"
	previous, err := runtime.Acquire(t.Context(), ownedBare(t, 441, ""))
	if err != nil {
		t.Fatal(err)
	}
	before, err := runtime.Current(t.Context(), selector)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.SelectFrom(t.Context(), selector, before, previous.Tag); err != nil {
		t.Fatal(err)
	}
	tx, err := runtime.BeginSelection(t.Context(), selector, "next", ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	previous.Release()
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	state := runtime.SelectionState(selector)
	if state.Tag != previous.Tag || state.Pending {
		t.Fatal("rollback lost adopted selector owner", state)
	}
	pin, err := runtime.Pin(previous.Tag)
	if err != nil {
		t.Fatal("selected previous handler was stranded in retirement", err)
	}
	pin.Release()
	blockOwned(t, runtime, selector)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedTransactionStaticPendingIsNotIdle(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	tx, err := runtime.BeginStaticSelection(t.Context(), "resproxy-main", "direct-wan")
	if err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runtime.WaitIdle(wait); !errors.Is(err, context.Canceled) {
		t.Fatal("pending static transaction was mistaken for an idle runtime", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := runtime.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedTransactionFingerprintIgnoresSerializationFormatting(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	a := json.RawMessage(`{"protocol":"freedom","settings":{}}`)
	b := json.RawMessage("{\n \"settings\": {}, \"tag\": \"irrelevant\", \"protocol\": \"freedom\"\n}")
	one, err := runtime.BeginSelection(t.Context(), "resproxy-main", "one", a)
	if err != nil {
		t.Fatal(err)
	}
	if err := one.Commit(); err != nil {
		t.Fatal(err)
	}
	first := runtime.SelectionState("resproxy-main")
	two, err := runtime.BeginSelection(t.Context(), "resproxy-main", "one", b)
	if err != nil {
		t.Fatal(err)
	}
	if err := two.Commit(); err != nil {
		t.Fatal(err)
	}
	second := runtime.SelectionState("resproxy-main")
	if first.Tag != second.Tag || first.Fingerprint != second.Fingerprint {
		t.Fatal("formatting changed the runtime identity", first, second)
	}
	blockOwned(t, runtime, "resproxy-main")
}
