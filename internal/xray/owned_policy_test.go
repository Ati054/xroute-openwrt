package xray

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type policySelectionAPI struct {
	OwnedPathAPI
	mu                   sync.Mutex
	selects              []command.PathControlRequest
	failSelector         string
	failNext, denyFences atomic.Bool
	denyPrimaryFence     atomic.Bool
}

func (a *policySelectionAPI) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	if request.Action == "select-fence" && (a.denyFences.Load() || request.Selector == "resproxy-main" && a.denyPrimaryFence.Load()) {
		return command.PathControlResponse{}, status.Error(codes.Unavailable, "test fence unavailable")
	}
	if request.Action == "select" {
		a.mu.Lock()
		a.selects = append(a.selects, request)
		a.mu.Unlock()
		if request.Selector == a.failSelector && a.failNext.CompareAndSwap(true, false) {
			result, err := a.OwnedPathAPI.OwnedControl(ctx, request)
			if err != nil {
				return result, err
			}
			a.denyFences.Store(true)
			return command.PathControlResponse{}, status.Error(codes.Unavailable, "test acknowledgement lost")
		}
	}
	return a.OwnedPathAPI.OwnedControl(ctx, request)
}

func TestOwnedPolicySelectionRestoredAuxiliaryRemainsPendingUntilPrimaryRestores(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary, aux = "resproxy-main", "outbound-health-probe"
	first, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "A", ownedBare(t, 441, ""), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient, failSelector: primary}
	api.failNext.Store(true)
	runtime.api = api
	group, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "B", ownedBare(t, 442, ""), false)
	if group == nil || !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal(err)
	}
	api.denyFences.Store(false)
	api.denyPrimaryFence.Store(true)
	if err := group.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal(err)
	}
	if actual, err := runtime.Current(t.Context(), aux); err != nil || actual != first.SelectedTag() {
		t.Fatal("auxiliary did not restore before the failing primary fence", actual, err)
	}
	if !runtime.SelectionState(aux).Pending || !runtime.SelectionState(primary).Pending {
		t.Fatal("restored auxiliary released its slot before group completion")
	}
	if tx, err := runtime.BeginStaticSelection(t.Context(), aux, "direct-wan"); tx != nil || !errors.Is(err, ErrOwnedSelectionPending) {
		t.Fatal("standalone auxiliary writer bypassed pending primary restore", err)
	}
	api.denyPrimaryFence.Store(false)
	if err := group.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	blockOwned(t, runtime, primary)
	blockOwned(t, runtime, aux)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func (a *policySelectionAPI) takeSelects() []command.PathControlRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	result := append([]command.PathControlRequest(nil), a.selects...)
	a.selects = nil
	return result
}

func TestOwnedPolicySelectionOrdersWANAuthorizationAndRecovery(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary, aux = "resproxy-main", "outbound-health-probe"
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient}
	runtime.api = api
	change := func(node string, port int, outage bool) *OwnedPolicySelection {
		t.Helper()
		group, err := runtime.BeginPolicySelection(t.Context(), primary, aux, node, ownedBare(t, port, ""), outage)
		if err != nil {
			t.Fatal(err)
		}
		if !runtime.SelectionState(primary).Pending || !runtime.SelectionState(aux).Pending {
			t.Fatal("group exposed a completed primary before local commit")
		}
		if err := group.Commit(); err != nil {
			t.Fatal(err)
		}
		return group
	}
	first := change("A", 441, false)
	oldPin, err := runtime.Pin(first.SelectedTag())
	if err != nil {
		t.Fatal(err)
	}
	defer oldPin.Release()
	api.takeSelects()
	change("block", 0, false)
	for _, request := range api.takeSelects() {
		if request.Tag == "direct-wan" {
			t.Fatal("incomplete outage authorized WAN")
		}
	}
	change("block", 0, true)
	requests := api.takeSelects()
	if len(requests) != 2 || requests[0].Selector != primary || requests[0].Tag != "block" || requests[1].Selector != aux || requests[1].Tag != "direct-wan" {
		t.Fatal("WAN was not enabled after a confirmed blocked primary", requests)
	}
	recovered := change("B", 442, false)
	requests = api.takeSelects()
	if len(requests) != 2 || requests[0].Selector != aux || requests[0].Tag != recovered.SelectedTag() || requests[1].Selector != primary {
		t.Fatal("recovery changed primary before leaving auxiliary WAN", requests)
	}
	if state := runtime.SelectionState(primary); state.Node != "B" || state.Fingerprint == "" || state.Pending {
		t.Fatal("group lost primary logical identity", state)
	}
	if check, err := runtime.Pin(first.SelectedTag()); err != nil {
		t.Fatal("old explicit owner was retired by group commit", err)
	} else {
		check.Release()
	}
	blockOwned(t, runtime, primary)
	blockOwned(t, runtime, aux)
	oldPin.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("policy ownership did not drain", err)
	}
}

func TestOwnedPolicySelectionUncertainSecondCASRetainsWholeGroup(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary, aux = "resproxy-main", "outbound-health-probe"
	first, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "A", ownedBare(t, 441, ""), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	before := runtime.SelectionState(primary)
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient, failSelector: primary}
	api.failNext.Store(true)
	runtime.api = api
	group, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "B", ownedBare(t, 442, ""), false)
	if group == nil || !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("lost second CAS did not retain group", err)
	}
	if err := group.Commit(); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("uncertain group committed", err)
	}
	if err := group.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("failed auxiliary fence was ignored", err)
	}
	if !runtime.SelectionState(primary).Pending || !runtime.SelectionState(aux).Pending {
		t.Fatal("uncertain rollback released a publication slot")
	}
	if next, err := runtime.BeginSelection(t.Context(), primary, "C", ownedBare(t, 443, "")); next != nil || !errors.Is(err, ErrOwnedSelectionPending) {
		t.Fatal("next primary publication bypassed pending auxiliary rollback", err)
	}
	for _, tag := range []string{before.Tag, group.SelectedTag()} {
		pin, err := runtime.Pin(tag)
		if err != nil {
			t.Fatal("uncertain group lost old or new path", err)
		}
		pin.Release()
	}
	api.takeSelects()
	api.denyFences.Store(false)
	if err := group.Rollback(t.Context()); err != nil {
		t.Fatal("exact group did not reconcile", err)
	}
	requests := api.takeSelects()
	if len(requests) != 2 || requests[0].Selector != aux || requests[1].Selector != primary {
		t.Fatal("rollback released primary before restoring auxiliary", requests)
	}
	for _, selector := range []string{primary, aux} {
		if actual, err := runtime.Current(t.Context(), selector); err != nil || actual != before.Tag {
			t.Fatal("rollback did not restore both exact roots", selector, actual, err)
		}
	}
	if state := runtime.SelectionState(primary); !sameOwnedLogicalSelection(state, before) || state.Revision <= before.Revision {
		t.Fatal("rollback lost logical binding", state, before)
	}
	blockOwned(t, runtime, primary)
	blockOwned(t, runtime, aux)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("policy group leaked roots", err)
	}
}

func TestOwnedPolicySelectionRollbackToWANRestoresBlockedPrimaryBeforeAuxiliary(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary, aux = "resproxy-main", "outbound-health-probe"
	outage, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "block", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := outage.Commit(); err != nil {
		t.Fatal(err)
	}
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient, failSelector: primary}
	api.failNext.Store(true)
	runtime.api = api
	recovery, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "B", ownedBare(t, 442, ""), false)
	if recovery == nil || !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("lost recovery activation did not retain group", err)
	}
	// Recovery has applied B to both selectors. Its rollback must first put
	// the primary back in block, even when the later auxiliary ACK is lost.
	api.takeSelects()
	api.denyFences.Store(false)
	api.failSelector = aux
	api.failNext.Store(true)
	if err := recovery.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("lost auxiliary rollback was acknowledged", err)
	}
	requests := api.takeSelects()
	if len(requests) != 2 || requests[0].Selector != primary || requests[0].Tag != "block" || requests[1].Selector != aux || requests[1].Tag != "direct-wan" {
		t.Fatal("rollback authorized WAN before blocked primary", requests)
	}
	if actual, err := runtime.Current(t.Context(), primary); err != nil || actual != "block" {
		t.Fatal("WAN rollback left the primary on a proxy", actual, err)
	}
	if !runtime.SelectionState(primary).Pending || !runtime.SelectionState(aux).Pending {
		t.Fatal("partly restored group released its primary slot")
	}
	if next, err := runtime.BeginSelection(t.Context(), primary, "C", ownedBare(t, 443, "")); next != nil || !errors.Is(err, ErrOwnedSelectionPending) {
		t.Fatal("publication passed a still-pending WAN restoration", err)
	}
	api.denyFences.Store(false)
	if err := recovery.Rollback(t.Context()); err != nil {
		t.Fatal("rollback did not reconcile exact previous WAN authorization", err)
	}
	if actual, err := runtime.Current(t.Context(), aux); err != nil || actual != "direct-wan" {
		t.Fatal("original authorized outage was not restored", actual, err)
	}
	blockOwned(t, runtime, primary)
	blockOwned(t, runtime, aux)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("failed recovery retained its proxy path", err)
	}
}

func TestOwnedPolicySelectionCannotCommitAfterPartialRollback(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary, aux = "resproxy-main", "outbound-health-probe"
	first, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "A", ownedBare(t, 441, ""), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	before := runtime.SelectionState(primary)
	group, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "B", ownedBare(t, 442, ""), false)
	if err != nil {
		t.Fatal(err)
	}
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient, failSelector: primary}
	api.failNext.Store(true)
	runtime.api = api
	if err := group.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("lost rollback was acknowledged", err)
	}
	if actual, err := runtime.Current(t.Context(), primary); err != nil || actual != before.Tag {
		t.Fatal("fault did not apply previous actual route", actual, err)
	}
	if err := group.Commit(); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("commit reversed a started rollback and recorded a stale target", err)
	}
	if !runtime.SelectionState(primary).Pending || !runtime.SelectionState(aux).Pending {
		t.Fatal("rejected commit released pending group")
	}
	api.denyFences.Store(false)
	if err := group.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if state := runtime.SelectionState(primary); !sameOwnedLogicalSelection(state, before) || state.Revision <= before.Revision {
		t.Fatal("rollback lost prior logical route", state, before)
	}
	blockOwned(t, runtime, primary)
	blockOwned(t, runtime, aux)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedTransactionCannotCommitAfterRollbackLostAcknowledgement(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary = "resproxy-main"
	commitOwned(t, runtime, primary, "A", 441)
	before := runtime.SelectionState(primary)
	tx, err := runtime.BeginSelection(t.Context(), primary, "B", ownedBare(t, 442, ""))
	if err != nil {
		t.Fatal(err)
	}
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient, failSelector: primary}
	api.failNext.Store(true)
	runtime.api = api
	if err := tx.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal(err)
	}
	if actual, err := runtime.Current(t.Context(), primary); err != nil || actual != before.Tag {
		t.Fatal("fault did not apply previous actual route", actual, err)
	}
	if err := tx.Commit(); !errors.Is(err, ErrOwnedSelectionUncertain) {
		t.Fatal("commit accepted a transaction with a started uncertain rollback", err)
	}
	api.denyFences.Store(false)
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if state := runtime.SelectionState(primary); !sameOwnedLogicalSelection(state, before) || state.Revision <= before.Revision {
		t.Fatal(state, before)
	}
	blockOwned(t, runtime, primary)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func sameOwnedLogicalSelection(a, b OwnedSelectionState) bool {
	a.Revision = b.Revision
	return a == b
}

func TestOwnedPolicySelectionPrepareFailureLeavesLiveAndLogicalRouteUnchanged(t *testing.T) {
	engine, runtime := ownedSelectorFixture(t)
	const primary = "resproxy-main"
	commitOwned(t, runtime, primary, "A", 441)
	before := runtime.SelectionState(primary)
	api := &policySelectionAPI{OwnedPathAPI: engine.APIClient}
	runtime.api = api
	group, err := runtime.BeginPolicySelection(t.Context(), primary, "missing-policy-auxiliary", "B", ownedBare(t, 442, ""), false)
	if group != nil || err == nil {
		t.Fatal("missing auxiliary was admitted", err)
	}
	if requests := api.takeSelects(); len(requests) != 0 {
		t.Fatal("preparation failure mutated live routing", requests)
	}
	if actual, err := runtime.Current(t.Context(), primary); err != nil || actual != before.Tag {
		t.Fatal("preparation failure changed actual route", actual, err)
	}
	if state := runtime.SelectionState(primary); state != before {
		t.Fatal("preparation failure changed logical binding or retained pending slot", state, before)
	}
	blockOwned(t, runtime, primary)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("preparation failure leaked candidate or slot", err)
	}
}
