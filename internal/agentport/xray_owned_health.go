package agentport

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type ownedHealthPublication interface {
	Commit() error
	Rollback(context.Context) error
	SelectedTag() string
	RestoredState() (xray.OwnedSelectionState, error)
}

// OpenWrt renders service rules against the normal policy and its WAN
// auxiliary. It does not render the inherited standalone svc-* selectors.
// Reject that legacy wire contract before publication instead of entering a
// controller loop which can never complete its per-service mutations.
func validateOwnedHealthContract(pool healthPool) error {
	for _, contract := range pool.HealthPolicies {
		if len(contract.Policy.CandidateServiceIDs) != 0 || len(contract.Policy.CandidateServiceAccess) != 0 {
			return errors.New("standalone service health selectors are not part of the OpenWrt routing contract")
		}
	}
	return nil
}

type ownedHealthProof struct {
	State       xray.OwnedSelectionState
	Contract    string
	PolicyEpoch string
}

type ownedHealthOperation struct {
	busy     bool
	pending  ownedHealthPublication
	owner    *xraySelectorRuntime
	scope    *xray.CoreScope
	selector string
}

// Shallow request-scoped runtime views share this pointer, not a copied mutex
// or a mutable current lease. No lock is held across RPC, HTTP or resource join.
type ownedHealthControl struct {
	mu         sync.Mutex
	operations map[string]*ownedHealthOperation
	proofs     map[string]ownedHealthProof
	authorized map[string]ownedHealthProof
	jobs       map[string]*ownedProbeJob
	goals      map[*ownedProbeSession]struct{}
	worker     bool
	wake       chan struct{}
	changed    chan struct{}
}

func newOwnedHealthControl() *ownedHealthControl {
	return &ownedHealthControl{operations: map[string]*ownedHealthOperation{}, proofs: map[string]ownedHealthProof{}, authorized: map[string]ownedHealthProof{}, jobs: map[string]*ownedProbeJob{}, goals: map[*ownedProbeSession]struct{}{}, wake: make(chan struct{}, 1), changed: make(chan struct{})}
}

func (runtime *xraySelectorRuntime) captureOwnedScope() (*xray.CoreScope, error) {
	if runtime.opts.CoreScope == nil || runtime.ownedScope == nil {
		return nil, errHealthYield
	}
	scope, err := runtime.opts.CoreScope()
	if err != nil {
		return nil, errors.Join(errHealthYield, err)
	}
	if err := scope.Err(); err != nil {
		return nil, errors.Join(errHealthYield, err)
	}
	if scope.ID != runtime.ownedScope.ID || scope.Paths != runtime.ownedScope.Paths {
		return nil, errHealthYield
	}
	return scope, nil
}

func (runtime *xraySelectorRuntime) ownedScopeCurrent(scope *xray.CoreScope) error {
	actual, err := runtime.captureOwnedScope()
	if err != nil {
		return err
	}
	if actual.ID != scope.ID || actual.Paths != scope.Paths {
		return errHealthYield
	}
	return scope.Err()
}

func (runtime *xraySelectorRuntime) ownedContractCurrent() error {
	if runtime.opts.CoreScope != nil && (runtime.opts.PolicyGeneration == nil || runtime.ownedPolicyEpoch == "" || runtime.opts.PolicyGeneration() != runtime.ownedPolicyEpoch) {
		return errHealthYield
	}
	if runtime.opts.HealthPoolFile == "" {
		return nil
	}
	snapshot, err := runtime.poolCache.load(runtime.opts.HealthPoolFile)
	if err != nil || snapshot.signature != runtime.poolSignature {
		return errHealthYield
	}
	return nil
}

func (runtime *xraySelectorRuntime) readOwnedSelection(scope *xray.CoreScope, selector string, logical bool) (xray.OwnedSelectionState, error) {
	if err := runtime.ownedScopeCurrent(scope); err != nil {
		return xray.OwnedSelectionState{}, err
	}
	state, err := scope.ConfirmedSelection(runtime.requestContext(), selector)
	if err != nil {
		return xray.OwnedSelectionState{}, errors.Join(errHealthYield, err)
	}
	if err := runtime.ownedScopeCurrent(scope); err != nil {
		return xray.OwnedSelectionState{}, err
	}
	static := state.Tag == "block" || state.Tag == "direct-wan"
	if logical && !static && (state.Node == "" || state.Fingerprint == "") {
		return xray.OwnedSelectionState{}, errHealthYield
	}
	return state, nil
}

func (runtime *xraySelectorRuntime) recordOwnedProof(selector string, state xray.OwnedSelectionState) {
	runtime.ownedControl.mu.Lock()
	runtime.ownedControl.proofs[selector] = ownedHealthProof{State: state, Contract: runtime.poolSignature, PolicyEpoch: runtime.ownedPolicyEpoch}
	runtime.ownedControl.mu.Unlock()
}

func (runtime *xraySelectorRuntime) ownedPolicyProof(selector string) (ownedHealthProof, bool) {
	if runtime.opts.CoreScope == nil {
		return ownedHealthProof{}, false
	}
	runtime.ownedControl.mu.Lock()
	defer runtime.ownedControl.mu.Unlock()
	proof, ok := runtime.ownedControl.proofs[selector]
	return proof, ok
}

func (runtime *xraySelectorRuntime) currentOwned(selector string) (string, error) {
	if err := runtime.ownedContractCurrent(); err != nil {
		return "", err
	}
	scope, err := runtime.captureOwnedScope()
	if err != nil {
		return "", err
	}
	state, err := runtime.readOwnedSelection(scope, selector, true)
	if err != nil {
		return "", err
	}
	runtime.recordOwnedProof(selector, state)
	if state.Tag == "block" || state.Tag == "direct-wan" {
		return state.Tag, nil
	}
	return state.Node, nil
}

func (runtime *xraySelectorRuntime) beginOwnedOperation(scope *xray.CoreScope, selector string) (*ownedHealthOperation, func(), error) {
	control := runtime.ownedControl
	key := scope.ID + "\x00" + selector
	control.mu.Lock()
	op := control.operations[key]
	if op == nil {
		op = &ownedHealthOperation{owner: runtime, scope: scope, selector: selector}
		control.operations[key] = op
	}
	if op.busy {
		control.mu.Unlock()
		return nil, nil, errHealthYield
	}
	op.busy = true
	control.mu.Unlock()
	return op, func() {
		control.mu.Lock()
		op.busy = false
		if op.pending == nil {
			delete(control.operations, key)
		}
		control.notifyLocked()
		control.mu.Unlock()
	}, nil
}

func reconcileOwnedOperation(op *ownedHealthOperation) error {
	if op.pending == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := op.pending.Rollback(cleanup); err != nil {
		return errors.Join(errHealthYield, err)
	}
	op.pending = nil
	return nil
}

func rollbackOwnedOperation(op *ownedHealthOperation, publication ownedHealthPublication, cause error) error {
	if publication == nil {
		return cause
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := publication.Rollback(cleanup); err != nil {
		op.pending = publication
		op.owner.ownedControl.requestRecovery()
		return errors.Join(cause, errHealthYield, err)
	}
	return cause
}

func (runtime *xraySelectorRuntime) selectOwned(selector, node string, isolated bool) error {
	if err := runtime.ownedContractCurrent(); err != nil {
		return err
	}
	scope, err := runtime.captureOwnedScope()
	if err != nil {
		return err
	}
	if selector == runtime.probeSelectorName() {
		return runtime.selectOwnedProbe(scope, selector, node, isolated)
	}
	return errHealthYield // primary mutations require the controller's captured proof
}

func (runtime *xraySelectorRuntime) SelectOwnedWithProof(selector, node string, proof ownedHealthProof) error {
	if err := runtime.ownedContractCurrent(); err != nil {
		return err
	}
	scope, err := runtime.captureOwnedScope()
	if err != nil {
		return err
	}
	if proof.Contract != runtime.poolSignature || proof.PolicyEpoch != runtime.ownedPolicyEpoch || proof.State.CoreID != scope.ID {
		return errHealthYield
	}
	if _, ok := runtime.pool.Policies[selector]; !ok {
		return errors.New("health selector is absent from the owned policy contract")
	}
	op, done, err := runtime.beginOwnedOperation(scope, selector)
	if err != nil {
		return err
	}
	defer done()
	if err := reconcileOwnedOperation(op); err != nil {
		return err
	}
	var definition json.RawMessage
	if node != "block" && node != "direct-wan" {
		definition, err = runtime.pool.outboundDefinition(runtime.requestContext(), node)
		if err != nil {
			return err
		}
	}
	request, cancel := scope.RequestContext(runtime.requestContext())
	defer cancel()
	runtime.ownedControl.mu.Lock()
	authorization, authorized := runtime.ownedControl.authorized[selector]
	runtime.ownedControl.mu.Unlock()
	preserve := authorized && authorization == proof && proof.State.Tag == "block"
	group, err := scope.Paths.BeginPolicySelectionWithOptions(request, selector, runtime.pool.HealthPolicies[selector].WANFallbackSelector, node, definition, xray.OwnedPolicySelectionOptions{PreserveAuthorizedOutage: preserve, Expected: &proof.State})
	if err != nil {
		if group == nil {
			if errors.Is(err, xray.ErrOwnedSelectionStale) || errors.Is(err, xray.ErrOwnedSelectionPending) || errors.Is(err, xray.ErrOwnedSelectionUncertain) {
				return errors.Join(errHealthYield, err)
			}
			return err
		}
		return rollbackOwnedOperation(op, group, err)
	}
	if err := runtime.ownedScopeCurrent(scope); err != nil {
		return rollbackOwnedOperation(op, group, err)
	}
	if err := request.Err(); err != nil {
		return rollbackOwnedOperation(op, group, err)
	}
	if err := runtime.ownedContractCurrent(); err != nil {
		return rollbackOwnedOperation(op, group, err)
	}
	if err := group.Commit(); err != nil {
		return rollbackOwnedOperation(op, group, err)
	}
	state, err := group.CommittedState()
	if err != nil {
		return err
	}
	runtime.recordOwnedProof(selector, state)
	runtime.ownedControl.mu.Lock()
	if preserve && state.Tag == "block" {
		runtime.ownedControl.authorized[selector] = ownedHealthProof{State: state, Contract: runtime.poolSignature, PolicyEpoch: runtime.ownedPolicyEpoch}
	} else {
		delete(runtime.ownedControl.authorized, selector)
	}
	runtime.ownedControl.mu.Unlock()
	if runtime.routePublisher != nil {
		runtime.routePublisher(selector, state.Tag)
	}
	return nil
}

// The bool-only interface cannot authorize WAN in owned mode. The controller
// supplies the immutable proof attached to its actual observation/selection.
func (runtime *xraySelectorRuntime) reconcileOwnedFallback(_ string, _ bool) (bool, error) {
	return false, errHealthYield
}

func (runtime *xraySelectorRuntime) ReconcileOwnedRuleFallback(policy string, outage bool, proof ownedHealthProof) (bool, error) {
	if err := runtime.ownedContractCurrent(); err != nil {
		return false, err
	}
	scope, err := runtime.captureOwnedScope()
	if err != nil {
		return false, err
	}
	if proof.Contract != runtime.poolSignature || proof.PolicyEpoch != runtime.ownedPolicyEpoch || proof.State.CoreID != scope.ID {
		return false, errHealthYield
	}
	aux := runtime.pool.HealthPolicies[policy].WANFallbackSelector
	if aux == "" {
		return false, nil
	}
	op, done, err := runtime.beginOwnedOperation(scope, policy)
	if err != nil {
		return false, err
	}
	defer done()
	if err := reconcileOwnedOperation(op); err != nil {
		return false, err
	}
	main, err := runtime.readOwnedSelection(scope, policy, true)
	if err != nil || main != proof.State {
		return false, errHealthYield
	}
	desired := main.Tag
	if desired == "block" && outage {
		desired = "direct-wan"
	}
	auxiliary, err := runtime.readOwnedSelection(scope, aux, false)
	if err != nil {
		return false, err
	}
	if auxiliary.Tag == desired {
		after, err := runtime.readOwnedSelection(scope, policy, true)
		if err != nil || after != main || runtime.ownedContractCurrent() != nil {
			return false, errHealthYield
		}
		runtime.rememberOwnedAuthorization(policy, proof, outage)
		return desired == "direct-wan", nil
	}
	request, cancel := scope.RequestContext(runtime.requestContext())
	defer cancel()
	group, err := scope.Paths.BeginExistingPolicySelection(request, policy, aux, proof.State, outage)
	if err != nil {
		if group == nil {
			return false, errors.Join(errHealthYield, err)
		}
		return false, rollbackOwnedOperation(op, group, err)
	}
	if err := runtime.ownedScopeCurrent(scope); err != nil {
		return false, rollbackOwnedOperation(op, group, err)
	}
	if err := request.Err(); err != nil {
		return false, rollbackOwnedOperation(op, group, err)
	}
	if err := runtime.ownedContractCurrent(); err != nil {
		return false, rollbackOwnedOperation(op, group, err)
	}
	if err := group.Commit(); err != nil {
		return false, rollbackOwnedOperation(op, group, err)
	}
	state, err := group.CommittedState()
	if err != nil {
		return false, err
	}
	runtime.recordOwnedProof(policy, state)
	runtime.rememberOwnedAuthorization(policy, ownedHealthProof{State: state, Contract: runtime.poolSignature, PolicyEpoch: runtime.ownedPolicyEpoch}, outage)
	return proof.State.Tag == "block" && outage || proof.State.Tag == "direct-wan", nil
}

func (runtime *xraySelectorRuntime) rememberOwnedAuthorization(policy string, proof ownedHealthProof, outage bool) {
	runtime.ownedControl.mu.Lock()
	defer runtime.ownedControl.mu.Unlock()
	if outage && proof.State.Tag == "block" {
		runtime.ownedControl.authorized[policy] = proof
	} else {
		delete(runtime.ownedControl.authorized, policy)
	}
}

func (runtime *responsiveSelectorRuntime) ownedPolicyProof(policy string) (ownedHealthProof, bool) {
	if owned, ok := runtime.selectorRuntime.(interface {
		ownedPolicyProof(string) (ownedHealthProof, bool)
	}); ok {
		return owned.ownedPolicyProof(policy)
	}
	return ownedHealthProof{}, false
}

func (runtime *responsiveSelectorRuntime) ReconcileOwnedRuleFallback(policy string, outage bool, proof ownedHealthProof) (bool, error) {
	if owned, ok := runtime.selectorRuntime.(interface {
		ReconcileOwnedRuleFallback(string, bool, ownedHealthProof) (bool, error)
	}); ok {
		return owned.ReconcileOwnedRuleFallback(policy, outage, proof)
	}
	return false, errHealthYield
}

func (runtime *responsiveSelectorRuntime) SelectOwnedWithProof(policy, node string, proof ownedHealthProof) error {
	if owned, ok := runtime.selectorRuntime.(interface {
		SelectOwnedWithProof(string, string, ownedHealthProof) error
	}); ok {
		return owned.SelectOwnedWithProof(policy, node, proof)
	}
	return errHealthYield
}

func (controller *healthController) rememberOwnedDecision(policy, node string, err error) {
	item := controller.state[policy]
	if item == nil {
		return
	}
	item.ownedDecision = nil
	if err != nil {
		return
	}
	if owned, ok := controller.runtime.(interface {
		ownedPolicyProof(string) (ownedHealthProof, bool)
	}); ok {
		if proof, ok := owned.ownedPolicyProof(policy); ok {
			logical := proof.State.Node
			if proof.State.Tag == "block" || proof.State.Tag == "direct-wan" {
				logical = proof.State.Tag
			}
			if logical == node {
				item.ownedDecision = &proof
			}
		}
	}
}

func (controller *healthController) currentNode(policy string) (string, error) {
	node, err := controller.runtime.Current(policy)
	controller.rememberOwnedDecision(policy, node, err)
	return node, err
}
func (controller *healthController) selectNode(policy, node string) error {
	var err error
	if controller.opts.CoreScope != nil {
		item := controller.state[policy]
		owned, ok := controller.runtime.(interface {
			SelectOwnedWithProof(string, string, ownedHealthProof) error
		})
		if !ok || item == nil || item.ownedDecision == nil {
			err = errHealthYield
		} else {
			err = owned.SelectOwnedWithProof(policy, node, *item.ownedDecision)
		}
	} else {
		err = controller.runtime.Select(policy, node)
	}
	controller.rememberOwnedDecision(policy, node, err)
	return err
}
