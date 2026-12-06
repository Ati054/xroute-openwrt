package xray

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
)

var ErrOwnedSelectionPending = errors.New("selector has an unfinished publication")
var ErrOwnedSelectionUncertain = errors.New("selector publication is uncertain; previous and candidate paths retained")

type ownedSelector struct {
	lease       *OwnedLease
	tag         string
	node        string
	fingerprint string
	pending     *OwnedSelection
	charge      int64
	revision    uint64
}

// OwnedSelection is a provisional selector publication. Commit follows durable
// settings/catalog publication; Rollback follows any failure before that point.
// Both paths stay owned until one of these operations completes. All managers
// for this core share the same per-selector slot, including health and refresh.
type OwnedSelection struct {
	mu                                                 sync.Mutex
	runtime                                            *OwnedRuntime
	slot                                               *ownedSelector
	selector                                           string
	previous                                           string
	target                                             string
	node                                               string
	fingerprint                                        string
	old                                                *OwnedLease
	next                                               *OwnedLease
	ready                                              bool
	finished                                           bool
	committed                                          bool
	observedPrevious                                   bool
	activationStarted                                  bool
	rollbackStarted                                    bool
	previousRevision, targetRevision, restoredRevision uint64
	requestID, rollbackID                              string
}

type OwnedSelectionState struct {
	CoreID, Tag, Node, Fingerprint string
	Pending                        bool
	Revision                       uint64
}

type ownedFenceState struct {
	OwnedSelectionState
	receiptID, receiptTag string
	receiptRevision       uint64
}

func (s ownedFenceState) owns(id, tag string) bool {
	return id != "" && s.receiptID == id && s.receiptTag == tag && s.Tag == tag && s.receiptRevision == s.Revision && s.Revision != 0
}

func (r *OwnedRuntime) SelectionState(selector string) OwnedSelectionState {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := OwnedSelectionState{CoreID: r.coreID}
	if slot := r.selectors[selector]; slot != nil {
		state.Tag, state.Node, state.Fingerprint = slot.tag, slot.node, slot.fingerprint
		state.Pending = slot.pending != nil
		state.Revision = slot.revision
	}
	return state
}

func (t *OwnedSelection) PreviousTag() string { return t.previous }
func (t *OwnedSelection) SelectedTag() string { return t.target }
func (t *OwnedSelection) Changed() bool       { return t.previous != t.target }

// BeginSelection stages outside the selector slot, so slow constructors do not
// prevent an emergency switch. On every non-nil transaction, including an
// uncertain result, the caller must Commit or Rollback. A failed Rollback keeps
// the transaction and both leases for a later retry in this exact core.
func (r *OwnedRuntime) BeginSelection(ctx context.Context, selector, node string, definition json.RawMessage) (*OwnedSelection, error) {
	if node == "" || len(node) > 256 {
		return nil, errors.New("invalid logical path identity")
	}
	if selector == "" || len(selector) > 160 {
		return nil, errors.New("invalid selector identity")
	}
	if err := r.selectionAvailable(selector); err != nil {
		return nil, err
	}
	fingerprint, err := PathFingerprint(definition)
	if err != nil {
		return nil, err
	}
	lease, err := r.AcquireFor(ctx, "selector:"+selector, definition)
	if err != nil {
		return nil, err
	}
	return r.beginSelection(ctx, selector, node, fingerprint, lease.Tag, lease)
}

func (r *OwnedRuntime) BeginStaticSelection(ctx context.Context, selector, target string) (*OwnedSelection, error) {
	if selector == "" || len(selector) > 160 || !(target == "block" || target == "direct-wan" || strings.HasPrefix(target, "resproxy-rule-wan:")) || len(target) > 160 {
		return nil, errors.New("invalid static selector target")
	}
	return r.beginSelection(ctx, selector, "", "", target, nil)
}

func (t *OwnedSelection) CommittedState() (OwnedSelectionState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.finished || !t.committed {
		return OwnedSelectionState{}, ErrOwnedSelectionPending
	}
	return OwnedSelectionState{CoreID: t.runtime.coreID, Tag: t.target, Node: t.node, Fingerprint: t.fingerprint, Revision: t.targetRevision}, nil
}

func (t *OwnedSelection) RestoredState() (OwnedSelectionState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.finished || t.committed {
		return OwnedSelectionState{}, ErrOwnedSelectionPending
	}
	return OwnedSelectionState{CoreID: t.runtime.coreID, Tag: t.previous, Revision: t.restoredRevision}, nil
}

// Late probe cleanup is conditional on the exact lane publication, including
// ABA, so an older job cannot block a lane already reused by another job.
func (r *OwnedRuntime) BeginGuardedStaticSelection(ctx context.Context, selector, target string, expected OwnedSelectionState) (*OwnedSelection, error) {
	if selector == "" || len(selector) > 160 || target != "block" && target != "direct-wan" || expected.CoreID != r.coreID || expected.Revision == 0 || expected.Pending {
		return nil, ErrOwnedSelectionStale
	}
	t, err := r.prepareSelection(ctx, selector, "", "", target, nil)
	if err != nil {
		return nil, err
	}
	if t.previous != expected.Tag || t.previousRevision != expected.Revision {
		return nil, errors.Join(ErrOwnedSelectionStale, t.Rollback(ctx))
	}
	notApplied, err := t.activate(ctx)
	if notApplied {
		t.finish(false)
		return nil, err
	}
	return t, err
}

// BeginExistingSelection restores a path that still has a real local owner.
// It never recreates an expired physical tag or adopts a legacy/raw handler.
// Provisional callers should prefer their original transaction's Rollback,
// which also retains the exact previous path and publication fence.
func (r *OwnedRuntime) BeginExistingSelection(ctx context.Context, selector, target string) (*OwnedSelection, error) {
	if target == "block" || target == "direct-wan" || strings.HasPrefix(target, "resproxy-rule-wan:") {
		return r.BeginStaticSelection(ctx, selector, target)
	}
	if selector == "" || len(selector) > 160 || !strings.HasPrefix(target, "xroute-owned-"+r.coreID+"-") {
		return nil, errors.New("restore target is not owned by this core")
	}
	if err := r.selectionAvailable(selector); err != nil {
		return nil, err
	}
	lease, err := r.Pin(target)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	node, fingerprint := lease.entry.logicalNode, lease.entry.logicalFingerprint
	known := lease.entry.logicalSelector == selector && node != "" && fingerprint != ""
	r.mu.Unlock()
	if !known {
		lease.Release()
		return nil, errors.New("restore target has no verified logical binding for this selector")
	}
	return r.beginSelection(ctx, selector, node, fingerprint, target, lease)
}

// BeginPinnedSelection gives an auxiliary/probe selector its own reference to
// one already-held physical path. It never guesses a logical user selection or
// modifies the original selector's verified logical binding.
func (r *OwnedRuntime) BeginPinnedSelection(ctx context.Context, selector string, source *OwnedLease) (*OwnedSelection, error) {
	if selector == "" || len(selector) > 160 || source == nil || source.runtime != r || source.entry == nil {
		return nil, errors.New("invalid pinned selector path")
	}
	r.mu.Lock()
	if source.released {
		r.mu.Unlock()
		return nil, errors.New("source path lease was released")
	}
	lease, err := r.retainLocked(source.entry)
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return r.beginSelection(ctx, selector, "", "", lease.Tag, lease)
}

func (r *OwnedRuntime) beginSelection(ctx context.Context, selector, node, fingerprint, target string, next *OwnedLease) (*OwnedSelection, error) {
	t, err := r.prepareSelection(ctx, selector, node, fingerprint, target, next)
	if err != nil {
		return nil, err
	}
	notApplied, err := t.activate(ctx)
	if notApplied {
		t.finish(false)
		return nil, err
	}
	return t, err
}

// Reserving a publication does not change the core selector. A policy group
// reserves its primary before inspecting or changing an auxiliary selector.
func (r *OwnedRuntime) prepareSelection(ctx context.Context, selector, node, fingerprint, target string, next *OwnedLease) (*OwnedSelection, error) {
	r.mu.Lock()
	if r.blocked != nil || r.ctx.Err() != nil {
		err := r.blocked
		if err == nil {
			err = r.ctx.Err()
		}
		r.mu.Unlock()
		next.Release()
		return nil, err
	}
	slot := r.selectors[selector]
	// Auxiliary adoption must not erase an existing user selection's logical
	// identity. Derive a same-selector binding only from the verified entry,
	// while holding the same lock as slot admission; a preceding check could
	// race another publication between retain and beginSelection.
	if next != nil && node == "" {
		if next.entry.logicalSelector == selector && next.entry.logicalNode != "" && next.entry.logicalFingerprint != "" {
			node, fingerprint = next.entry.logicalNode, next.entry.logicalFingerprint
		} else if slot != nil && slot.node != "" {
			r.mu.Unlock()
			next.Release()
			return nil, errors.New("pinned path cannot replace a logical selector binding")
		}
	}
	if slot == nil {
		charge := int64(1024 + len(selector))
		if charge > r.limit-r.used {
			r.mu.Unlock()
			next.Release()
			return nil, errors.New("selector controller resource budget exhausted")
		}
		slot = &ownedSelector{charge: charge}
		r.selectors[selector] = slot
		r.used += charge
	}
	if slot.pending != nil {
		r.mu.Unlock()
		next.Release()
		return nil, ErrOwnedSelectionPending
	}
	t := &OwnedSelection{runtime: r, slot: slot, selector: selector, target: target, node: node, fingerprint: fingerprint, next: next}
	slot.pending = t
	r.notify()
	r.mu.Unlock()
	observed, err := r.ObserveSelection(ctx, selector)
	if err != nil {
		t.finish(false)
		return nil, err // No mutation has been attempted.
	}
	previous := observed.Tag
	t.previous, t.previousRevision, t.restoredRevision = previous, observed.Revision, observed.Revision
	t.observedPrevious = true
	// The committed binding owns the previous path throughout publication. An
	// adopted path gets an extra lease before any CAS; no raw removal is allowed.
	if strings.HasPrefix(previous, "xroute-owned-") {
		t.old, err = r.Pin(previous)
		if err != nil {
			t.finish(false)
			return nil, err
		}
	}
	t.requestID, err = r.nextSelectionID()
	if err != nil {
		t.finish(false)
		return nil, err
	}
	return t, nil
}

func (t *OwnedSelection) activate(ctx context.Context) (notApplied bool, err error) {
	r := t.runtime
	t.activationStarted = true
	t.targetRevision, err = t.selectTarget(ctx, t.requestID, t.previous, t.target, t.previousRevision)
	if err == nil {
		t.ready = true
		return false, nil
	}
	// A transport error can lose an already applied CAS response. Reconcile with
	// a fresh bounded context, never the cancelled caller or a replacement core.
	read, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	actual, checkErr := t.fence(read, t.requestID)
	cancel()
	if checkErr == nil && actual.owns(t.requestID, t.target) && ctx.Err() == nil {
		t.targetRevision = actual.Revision
		t.ready = true
		return false, nil
	}
	if checkErr == nil && actual.Tag == t.previous && actual.Revision == t.previousRevision {
		t.restoredRevision = actual.Revision
		return true, err
	}
	return false, ErrOwnedSelectionUncertain
}

func (r *OwnedRuntime) selectionAvailable(selector string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.blocked != nil {
		return r.blocked
	}
	if slot := r.selectors[selector]; slot != nil && slot.pending != nil {
		return ErrOwnedSelectionPending
	}
	return r.ctx.Err()
}

// Commit is a local ownership transfer, with no fallible network call after
// persistence. The pending slot prevents another scoped selector publication.
func (t *OwnedSelection) Commit() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		if t.committed {
			return nil
		}
		return errors.New("selector publication already finished")
	}
	if !t.ready || t.rollbackStarted {
		return ErrOwnedSelectionUncertain
	}
	t.finish(true)
	return nil
}

// Rollback uses the caller's fresh cleanup context and a scoped CAS. It never
// restores an old selector over a newer target. Unknown outcomes retain both
// paths and keep this selector busy until a retry or confirmed core shutdown.
func (t *OwnedSelection) Rollback(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		if t.committed {
			return errors.New("cannot roll back a committed selector publication")
		}
		return nil
	}
	t.rollbackStarted = true
	if err := t.restoreLocked(ctx); err != nil {
		return err
	}
	t.finish(false)
	return nil
}

// Group rollback restores the live target but keeps every publication slot
// and both roots until all members have been confirmed restored.
func (t *OwnedSelection) restoreForGroup(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollbackStarted = true
	return t.restoreLocked(ctx)
}

func (t *OwnedSelection) restoreLocked(ctx context.Context) error {
	if !t.activationStarted {
		return nil
	}
	r := t.runtime
	// Fence both the original activation and any unacknowledged rollback
	// before trusting readback. A delayed old CAS cannot resurrect a candidate.
	actual, err := t.fence(ctx, t.requestID)
	if err != nil {
		return ErrOwnedSelectionUncertain
	}
	if t.rollbackID != "" {
		actual, err = t.fence(ctx, t.rollbackID)
		if err != nil {
			return ErrOwnedSelectionUncertain
		}
	}
	if actual.owns(t.rollbackID, t.previous) {
		t.restoredRevision = actual.Revision
		return nil
	}
	ownedTarget := actual.owns(t.requestID, t.target) || t.targetRevision != 0 && actual.Tag == t.target && actual.Revision == t.targetRevision
	if ownedTarget && t.target != t.previous {
		t.rollbackID, err = r.nextSelectionID()
		if err != nil {
			return err
		}
		if t.restoredRevision, err = t.selectTarget(ctx, t.rollbackID, t.target, t.previous, actual.Revision); err != nil {
			actual, err = t.fence(ctx, t.rollbackID)
			if err != nil || !actual.owns(t.rollbackID, t.previous) {
				return ErrOwnedSelectionUncertain
			}
			t.restoredRevision = actual.Revision
		}
	} else if !(ownedTarget && t.target == t.previous) && !(actual.Tag == t.previous && actual.Revision == t.previousRevision) {
		return ErrOwnedSelectionUncertain
	} else {
		t.restoredRevision = actual.Revision
	}
	return nil
}

// Called before exposing a transaction, or while holding t.mu. Releases happen
// outside the registry lock because they may initiate asynchronous retirement.
func (t *OwnedSelection) finish(commit bool) {
	r := t.runtime
	r.mu.Lock()
	releases := t.finishLocked(commit)
	r.mu.Unlock()
	releaseOwned(releases[:])
}

// Called with runtime.mu held. A group finalizes all its slots in one local
// critical section and releases the resulting leases only after unlocking.
func (t *OwnedSelection) finishLocked(commit bool) [3]*OwnedLease {
	r := t.runtime
	var replaced *OwnedLease
	if t.slot.pending != t {
		panic("selector publication ownership lost")
	}
	if commit {
		replaced = t.slot.lease
		if t.next != nil && t.node != "" && t.fingerprint != "" {
			t.next.entry.logicalSelector, t.next.entry.logicalNode, t.next.entry.logicalFingerprint = t.selector, t.node, t.fingerprint
		}
		t.slot.lease, t.next = t.next, nil
		t.slot.tag, t.slot.node, t.slot.fingerprint = t.target, t.node, t.fingerprint
		t.slot.revision = t.targetRevision
	} else if t.observedPrevious && (t.slot.tag != t.previous || (t.old != nil && t.slot.lease == nil)) {
		// Adopt the confirmed previous path when another owner originally
		// selected it. Rollback must leave a durable selector owner, not release
		// its final lease and strand a selected-but-retiring handler.
		replaced = t.slot.lease
		t.slot.lease, t.old = t.old, nil
		t.slot.tag, t.slot.node, t.slot.fingerprint = t.previous, "", ""
	}
	if !commit && t.observedPrevious {
		t.slot.revision = t.restoredRevision
	}
	t.slot.pending = nil
	if t.slot.lease == nil {
		delete(r.selectors, t.selector)
		r.used -= t.slot.charge
	}
	t.finished = true
	t.committed = commit
	r.notify()
	releases := [3]*OwnedLease{replaced, t.next, t.old}
	t.next = nil
	t.old = nil
	return releases
}

func (r *OwnedRuntime) nextSelectionID() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.selectionSequence++
	if r.selectionSequence == 0 {
		return "", errors.New("selector operation identity exhausted")
	}
	var id [16]byte
	copy(id[:8], r.client[:])
	binary.BigEndian.PutUint64(id[8:], r.selectionSequence)
	return hex.EncodeToString(id[:]), nil
}

func (t *OwnedSelection) selectTarget(ctx context.Context, id, previous, target string, revision uint64) (uint64, error) {
	r := t.runtime
	if err := r.AdmissionError(); err != nil {
		return 0, err
	}
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, err := r.call(query, command.PathControlRequest{Action: "select", RequestID: id, Selector: t.selector, Tag: target, Compare: true, Expected: previous, CompareRevision: true, ExpectedRevision: revision})
	if err != nil {
		return 0, err
	}
	if result.State != "selected" || result.Tag != target || result.Selector != t.selector || result.Revision == 0 || result.ReceiptID != id || result.ReceiptTag != target || result.ReceiptRevision != result.Revision || (!result.Installed && target != "") {
		return 0, ErrOwnedSelectionUncertain
	}
	return result.Revision, nil
}

func (t *OwnedSelection) fence(ctx context.Context, id string) (ownedFenceState, error) {
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, err := t.runtime.call(query, command.PathControlRequest{Action: "select-fence", Selector: t.selector, RequestID: id})
	if err != nil {
		return ownedFenceState{}, err
	}
	if result.State != "fenced" || result.Selector != t.selector || result.Revision == 0 {
		return ownedFenceState{}, ErrOwnedSelectionUncertain
	}
	return ownedFenceState{OwnedSelectionState: OwnedSelectionState{CoreID: result.CoreID, Tag: result.Tag, Revision: result.Revision}, receiptID: result.ReceiptID, receiptTag: result.ReceiptTag, receiptRevision: result.ReceiptRevision}, nil
}
