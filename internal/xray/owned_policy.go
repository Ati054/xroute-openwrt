package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
)

// OwnedPolicySelection owns the primary publication slot until its auxiliary
// selector is also committed or rolled back. A non-nil result, including an
// uncertain activation, must be retained for Commit or a retryable Rollback.
// This is a staged group, not an atomic change of live network routing.
type OwnedPolicySelection struct {
	mu                 sync.Mutex
	primary, auxiliary *OwnedSelection
	ready, finished    bool
	committed          bool
	rollbackStarted    bool
}

func (g *OwnedPolicySelection) SelectedTag() string { return g.primary.SelectedTag() }
func (g *OwnedPolicySelection) PreviousTag() string { return g.primary.PreviousTag() }
func (g *OwnedPolicySelection) Changed() bool       { return g.primary.Changed() }

func (g *OwnedPolicySelection) CommittedState() (OwnedSelectionState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.finished || !g.committed {
		return OwnedSelectionState{}, ErrOwnedSelectionPending
	}
	return OwnedSelectionState{CoreID: g.primary.runtime.coreID, Tag: g.primary.target, Node: g.primary.node, Fingerprint: g.primary.fingerprint, Revision: g.primary.targetRevision}, nil
}

func (g *OwnedPolicySelection) RestoredState() (OwnedSelectionState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.finished || g.committed {
		return OwnedSelectionState{}, ErrOwnedSelectionPending
	}
	return g.primary.RestoredState()
}

type OwnedPolicySelectionOptions struct {
	Outage                   bool
	PreserveAuthorizedOutage bool
	Expected                 *OwnedSelectionState
}

var ErrOwnedSelectionStale = errors.New("policy selection changed before publication")

// BeginPolicySelection prepares one proxy path and gives each selector its
// own reference. WAN is authorized only by an explicit completed outage and
// only after the primary is confirmed blocked. Recovery leaves an authorized
// WAN auxiliary first, before changing the primary to the recovered proxy.
func (r *OwnedRuntime) BeginPolicySelection(ctx context.Context, selector, auxiliary, node string, definition json.RawMessage, outage bool) (*OwnedPolicySelection, error) {
	return r.BeginPolicySelectionWithOptions(ctx, selector, auxiliary, node, definition, OwnedPolicySelectionOptions{Outage: outage})
}

func (r *OwnedRuntime) BeginPolicySelectionWithOptions(ctx context.Context, selector, auxiliary, node string, definition json.RawMessage, options OwnedPolicySelectionOptions) (*OwnedPolicySelection, error) {
	if selector == "" || len(selector) > 160 || len(auxiliary) > 160 || auxiliary == selector || node == "" || len(node) > 256 {
		return nil, errors.New("invalid policy selection identity")
	}
	if err := r.selectionAvailable(selector); err != nil {
		return nil, err
	}
	target, logical, fingerprint := node, "", ""
	var root *OwnedLease
	if node != "block" && node != "direct-wan" {
		var err error
		fingerprint, err = PathFingerprint(definition)
		if err != nil {
			return nil, err
		}
		root, err = r.AcquireFor(ctx, "selector:"+selector, definition)
		if err != nil {
			return nil, err
		}
		target, logical = root.Tag, node
	}
	return r.beginPolicySelection(ctx, selector, auxiliary, logical, fingerprint, target, root, options)
}

// Reconcile fallback against one verified physical selection, including an old
// definition which a new catalog no longer contains. Do not recreate it from
// a newer definition or guess its identity from a physical tag.
func (r *OwnedRuntime) BeginExistingPolicySelection(ctx context.Context, selector, auxiliary string, expected OwnedSelectionState, outage bool) (*OwnedPolicySelection, error) {
	if selector == "" || len(selector) > 160 || len(auxiliary) > 160 || auxiliary == selector || expected.CoreID != r.coreID || expected.Pending {
		return nil, ErrOwnedSelectionStale
	}
	if err := r.selectionAvailable(selector); err != nil {
		return nil, err
	}
	var root *OwnedLease
	if expected.Tag != "block" && expected.Tag != "direct-wan" {
		if expected.Node == "" || expected.Fingerprint == "" {
			return nil, ErrOwnedSelectionStale
		}
		var err error
		root, err = r.Pin(expected.Tag)
		if err != nil {
			return nil, err
		}
	}
	return r.beginPolicySelection(ctx, selector, auxiliary, expected.Node, expected.Fingerprint, expected.Tag, root, OwnedPolicySelectionOptions{Outage: outage, Expected: &expected})
}

func (r *OwnedRuntime) beginPolicySelection(ctx context.Context, selector, auxiliary, logical, fingerprint, target string, root *OwnedLease, options OwnedPolicySelectionOptions) (*OwnedPolicySelection, error) {
	primary, err := r.prepareSelection(ctx, selector, logical, fingerprint, target, root)
	if err != nil {
		return nil, err // prepareSelection consumes root on every result.
	}
	g := &OwnedPolicySelection{primary: primary}
	if expected := options.Expected; expected != nil {
		r.mu.Lock()
		state := primary.slot
		static := primary.previous == "block" || primary.previous == "direct-wan"
		matches := expected.CoreID == r.coreID && !expected.Pending && primary.previous == expected.Tag && expected.Revision != 0 && primary.previousRevision == expected.Revision &&
			(state.tag == expected.Tag || static && state.tag == "") && state.node == expected.Node && state.fingerprint == expected.Fingerprint
		r.mu.Unlock()
		if !matches {
			return nil, errors.Join(ErrOwnedSelectionStale, primary.Rollback(ctx))
		}
	}
	if auxiliary != "" {
		auxTarget := target
		if target == "block" && options.Outage {
			auxTarget = "direct-wan"
		}
		var auxRoot *OwnedLease
		if root != nil {
			auxRoot, err = r.retain(root.entry)
		}
		if err == nil {
			g.auxiliary, err = r.prepareSelection(ctx, auxiliary, "", "", auxTarget, auxRoot)
		}
		if err != nil {
			// Neither selector has been mutated; a local unwind needs no API.
			return nil, errors.Join(err, primary.Rollback(ctx))
		}
		if g.auxiliary.previous == "direct-wan" && primary.previous != "block" && primary.previous != "direct-wan" {
			// This API authorizes auxiliary WAN only for blocked outage or an
			// explicit primary WAN selection, never an unexplained mixed pair.
			return nil, errors.Join(errors.New("previous policy WAN authorization is inconsistent"), g.Rollback(ctx))
		}
		if target == "block" && primary.previous == "block" && g.auxiliary.previous == "direct-wan" && options.PreserveAuthorizedOutage {
			g.auxiliary.target = "direct-wan"
		}
	}
	first, second := g.auxiliary, g.primary
	if first == nil || first.target == "direct-wan" {
		first, second = g.primary, g.auxiliary
	}
	if _, err := first.activate(ctx); err != nil {
		return g, err
	}
	if second != nil {
		if _, err := second.activate(ctx); err != nil {
			return g, err
		}
	}
	g.ready = true
	return g, nil
}

// Commit is local. Keep the primary pending until the auxiliary ownership
// transfer finishes, so a health read never treats a half-finished group as a
// completed policy. No network operation follows the first local commit.
func (g *OwnedPolicySelection) Commit() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished {
		if g.committed {
			return nil
		}
		return errors.New("policy publication already rolled back")
	}
	if !g.ready || g.rollbackStarted {
		return ErrOwnedSelectionUncertain
	}
	if err := g.finalize(true); err != nil {
		return err
	}
	g.finished, g.committed = true, true
	return nil
}

// Restoration order follows the previous auxiliary target. Restoring WAN
// requires a confirmed blocked primary first; leaving WAN happens before a
// primary proxy is restored. Neither slot is released until both are restored.
// The caller retries this exact group in its captured core, never a newer core.
func (g *OwnedPolicySelection) Rollback(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished {
		if g.committed {
			return errors.New("cannot roll back a committed policy publication")
		}
		return nil
	}
	g.rollbackStarted = true
	first, second := g.auxiliary, g.primary
	if first == nil || first.previous == "direct-wan" {
		first, second = g.primary, g.auxiliary
	}
	if err := first.restoreForGroup(ctx); err != nil {
		return err
	}
	if second != nil {
		if err := second.restoreForGroup(ctx); err != nil {
			return err
		}
	}
	if err := g.finalize(false); err != nil {
		return err
	}
	g.finished = true
	return nil
}

// All group members are private to g. Keep both pending slots until this
// single runtime-locked transfer, including against standalone aux writers.
// Constructors, RPC and resource callbacks never execute under runtime.mu.
func (g *OwnedPolicySelection) finalize(commit bool) error {
	return finishOwnedSelections(g.primary.runtime, []*OwnedSelection{g.auxiliary, g.primary}, commit)
}

func finishOwnedSelections(r *OwnedRuntime, members []*OwnedSelection, commit bool) error {
	r.mu.Lock()
	for _, member := range members {
		if member == nil {
			continue
		}
		if member.finished || member.slot.pending != member || commit && (!member.ready || member.rollbackStarted) {
			r.mu.Unlock()
			return ErrOwnedSelectionUncertain
		}
	}
	var releases []*OwnedLease
	for _, member := range members {
		if member != nil {
			owned := member.finishLocked(commit)
			releases = append(releases, owned[:]...)
		}
	}
	r.mu.Unlock()
	releaseOwned(releases)
	return nil
}
