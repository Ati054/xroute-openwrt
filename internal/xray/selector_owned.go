package xray

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var ErrOwnedRetirementManaged = errors.New("owned path retirement requires releasing its retained lease")

type OwnedPolicyBinding struct {
	Generation string
	Auxiliary  string
}

type ownedSwitchSelection interface {
	Commit() error
	Rollback(context.Context) error
	SelectedTag() string
	PreviousTag() string
	Changed() bool
}

type ownedSwitchPublication struct {
	selection ownedSwitchSelection
	selector  string
	observed  func(string, string)
	scope     *CoreScope
	validate  func() error
}

// This check precedes persistence, never the post-publication local Commit.
// Withdrawal can cancel the captured core generation independently of the
// subscription request which is still alive in the daemon coordinator.
func (p *ownedSwitchPublication) BeforePublish() error {
	if err := p.scope.Err(); err != nil {
		return err
	}
	if p.validate != nil {
		return p.validate()
	}
	return nil
}

func (p *ownedSwitchPublication) Commit() error               { return p.selection.Commit() }
func (p *ownedSwitchPublication) CoreExited() <-chan struct{} { return p.scope.Paths.ctx.Done() }
func (p *ownedSwitchPublication) Rollback() error {
	// Independent of the cancelled refresh request, and still tied to the
	// original core's lifetime. A timeout retains both leases and the slot.
	ctx, cancel := context.WithTimeout(p.scope.Paths.ctx, 10*time.Second)
	defer cancel()
	if err := p.selection.Rollback(ctx); err != nil {
		return err
	}
	if p.observed != nil {
		p.observed(p.selector, p.selection.PreviousTag())
	}
	return nil
}

func (m *Manager) beginOwnedSwitch(ctx context.Context, selector, nodeID string, definition json.RawMessage) (SwitchResult, error) {
	scope, err := m.CoreScope()
	if err != nil {
		return SwitchResult{}, err
	}
	request, cancel := scope.RequestContext(ctx)
	defer cancel()
	var observed func(string, string)
	if m.RouteObserver != nil {
		observed = m.RouteObserver()
	}
	lookup := m.OwnedPolicy
	if selector == RefreshProbeTag {
		lookup = nil
	}
	var binding OwnedPolicyBinding
	if lookup != nil {
		binding = lookup(selector)
	}
	var selection ownedSwitchSelection
	if lookup != nil {
		if binding.Generation == "" || nodeID == "block" || nodeID == "direct-wan" {
			return SwitchResult{}, ErrOwnedSelectionStale
		}
		group, beginErr := scope.Paths.BeginPolicySelection(request, selector, binding.Auxiliary, nodeID, definition, false)
		if group == nil {
			return SwitchResult{}, beginErr
		}
		selection, err = group, beginErr
	} else {
		tx, beginErr := scope.Paths.BeginSelection(request, selector, nodeID, definition)
		if tx == nil {
			return SwitchResult{}, beginErr
		}
		selection, err = tx, beginErr
	}
	publication := &ownedSwitchPublication{selection: selection, selector: selector, observed: observed, scope: scope}
	if lookup != nil {
		publication.validate = func() error {
			if lookup(selector) != binding {
				return ErrOwnedSelectionStale
			}
			return nil
		}
	}
	result := SwitchResult{SelectedTag: selection.SelectedTag(), PreviousTag: selection.PreviousTag(), Changed: selection.Changed(), Publication: publication}
	if err == nil {
		err = publication.BeforePublish()
	}
	if err == nil && observed != nil {
		observed(selector, result.SelectedTag)
	}
	return result, err
}

func (m *Manager) restoreOwned(ctx context.Context, selector, tag string) error {
	scope, err := m.CoreScope()
	if err != nil {
		return err
	}
	request, cancel := scope.RequestContext(ctx)
	defer cancel()
	var observed func(string, string)
	if m.RouteObserver != nil {
		observed = m.RouteObserver()
	}
	tx, err := scope.Paths.BeginExistingSelection(request, selector, tag)
	if tx == nil {
		return err
	}
	publication := &ownedSwitchPublication{selection: tx, selector: selector, observed: observed, scope: scope}
	if err == nil {
		err = scope.Err()
	}
	if err != nil {
		return errors.Join(err, publication.Rollback())
	}
	if observed != nil {
		observed(selector, tx.SelectedTag())
	}
	return tx.Commit()
}

// OwnedSelection.Commit releases only its old selector lease. DNS, probes and
// actual streams retain their own leases; the runtime retires after all owners
// finish. A legacy cleanup caller must migrate to that ownership contract.
// Reject it explicitly rather than acknowledge a removal that did not happen.
// Never send raw rmo or release a helper while other owners still use it.
func (m *Manager) retireOwned(ctx context.Context, selector, tag string) error {
	if tag == "" {
		return nil
	}
	scope, err := m.CoreScope()
	if err != nil {
		return err
	}
	request, cancel := scope.RequestContext(ctx)
	defer cancel()
	current, err := scope.Paths.Current(request, selector)
	if err != nil {
		return err
	}
	if current == tag {
		return errors.New("cannot retire selected Xray outbound")
	}
	return ErrOwnedRetirementManaged
}
