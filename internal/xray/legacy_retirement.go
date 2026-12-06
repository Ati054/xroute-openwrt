package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// RetirementIntent is an owned cleanup obligation, never a tag to be replayed
// against whichever core happens to occupy the API address later.
type RetirementIntent interface {
	Key() string
	Tag() string
	Current(context.Context) (string, error)
	Retire(context.Context) error
	CoreExited() <-chan struct{}
	BeforePublish() error
}

type legacyRetirement struct {
	manager       *Manager
	scope         *CoreScope
	selector, tag string
	publication   *legacySwitchPublication
}

func (r *legacyRetirement) Key() string                 { return r.scope.ID + ":" + r.selector + ":" + r.tag }
func (r *legacyRetirement) Tag() string                 { return r.tag }
func (r *legacyRetirement) BeforePublish() error        { return r.scope.Err() }
func (r *legacyRetirement) CoreExited() <-chan struct{} { return r.scope.Paths.ctx.Done() }
func (r *legacyRetirement) Current(ctx context.Context) (string, error) {
	return r.manager.Current(ctx, r.selector)
}
func (r *legacyRetirement) Retire(ctx context.Context) error {
	r.publication.mu.Lock()
	committed := r.publication.committed
	r.publication.mu.Unlock()
	if !committed {
		return ErrOwnedSelectionPending
	}
	return r.manager.Retire(ctx, r.selector, r.tag)
}

type legacySwitchPublication struct {
	mu                                   sync.Mutex
	manager                              *Manager
	scope                                *CoreScope
	selector, previous, selected         string
	finished, committed, rollbackStarted bool
	stale                                bool
	observed                             func(string, string)
}

func (p *legacySwitchPublication) BeforePublish() error        { return p.scope.Err() }
func (p *legacySwitchPublication) CoreExited() <-chan struct{} { return p.scope.Paths.ctx.Done() }
func (p *legacySwitchPublication) Commit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rollbackStarted || p.finished && !p.committed {
		return ErrOwnedSelectionUncertain
	}
	p.finished, p.committed = true, true
	return nil
}
func (p *legacySwitchPublication) Rollback() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finished {
		if p.committed {
			return errors.New("cannot roll back a committed legacy publication")
		}
		return nil
	}
	p.rollbackStarted = true
	if p.stale {
		return ErrOwnedSelectionStale
	}
	if p.previous != p.selected {
		ctx, cancel := context.WithTimeout(p.scope.Paths.ctx, 10*time.Second)
		defer cancel()
		MutationMu.Lock()
		defer MutationMu.Unlock()
		p.manager.mu.Lock()
		defer p.manager.mu.Unlock()
		actual, err := p.manager.current(ctx, p.selector)
		if err != nil {
			return err
		}
		if actual != p.previous {
			if actual != p.selected {
				p.stale = true
				return ErrOwnedSelectionStale
			}
			if err := p.manager.override(ctx, p.selector, p.previous); err != nil {
				return err
			}
			if actual, err := p.manager.current(ctx, p.selector); err != nil || actual != p.previous {
				return ErrOwnedSelectionUncertain
			}
		}
		if p.observed != nil {
			p.observed(p.selector, p.previous)
		}
	}
	p.finished = true
	return nil
}

func (m *Manager) switchCapturedLegacy(ctx context.Context, selector, node string, definition json.RawMessage) (SwitchResult, error) {
	scope, err := m.LegacyScope()
	if err != nil {
		return SwitchResult{}, err
	}
	request, cancel := scope.RequestContext(ctx)
	defer cancel()
	// Deliberately construct a manager rather than copying its mutex or a
	// mutable provider. Commands and cleanup callbacks belong to this capture.
	captured := &Manager{Binary: m.Binary, Server: m.Server, TempDir: m.TempDir,
		Run: scope.Command, LivenessSOCKS: m.LivenessSOCKS,
		PrepareOutbound: m.PrepareOutbound, ReleaseOutbound: m.ReleaseOutbound}
	var observed func(string, string)
	if m.RouteObserver != nil {
		observed = m.RouteObserver()
		captured.RouteObserver = func() func(string, string) { return observed }
	}
	result, err := captured.switchLegacy(request, selector, node, definition)
	if err != nil {
		return result, err
	}
	publication := &legacySwitchPublication{manager: captured, scope: scope, selector: selector, previous: result.PreviousTag, selected: result.SelectedTag, observed: observed}
	result.Publication = publication
	if err == nil && result.Changed && result.PreviousTag != "" && result.PreviousTag != "block" && result.PreviousTag != "direct-wan" {
		result.Retirement = &legacyRetirement{manager: captured, scope: scope, selector: selector, tag: result.PreviousTag, publication: publication}
	}
	return result, err
}
