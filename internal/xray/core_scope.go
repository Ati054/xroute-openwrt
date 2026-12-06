package xray

import (
	"context"
	"errors"
)

type CoreScopeProvider func() (*CoreScope, error)

// CoreScope is captured once for an apply/selection transaction. Its command
// runner never re-reads a supervisor's mutable current core between calls.
// Admission cancellation is distinct from Paths' actual core lifetime.
type CoreScope struct {
	ID        string
	Paths     *OwnedRuntime
	admission context.Context
	run       CommandRunner
}

func NewCoreScope(paths *OwnedRuntime, admission context.Context, run CommandRunner) (*CoreScope, error) {
	if paths == nil || admission == nil || run == nil {
		return nil, errors.New("core path scope unavailable")
	}
	scope := &CoreScope{ID: paths.CoreID(), Paths: paths, admission: admission, run: run}
	if err := scope.Err(); err != nil {
		return nil, err
	}
	return scope, nil
}

func (s *CoreScope) Err() error {
	if s == nil || s.Paths == nil || s.admission == nil || s.run == nil || s.ID != s.Paths.CoreID() {
		return errors.New("core path scope unavailable")
	}
	if err := s.admission.Err(); err != nil {
		return err
	}
	return s.Paths.AdmissionError()
}

func (s *CoreScope) RequestContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	if s.Err() != nil {
		cancel()
		return ctx, cancel
	}
	stop := context.AfterFunc(s.admission, cancel)
	if s.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}

func (s *CoreScope) Command(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if err := s.Err(); err != nil {
		return nil, err
	}
	request, cancel := s.RequestContext(ctx)
	defer cancel()
	return s.run(request, binary, args...)
}

// ConfirmedSelection pairs the committed owner with read-back from this core.
// A pending publication can have changed the physical override already; that
// intermediate override must never become evidence for a new route choice.
func (s *CoreScope) ConfirmedSelection(ctx context.Context, selector string) (OwnedSelectionState, error) {
	if err := s.Err(); err != nil {
		return OwnedSelectionState{}, err
	}
	before := s.Paths.SelectionState(selector)
	if before.Pending {
		return OwnedSelectionState{}, ErrOwnedSelectionPending
	}
	request, cancel := s.RequestContext(ctx)
	defer cancel()
	actual, err := s.Paths.ObserveSelection(request, selector)
	if err != nil {
		return OwnedSelectionState{}, err
	}
	after := s.Paths.SelectionState(selector)
	if before != after || after.Pending {
		return OwnedSelectionState{}, ErrOwnedSelectionStale
	}
	if err := request.Err(); err != nil {
		return OwnedSelectionState{}, err
	}
	if err := s.Err(); err != nil {
		return OwnedSelectionState{}, err
	}
	if (actual.Tag == "block" || actual.Tag == "direct-wan") && after.Tag == "" {
		return actual, nil
	}
	if actual.Tag == "" || actual.Tag != after.Tag || actual.Revision != after.Revision {
		return OwnedSelectionState{}, ErrOwnedSelectionStale
	}
	return after, nil
}
