package refresh

import (
	"context"
	"errors"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// ErrGraphActivationRejected means the candidate failed runtime staging and
// the preceding graph and its selectors were verified after rollback.
var ErrGraphActivationRejected = errors.New("graph activation rejected; previous routes retained")

type GraphRuntimePublication interface {
	xray.SwitchPublication
	BeforePublish() error
}

// GraphActivation stages and reads back the candidate's runtime selections.
// If it touches selectors before returning an error, it must return the
// transaction that owns their rollback and the exact core it used.
type GraphActivation func(context.Context, *generation.StateSnapshot) (GraphRuntimePublication, error)

// CommitGraph publishes the one authoritative head after runtime readback.
// The same coordinator fences legacy writes and retains uncertain graph
// transactions for the existing recovery worker. Callers retain ownership of
// their initial snapshot handles.
func (s *Service) CommitGraph(ctx context.Context, expected generation.StateHead, previous, candidate *generation.StateSnapshot, activate GraphActivation) (generation.StateHead, error) {
	return s.commitGraph(ctx, expected, previous, candidate, activate, false)
}

// CommitGraphInteractive can wait briefly for a busy head read before live
// staging. The already prepared candidate and its exact expected head remain
// fixed; normal background publications still fail fast on contention.
func (s *Service) CommitGraphInteractive(ctx context.Context, expected generation.StateHead, previous, candidate *generation.StateSnapshot, activate GraphActivation) (generation.StateHead, error) {
	return s.commitGraph(ctx, expected, previous, candidate, activate, true)
}

func (s *Service) commitGraph(ctx context.Context, expected generation.StateHead, previous, candidate *generation.StateSnapshot, activate GraphActivation, retryBusyHead bool) (generation.StateHead, error) {
	var empty generation.StateHead
	previousID := ""
	if previous != nil {
		previousID = previous.Ref().Generation
	}
	if activate == nil || candidate == nil || previousID != expected.StateID() {
		return empty, generation.ErrInvalidState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return empty, errors.New("subscription publication coordinator is closed")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := s.reconcilePublication(ctx); err != nil {
		return empty, err
	}
	if len(s.retirements) != 0 {
		return empty, ErrRetirementDeliveryPending
	}
	checkPrevious := func() error {
		head, err := s.Store.CaptureStateHead()
		if err != nil {
			return err
		}
		if head.Token() != expected.Token() {
			return generation.ErrStateConflict
		}
		return nil
	}
	if retryBusyHead {
		if err := waitForGraphHead(ctx, checkPrevious); err != nil {
			return empty, err
		}
	} else if err := checkPrevious(); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	publish, err := s.Store.NewStatePublication(expected, candidate)
	if err != nil {
		return empty, err
	}
	release := []func(){func() { _ = publish.Close() }}
	if previous != nil {
		holdPrevious, err := previous.Hold()
		if err != nil {
			publish.Close()
			return empty, err
		}
		release = append(release, func() { _ = holdPrevious() })
	}
	defer func() {
		for _, apply := range release {
			apply()
		}
	}()
	runtime, err := activate(ctx, candidate)
	if runtime == nil {
		return empty, errors.Join(err, errors.New("graph runtime supplied no activation receipt"))
	}
	if runtime.CoreExited() == nil {
		return empty, errors.Join(err, runtime.Rollback(), errors.New("graph activation has no captured core"))
	}
	pending := func(confirm func(context.Context) (bool, error), repair *pendingRollback) {
		s.pending = &pendingPublication{
			generation: candidate.Ref().Generation, publication: runtime, release: release, confirm: confirm, rollback: repair,
		}
		release = nil
		s.signalRecoveryLocked()
	}
	rollback := func(cause error) error {
		repair := &pendingRollback{check: checkPrevious, selector: runtime}
		if repairErr := repair.attempt(false); repairErr != nil {
			pending(nil, repair)
			return errors.Join(cause, repairErr)
		}
		return cause
	}
	if err != nil {
		if rolledBack := rollback(err); s.pending != nil || checkPrevious() != nil {
			return empty, rolledBack
		}
		select {
		case <-runtime.CoreExited():
			return empty, err
		default:
			return empty, errors.Join(ErrGraphActivationRejected, err)
		}
	}
	if err := runtime.BeforePublish(); err != nil {
		return empty, rollback(err)
	}
	head, err := publish.Publish(ctx)
	confirm := func(ctx context.Context) (bool, error) {
		_, err := publish.Confirm(ctx)
		return true, err
	}
	if err != nil {
		// If reading the pointer is itself unavailable, retain the transaction
		// until we can distinguish an unpublished or visible candidate.
		if generation.PublicationChanged(err) {
			pending(confirm, nil)
			return head, err
		}
		if checkPrevious() != nil {
			repair := &pendingRollback{selector: runtime}
			pending(func(ctx context.Context) (bool, error) {
				if checkPrevious() == nil {
					return false, repair.attempt(true)
				}
				return confirm(ctx)
			}, nil)
			return head, err
		}
		return empty, rollback(err)
	}
	if err := runtime.Commit(); err != nil {
		pending(confirm, nil)
		return head, err
	}
	return head, nil
}

func waitForGraphHead(ctx context.Context, check func() error) error {
	err := check()
	if !errors.Is(err, generation.ErrStateBusy) {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-wait.Done():
			if err := ctx.Err(); err != nil {
				return err
			}
			return generation.ErrStateBusy
		case <-tick.C:
			err := check()
			if !errors.Is(err, generation.ErrStateBusy) {
				return err
			}
		}
	}
}
