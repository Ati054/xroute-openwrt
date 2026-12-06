package refresh

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type pendingPublication struct {
	generation  string
	publication xray.SwitchPublication
	retirement  xray.RetirementIntent
	release     []func()
	rollback    *pendingRollback
	confirm     func(context.Context) (commit bool, err error)
}

// Keep each repair independently. The selector may already have been
// restored when rebuilding the old health pool fails, or vice versa.
type pendingRollback struct {
	previous string
	pool     func() error
	selector xray.SwitchPublication
	check    func() error
}

func (r *pendingRollback) attempt(recovering bool) error {
	var poolErr, selectorErr error
	if r.pool != nil {
		poolErr = r.pool()
		if poolErr == nil {
			r.pool = nil
		}
	}
	if r.selector != nil && recovering {
		select {
		case <-r.selector.CoreExited():
			// Changes cannot survive in an exited core. No API call is
			// necessary, and a replacement core must not be mutated.
			r.selector = nil
		default:
		}
	}
	if r.selector != nil {
		selectorErr = r.selector.Rollback()
		if selectorErr == nil {
			r.selector = nil
		}
	}
	return errors.Join(poolErr, selectorErr)
}

// Close stops admission/recovery without deciding an uncertain publication or
// waiting for its core (the supervisor may stop it only after Close returns).
// Pending readers transfer to the original actual-exit receipt, not to an
// admission/nonce event. The caller joins RunRecovery during its shutdown.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.signalRecoveryLocked()
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	if pending == nil {
		return
	}
	release := sync.OnceFunc(func() {
		for _, release := range pending.release {
			release()
		}
	})
	if pending.publication == nil {
		// No selector transaction owns these readers. A catalog-only import
		// must still retry durability while live, but has no captured core to
		// await once its coordinator has stopped.
		release()
		return
	}
	exited := pending.publication.CoreExited()
	select {
	case <-exited:
		release()
	default:
		go func() { <-exited; release() }()
	}
}

func (s *Service) signalRecoveryLocked() {
	if s.recoveryWake == nil {
		s.recoveryWake = make(chan struct{}, 1)
	}
	select {
	case s.recoveryWake <- struct{}{}:
	default:
	}
}

// RunRecovery completes durable publication or rollback independently of the
// request that produced it. An unchanged source/HTTP304 or a long update
// interval must not leave owned selectors pending indefinitely. The worker
// sleeps on an event when idle; timers only retry failed local reconciliation.
// The caller runs exactly one worker in the coordinator's lifetime and joins
// it during shutdown. Commit remains a bounded local ownership transfer.
func (s *Service) RunRecovery(ctx context.Context) error {
	if ctx == nil {
		return errors.New("publication recovery context is required")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	if s.recoveryRunning {
		s.mu.Unlock()
		return errors.New("publication recovery worker is already running")
	}
	s.recoveryRunning = true
	if s.recoveryWake == nil {
		s.recoveryWake = make(chan struct{}, 1)
	}
	if s.pending != nil {
		s.signalRecoveryLocked()
	}
	wake := s.recoveryWake
	onRecovery := s.OnRecovery
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.recoveryRunning = false; s.mu.Unlock() }()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		}
		delay := 100 * time.Millisecond
		reported, generation := false, ""
		for {
			if ctx.Err() != nil {
				return nil
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return nil
			}
			pending := s.pending
			var err error
			if pending != nil {
				if generation != pending.generation {
					generation = pending.generation
					reported = false
				}
				err = s.reconcilePublication(ctx)
			}
			s.mu.Unlock()
			if pending == nil || err == nil {
				if (reported || pending != nil) && onRecovery != nil {
					onRecovery(generation, nil)
				}
				break
			}
			if !reported && onRecovery != nil {
				onRecovery(generation, err)
			}
			reported = true
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-wake:
				timer.Stop()
			case <-timer.C:
			}
			delay = min(delay*2, 2*time.Second)
		}
	}
}

// Called under the service's publication coordinator lock. A retry first
// completes the already visible pointer; it must not start another selector
// transaction and encounter its own retained pending slot indefinitely.
func (s *Service) reconcilePublication(ctx context.Context) error {
	pending := s.pending
	if pending == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if rollback := pending.rollback; rollback != nil {
		if rollback.check != nil {
			if err := rollback.check(); err != nil {
				return err
			}
		} else {
			actual, _, err := s.Store.CurrentMetadata()
			if err != nil && !(rollback.previous == "" && errors.Is(err, os.ErrNotExist)) {
				return err
			}
			if actual != rollback.previous {
				return errors.New("catalog changed during uncertain rollback")
			}
		}
		if err := rollback.attempt(true); err != nil {
			return err
		}
	} else {
		commit := true
		if pending.confirm != nil {
			var err error
			commit, err = pending.confirm(ctx)
			if err != nil {
				return err
			}
		} else {
			if err := s.Store.ConfirmPublished(pending.generation); err != nil {
				return err
			}
		}
		if commit && pending.publication != nil {
			if err := pending.publication.Commit(); err != nil {
				return err
			}
		}
		if commit && pending.retirement != nil {
			s.retirements = append(s.retirements, pending.retirement)
		}
	}
	for _, release := range pending.release {
		release()
	}
	s.pending = nil
	return nil
}

func pinPublicationCatalogs(ctx context.Context, groups ...[]catalog.Node) ([]func(), error) {
	seen := map[catalog.RecordRoot]bool{}
	var releases []func()
	var result error
	for _, nodes := range groups {
		for _, node := range nodes {
			if node.Record == nil || node.Record.Root == nil || seen[*node.Record.Root] {
				continue
			}
			seen[*node.Record.Root] = true
			release, err := catalog.PinRecordRoot(ctx, node.Record.Root)
			if err != nil {
				result = errors.Join(result, err)
				continue
			}
			releases = append(releases, release)
		}
	}
	return releases, result
}
