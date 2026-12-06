package agentport

import (
	"context"
	"time"
)

func (control *ownedHealthControl) notifyLocked() {
	close(control.changed)
	control.changed = make(chan struct{})
}

func (runtime *xraySelectorRuntime) claimOwnedProbeJob() error {
	job := runtime.ownedProbeJob
	key := job.scope.ID + "\x00" + runtime.probeSelectorName()
	control := runtime.ownedControl
	control.mu.Lock()
	defer control.mu.Unlock()
	if control.jobs[key] != nil {
		return errHealthYield
	}
	if op := control.operations[key]; op != nil && (op.busy || op.pending != nil) {
		return errHealthYield
	}
	for goal := range control.goals {
		if goal.scope.ID == job.scope.ID && goal.selector == runtime.probeSelectorName() {
			return errHealthYield
		}
	}
	control.jobs[key] = job
	control.notifyLocked()
	return nil
}

func (runtime *xraySelectorRuntime) releaseOwnedProbeJob() {
	job := runtime.ownedProbeJob
	key := job.scope.ID + "\x00" + runtime.probeSelectorName()
	control := runtime.ownedControl
	control.mu.Lock()
	defer control.mu.Unlock()
	if control.jobs[key] == job {
		delete(control.jobs, key)
		control.notifyLocked()
	}
}

func (control *ownedHealthControl) requestRecovery() {
	control.mu.Lock()
	start := !control.worker
	if start {
		control.worker = true
	}
	control.notifyLocked()
	select {
	case control.wake <- struct{}{}:
	default:
	}
	control.mu.Unlock()
	if start {
		go control.recoverOwnedHealth()
	}
}

func (control *ownedHealthControl) addCleanupGoal(session *ownedProbeSession) {
	control.mu.Lock()
	control.goals[session] = struct{}{}
	control.mu.Unlock()
	control.requestRecovery()
}

// A single control-owned worker retains failed cleanup goals independently of
// the next URLtest. Retries are local API recovery, not node health failures.
// Every goal keeps the original core scope and exact lane publication token.
func (control *ownedHealthControl) recoverOwnedHealth() {
	delay := 100 * time.Millisecond
	for {
		control.mu.Lock()
		var operations []*ownedHealthOperation
		for _, op := range control.operations {
			if !op.busy && op.pending != nil {
				op.busy = true
				operations = append(operations, op)
			}
		}
		goals := make([]*ownedProbeSession, 0, len(control.goals))
		for goal := range control.goals {
			goals = append(goals, goal)
		}
		pending := len(goals) > 0
		for _, op := range control.operations {
			if op.busy {
				pending = true
			} else {
				pending = pending || op.pending != nil
			}
		}
		if !pending {
			control.worker = false
			control.notifyLocked()
			control.mu.Unlock()
			return
		}
		control.mu.Unlock()
		for _, op := range operations {
			publication := op.pending
			if op.scope.Err() != nil {
				op.pending = nil
			} else if reconcileOwnedOperation(op) == nil && op.selector == op.owner.probeSelectorName() {
				if state, err := publication.RestoredState(); err == nil && state.Tag != "" && state.Tag != "block" {
					control.addCleanupGoal(&ownedProbeSession{scope: op.scope, selector: op.selector, state: state, control: op.owner})
				}
			}
			control.mu.Lock()
			op.busy = false
			if op.pending == nil {
				delete(control.operations, op.scope.ID+"\x00"+op.selector)
			}
			control.notifyLocked()
			control.mu.Unlock()
		}
		for _, goal := range goals {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := goal.close(ctx)
			cancel()
			if err == nil {
				control.mu.Lock()
				delete(control.goals, goal)
				control.notifyLocked()
				control.mu.Unlock()
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-control.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		delay = min(2*delay, 2*time.Second)
	}
}

func (runtime *xraySelectorRuntime) closeOwned(ctx context.Context) error {
	if runtime.opts.CoreScope == nil {
		return nil
	}
	control := runtime.ownedControl
	control.requestRecovery()
	for {
		control.mu.Lock()
		pending := len(control.jobs) > 0 || len(control.goals) > 0 || control.worker
		for _, op := range control.operations {
			pending = pending || op.busy || op.pending != nil
		}
		changed := control.changed
		control.mu.Unlock()
		if !pending {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}
