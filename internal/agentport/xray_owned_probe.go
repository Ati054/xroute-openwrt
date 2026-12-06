package agentport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type ownedProbeJob struct {
	scope    *xray.CoreScope
	sessions []*ownedProbeSession // serial lane; HTTP workers do not mutate it
}

type ownedProbeSession struct {
	mu          sync.Mutex
	releaseOnce sync.Once
	closed      bool
	pending     ownedHealthPublication
	scope       *xray.CoreScope
	selector    string
	state       xray.OwnedSelectionState
	root        *xray.OwnedLease
	control     *xraySelectorRuntime
}

func (runtime *xraySelectorRuntime) runOwnedProbe(operation func(*xraySelectorRuntime) probeEvidence) (evidence probeEvidence) {
	scope, err := runtime.captureOwnedScope()
	if err != nil {
		return probeEvidence{Deferred: true}
	}
	ctx, cancel := scope.RequestContext(runtime.requestContext())
	defer cancel()
	scoped := *runtime
	scoped.probeContext = ctx
	scoped.ownedProbeJob = &ownedProbeJob{scope: scope}
	if err := scoped.claimOwnedProbeJob(); err != nil {
		return probeEvidence{Deferred: true}
	}
	defer scoped.releaseOwnedProbeJob()
	defer func() {
		// Availability joins all canceled HTTP workers; warm probes close their
		// transports before returning here. Only then can the session root go.
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := scoped.closeOwnedProbeSessions(cleanup); err != nil {
			evidence = probeEvidence{Deferred: true}
		}
		if ctx.Err() != nil || runtime.ownedScopeCurrent(scope) != nil {
			evidence = probeEvidence{Deferred: true}
		}
	}()
	return operation(&scoped)
}

func (runtime *xraySelectorRuntime) selectOwnedProbe(scope *xray.CoreScope, selector, node string, isolated bool) error {
	job := runtime.ownedProbeJob
	if job == nil || job.scope.ID != scope.ID || job.scope.Paths != scope.Paths {
		return errHealthYield
	}
	runtime.ownedControl.mu.Lock()
	claimed := runtime.ownedControl.jobs[scope.ID+"\x00"+selector] == job
	runtime.ownedControl.mu.Unlock()
	if !claimed {
		return errHealthYield
	}
	op, done, err := runtime.beginOwnedOperation(scope, selector)
	if err != nil {
		return err
	}
	defer done()
	if err := reconcileOwnedOperation(op); err != nil {
		return err
	}
	request, cancel := scope.RequestContext(runtime.requestContext())
	defer cancel()
	var root *xray.OwnedLease
	if !isolated && runtime.probePolicy != "" && runtime.probePolicySelected == node {
		state, err := runtime.readOwnedSelection(scope, runtime.probePolicy, true)
		if err != nil {
			return err
		}
		if state.Tag != runtime.probePolicyMember || state.Node != node {
			return errHealthYield
		}
		if runtime.ownedProbePolicy == nil || runtime.ownedProbePolicy.State != state || runtime.ownedProbePolicy.Contract != runtime.poolSignature || runtime.ownedProbePolicy.PolicyEpoch != runtime.ownedPolicyEpoch {
			return errHealthYield
		}
		root, err = scope.Paths.Pin(state.Tag)
		if err != nil {
			return errors.Join(errHealthYield, err)
		}
	} else if node != "block" && node != "direct-wan" {
		if runtime.isReverse(node) {
			return errIsolatedProbeUnsupported
		}
		definition, err := runtime.pool.outboundDefinition(request, node)
		if err != nil {
			return err
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		root, err = scope.Paths.AcquireFor(request, "probe:"+selector+":"+hex.EncodeToString(nonce[:]), definition)
		if err != nil {
			return err
		}
	}
	var publication *xray.OwnedSelection
	if root != nil {
		publication, err = scope.Paths.BeginPinnedSelection(request, selector, root)
	} else {
		publication, err = scope.Paths.BeginStaticSelection(request, selector, node)
	}
	if err != nil {
		root.Release()
		if publication == nil {
			return err
		}
		return rollbackOwnedOperation(op, publication, err)
	}
	if err := runtime.ownedScopeCurrent(scope); err != nil {
		root.Release()
		return rollbackOwnedOperation(op, publication, err)
	}
	if err := request.Err(); err != nil {
		root.Release()
		return rollbackOwnedOperation(op, publication, err)
	}
	if err := publication.Commit(); err != nil {
		root.Release()
		return rollbackOwnedOperation(op, publication, err)
	}
	state, err := publication.CommittedState()
	if err != nil {
		root.Release()
		return err
	}
	job.sessions = append(job.sessions, &ownedProbeSession{scope: scope, selector: selector, state: state, root: root, control: runtime})
	return nil
}

func (runtime *xraySelectorRuntime) closeOwnedProbeSessions(ctx context.Context) error {
	if runtime.ownedProbeJob == nil {
		return nil
	}
	var errs []error
	for _, session := range runtime.ownedProbeJob.sessions {
		if err := session.close(ctx); err != nil {
			runtime.ownedControl.addCleanupGoal(session)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (session *ownedProbeSession) close(ctx context.Context) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	defer session.releaseOnce.Do(session.root.Release)
	if session.closed {
		return nil
	}
	if session.scope.Err() != nil {
		session.closed = true
		return nil
	}
	op, done, err := session.control.beginOwnedOperation(session.scope, session.selector)
	if err != nil {
		return err
	}
	defer done()
	// A late older session cannot reconcile another job's failed mutation.
	if op.pending != nil {
		return errHealthYield
	}
	if session.pending != nil {
		if err := session.pending.Rollback(ctx); err != nil {
			return err
		}
		state, err := session.pending.RestoredState()
		if err != nil {
			return err
		}
		session.state = state
		session.pending = nil
	}
	publication, err := session.scope.Paths.BeginGuardedStaticSelection(ctx, session.selector, "block", session.state)
	if errors.Is(err, xray.ErrOwnedSelectionStale) {
		session.closed = true
		return nil
	} // newer lane job owns it now
	if err != nil {
		if publication != nil {
			session.pending = publication
		}
		return err
	}
	if err := publication.Commit(); err != nil {
		session.pending = publication
		return err
	}
	session.closed = true
	return nil
}

func (runtime *xraySelectorRuntime) ownedPolicyProbe(expected policyProbeScope, ctx context.Context, operation func(*xraySelectorRuntime) probeEvidence) probeEvidence {
	scope, err := runtime.captureOwnedScope()
	if err != nil {
		return probeEvidence{Deferred: true}
	}
	if err := runtime.ownedContractCurrent(); err != nil {
		return probeEvidence{Deferred: true}
	}
	scoped := *runtime
	if ctx != nil {
		scoped.probeContext = ctx
	}
	scoped.probePolicy = expected.Policy
	scoped.probePolicySelected = expected.Selected
	var before xray.OwnedSelectionState
	if expected.Policy != "" {
		before, err = scoped.readOwnedSelection(scope, expected.Policy, true)
		if err != nil {
			return probeEvidence{Deferred: true}
		}
		if expected.Member != "" && expected.Member != before.Tag {
			return probeEvidence{Deferred: true}
		}
		proof := ownedHealthProof{State: before, Contract: runtime.poolSignature, PolicyEpoch: runtime.ownedPolicyEpoch}
		if expected.Owned != nil && *expected.Owned != proof {
			return probeEvidence{Deferred: true}
		}
		scoped.ownedProbePolicy = &proof
		scoped.probePolicyMember = before.Tag
		if scoped.probePolicySelected == "" {
			scoped.probePolicySelected = before.Node
		}
	}
	result := operation(&scoped)
	if scoped.requestContext().Err() != nil || runtime.ownedScopeCurrent(scope) != nil || runtime.ownedContractCurrent() != nil {
		return probeEvidence{Deferred: true}
	}
	if expected.Policy != "" {
		after, err := scoped.readOwnedSelection(scope, expected.Policy, true)
		if err != nil || after != before {
			return probeEvidence{Deferred: true}
		}
	}
	return result
}
