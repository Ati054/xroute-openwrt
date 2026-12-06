package xray

import (
	"context"
	"errors"
	"fmt"
	xrouter "github.com/xtls/xray-core/app/router"
	"testing"
	"time"
)

func TestOwnedPolicySelectionRejectsOutageProofAfterABA(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	const primary, aux = "resproxy-main", "outbound-health-probe"
	initial, err := runtime.BeginPolicySelection(t.Context(), primary, aux, "block", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := initial.Commit(); err != nil {
		t.Fatal(err)
	}
	proof, err := runtime.ObserveSelection(t.Context(), primary)
	if err != nil {
		t.Fatal(err)
	}
	commitOwned(t, runtime, primary, "A", 441)
	blockOwned(t, runtime, primary)
	current, err := runtime.ObserveSelection(t.Context(), primary)
	if err != nil {
		t.Fatal(err)
	}
	if current.Tag != proof.Tag || current.Revision <= proof.Revision {
		t.Fatal("fixture did not create same-tag ABA", current, proof)
	}
	if group, err := runtime.BeginExistingPolicySelection(t.Context(), primary, aux, proof, true); group != nil || !errors.Is(err, ErrOwnedSelectionStale) {
		t.Fatal("stale outage proof authorized WAN", err)
	}
	if actual, err := runtime.Current(t.Context(), aux); err != nil || actual != "block" {
		t.Fatal("stale proof changed auxiliary", actual, err)
	}
	blockOwned(t, runtime, aux)
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestCoreSelectorRevisionCarriesChoiceThroughRulesReload(t *testing.T) {
	r := new(xrouter.Router)
	config := &xrouter.Config{BalancingRule: []*xrouter.BalancingRule{{Tag: "policy", OutboundSelector: []string{"node-"}}}}
	if err := r.Init(t.Context(), config, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.SetOverrideTarget("policy", "A"); err != nil {
		t.Fatal(err)
	}
	_, revision, err := r.GetOverrideTargetVersion("policy")
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 3; n++ {
		if err := r.ReloadRules(config, false); err != nil {
			t.Fatal(err)
		}
		if tag, after, err := r.GetOverrideTargetVersion("policy"); err != nil || tag != "A" || after != revision {
			t.Fatal("rules-only reload changed explicit selection", tag, revision, after, err)
		}
	}
	if err := r.SetOverrideTarget("policy", "A"); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := r.GetOverrideTargetVersion("policy")
	if err != nil || fresh <= revision {
		t.Fatal("explicit same-tag write did not advance revision", err)
	}
	if err := r.ReloadRules(&xrouter.Config{}, false); err != nil {
		t.Fatal(err)
	}
	if err := r.ReloadRules(config, false); err != nil {
		t.Fatal(err)
	}
	if err := r.SetOverrideTarget("policy", "A"); err != nil {
		t.Fatal(err)
	}
	if changed, err := r.CompareAndSetOverrideTargetVersion(t.Context(), "policy", "A", fresh, "B"); err != nil || changed {
		t.Fatal("removed/recreated selector accepted old revision", changed, err)
	}
}

func TestCoreSelectorRevisionCASReceiptCannotBecomeLaterWritersReceipt(t *testing.T) {
	r := new(xrouter.Router)
	config := &xrouter.Config{BalancingRule: []*xrouter.BalancingRule{{Tag: "policy", OutboundSelector: []string{"node-"}}}}
	if err := r.Init(t.Context(), config, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.SetOverrideTarget("policy", "A"); err != nil {
		t.Fatal(err)
	}
	_, before, err := r.GetOverrideTargetVersion("policy")
	if err != nil {
		t.Fatal(err)
	}
	tag, receipt, changed, err := r.CompareAndSetOverrideTargetReceipt(t.Context(), "policy", "A", before, true, "B")
	if err != nil || !changed || tag != "B" || receipt <= before {
		t.Fatal("CAS lacked own atomic receipt", tag, receipt, changed, err)
	}
	for _, target := range []string{"C", "B"} {
		if err := r.SetOverrideTarget("policy", target); err != nil {
			t.Fatal(err)
		}
	}
	_, later, err := r.GetOverrideTargetVersion("policy")
	if err != nil || later <= receipt {
		t.Fatal("ABA fixture lacks new publication", err)
	}
	if changed, err := r.CompareAndSetOverrideTargetVersion(t.Context(), "policy", "B", receipt, "A"); err != nil || changed {
		t.Fatal("old CAS receipt adopted new same-tag writer", changed, err)
	}
}

func TestOwnedProbeLateCleanupCannotBlockNewLaneJobAfterABA(t *testing.T) {
	_, runtime := ownedSelectorFixture(t)
	const selector = "outbound-health-probe"
	root, err := runtime.Acquire(t.Context(), ownedBare(t, 441, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Release()
	selectRoot := func() OwnedSelectionState {
		tx, err := runtime.BeginPinnedSelection(t.Context(), selector, root)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		state, err := tx.CommittedState()
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	old := selectRoot()
	blockOwned(t, runtime, selector)
	fresh := selectRoot()
	if fresh.Tag != old.Tag || fresh.Revision <= old.Revision {
		t.Fatal("fixture lacks retained-tag ABA")
	}
	if tx, err := runtime.BeginGuardedStaticSelection(t.Context(), selector, "block", old); tx != nil || !errors.Is(err, ErrOwnedSelectionStale) {
		t.Fatal("old cleanup consumed new job", err)
	}
	if actual, err := runtime.ObserveSelection(t.Context(), selector); err != nil || actual.Tag != fresh.Tag || actual.Revision != fresh.Revision {
		t.Fatal("old cleanup changed new lane job", actual, err)
	}
	tx, err := runtime.BeginGuardedStaticSelection(t.Context(), selector, "block", fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	root.Release()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedTransactionRollbackDoesNotAdoptForeignSameTagRevision(t *testing.T) {
	for _, sameTagOnly := range []bool{false, true} {
		t.Run(fmt.Sprint(sameTagOnly), func(t *testing.T) {
			engine, runtime := ownedSelectorFixture(t)
			blockOwned(t, runtime, "resproxy-main")
			tx, err := runtime.BeginStaticSelection(t.Context(), "resproxy-main", "direct-wan")
			if err != nil {
				t.Fatal(err)
			}
			if !sameTagOnly {
				if _, err := engine.Command(t.Context(), "unused", "api", "bo", "-b", "resproxy-main", "block"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := engine.Command(t.Context(), "unused", "api", "bo", "-b", "resproxy-main", "direct-wan"); err != nil {
				t.Fatal(err)
			}
			before, err := runtime.ObserveSelection(t.Context(), "resproxy-main")
			if err != nil {
				t.Fatal(err)
			}
			if before.Revision <= tx.targetRevision {
				t.Fatal("foreign publication did not advance revision")
			}
			if err := tx.Rollback(t.Context()); !errors.Is(err, ErrOwnedSelectionUncertain) {
				t.Fatal("rollback adopted a foreign receipt", err)
			}
			after, err := runtime.ObserveSelection(t.Context(), "resproxy-main")
			if err != nil || after != before {
				t.Fatal("rollback overwrote newer writer", before, after, err)
			}
			if !runtime.SelectionState("resproxy-main").Pending {
				t.Fatal("uncertain foreign publication released its guard")
			}
		})
	}
}
