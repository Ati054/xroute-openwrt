package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type stagedFakeRuntime struct {
	fakeRuntime
	publication *testSwitchPublication
}

type testSwitchPublication struct {
	commit     func() error
	rollback   func() error
	admission  func() error
	coreExited <-chan struct{}
}

func (p *testSwitchPublication) BeforePublish() error {
	if p.admission != nil {
		return p.admission()
	}
	return nil
}

func (p *testSwitchPublication) Commit() error   { return p.commit() }
func (p *testSwitchPublication) Rollback() error { return p.rollback() }
func (p *testSwitchPublication) CoreExited() <-chan struct{} {
	if p.coreExited != nil {
		return p.coreExited
	}
	// The default fake has no live process or data-plane producers.
	done := make(chan struct{})
	close(done)
	return done
}

func (r *stagedFakeRuntime) BeginSwitch(ctx context.Context, selector, node string, definition json.RawMessage) (xray.SwitchResult, error) {
	result, err := r.fakeRuntime.Switch(ctx, selector, node, definition)
	result.Publication = r.publication
	return result, err
}

func TestPublicationTransactionCommitsOnlyAfterCatalogAndIgnoresLateCancellation(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	committed, rolledBack := false, false
	runtime := &stagedFakeRuntime{fakeRuntime: fakeRuntime{previousTag: "old"}, publication: &testSwitchPublication{
		commit: func() error {
			if _, nodes, err := store.Current(); err != nil || len(nodes) != 1 {
				t.Fatal("selector ownership committed before catalog", err, nodes)
			}
			committed = true
			return nil
		},
		rollback: func() error { rolledBack = true; return nil },
	}}
	service := Service{Store: store, Runtime: runtime,
		publish: func(id string) error {
			if err := store.Publish(id); err != nil {
				return err
			}
			cancel() // Cancellation after the durable boundary cannot undo it.
			return nil
		},
	}
	defer service.Close()
	result, err := service.Apply(ctx, "provider", []byte(linkCA), 10, "main", firstNode)
	if err != nil || !committed || rolledBack || result.OldTag != "" {
		t.Fatal("durable publication did not finalize owned transaction", result, err, committed, rolledBack)
	}
}

func TestPublicationTransactionRollsBackOnCancellationBeforeCatalog(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rolledBack := false
	runtime := &stagedFakeRuntime{fakeRuntime: fakeRuntime{previousTag: "old"}, publication: &testSwitchPublication{
		commit:   func() error { t.Fatal("cancelled transaction committed"); return nil },
		rollback: func() error { rolledBack = true; return nil },
	}}
	service := Service{Store: store, Runtime: runtime,
		AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
			cancel()
			return func() error { return nil }, nil
		},
	}
	_, err := service.Apply(ctx, "provider", []byte(linkCA), 10, "main", firstNode)
	if !errors.Is(err, context.Canceled) || !rolledBack || runtime.restored != "" {
		t.Fatal("cancelled publication did not use the captured transaction rollback", err, rolledBack, runtime.restored)
	}
}

func TestPublicationTransactionUncertainDurabilityDoesNotReleaseEitherPath(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	finalized := false
	runtime := &stagedFakeRuntime{fakeRuntime: fakeRuntime{previousTag: "old"}, publication: &testSwitchPublication{
		commit:   func() error { finalized = true; return nil },
		rollback: func() error { finalized = true; return nil },
	}}
	service := Service{Store: store, Runtime: runtime,
		publish: func(id string) error {
			if err := store.Publish(id); err != nil {
				return err
			}
			return &generation.PublicationError{GenerationID: id, Visible: true, Err: errors.New("sync failed")}
		},
	}
	defer service.Close()
	result, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode)
	if !generation.PublicationChanged(err) || finalized || result.OldTag != "" {
		t.Fatal("uncertain durability prematurely finalized path ownership", result, err, finalized)
	}
}

func TestPublicationTransactionRetryReconcilesBeforeStartingAnotherSwitch(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	commits, rollbacks := 0, 0
	runtime := &stagedFakeRuntime{fakeRuntime: fakeRuntime{previousTag: "old"}, publication: &testSwitchPublication{
		commit:   func() error { commits++; return nil },
		rollback: func() error { rollbacks++; return nil },
	}}
	service := Service{Store: store, Runtime: runtime, publish: func(id string) error {
		if err := store.Publish(id); err != nil {
			return err
		}
		return &generation.PublicationError{GenerationID: id, Visible: true, Err: errors.New("sync failed")}
	}}
	defer service.Close()
	_, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode)
	if !generation.PublicationChanged(err) || service.pending == nil || commits != 0 || rollbacks != 0 {
		t.Fatal("uncertain publication was not retained", err, commits, rollbacks)
	}
	service.publish = nil
	runtime.afterSwitch = func() {
		if commits != 1 {
			t.Fatal("new switch preceded durability reconciliation", commits)
		}
	}
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err != nil {
		t.Fatal(err)
	}
	if service.pending != nil || commits != 2 || rollbacks != 0 {
		t.Fatal("reconciled publication left pending ownership", commits, rollbacks)
	}
}

func TestPublicationTransactionPostCommitFailureRetainsReadersUntilReconciled(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	commitErr := errors.New("injected ownership commit uncertainty")
	commits, rollbacks, pools := 0, 0, 0
	runtime := &stagedFakeRuntime{fakeRuntime: fakeRuntime{previousTag: "old"}, publication: &testSwitchPublication{
		commit: func() error {
			commits++
			if commits <= 2 {
				return commitErr
			}
			return nil
		},
		rollback: func() error { rollbacks++; return nil },
	}}
	service := Service{Store: store, Runtime: runtime, AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
		pools++
		return func() error { rollbacks++; return nil }, nil
	}}
	defer service.Close()
	result, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode)
	if !errors.Is(err, commitErr) || service.pending == nil || len(service.pending.release) == 0 || commits != 1 || pools != 1 || rollbacks != 0 || result.OldTag != "" {
		t.Fatal("post-publish commit failure dropped pending ownership or catalog readers", err, commits, pools, rollbacks)
	}
	if current, _, err := store.CurrentMetadata(); err != nil || current != result.GenerationID {
		t.Fatal("commit uncertainty changed published catalog", current, err)
	}
	pending := service.pending
	released := 0
	for i, release := range pending.release {
		pending.release[i] = func() { released++; release() }
	}
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); !errors.Is(err, commitErr) || service.pending != pending || released != 0 || pools != 1 || commits != 2 {
		t.Fatal("retry released uncertain readers or started a new transaction", err, released, pools, commits)
	}
	runtime.afterSwitch = func() {
		if commits != 3 || released != len(pending.release) {
			t.Fatal("new switch preceded full reconciliation", commits, released)
		}
	}
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err != nil {
		t.Fatal(err)
	}
	if service.pending != nil || commits != 4 || pools != 2 || rollbacks != 0 {
		t.Fatal("reconciled commit left a split publication", commits, pools, rollbacks)
	}
}

func TestPublicationTransactionCoreWithdrawalDoesNotPublishAfterPoolUpdate(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	updated, poolRollback, selectorRollback := false, false, false
	runtime := &stagedFakeRuntime{fakeRuntime: fakeRuntime{previousTag: "old"}, publication: &testSwitchPublication{
		commit:   func() error { t.Fatal("withdrawn core committed before persistence"); return nil },
		rollback: func() error { selectorRollback = true; return nil },
		admission: func() error {
			if updated {
				return xray.ErrOwnedAdmissionStopped
			}
			return nil
		},
	}}
	service := Service{Store: store, Runtime: runtime, AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
		updated = true
		return func() error { poolRollback = true; return nil }, nil
	}}
	defer service.Close()
	_, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode)
	if !errors.Is(err, xray.ErrOwnedAdmissionStopped) || !poolRollback || !selectorRollback {
		t.Fatal("core withdrawal did not coordinate rollback", err, poolRollback, selectorRollback)
	}
	if _, _, err := store.Current(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("withdrawn core published new catalog", err)
	}
}
