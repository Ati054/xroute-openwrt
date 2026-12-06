package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	managedout "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/features/outbound"
)

func resourceRuntimeFixture(t *testing.T, prepare OwnedResourcePreparer) (*OwnedRuntime, *managedout.Manager, func()) {
	t.Helper()
	conn, manager := ownedPathFixture(t, nil)
	life, cancel := context.WithCancel(context.Background())
	runtime, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), &APIClient{conn: conn}, 1<<20, prepare)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { runtime.StopAdmission(); manager.Close(); cancel() })
	t.Cleanup(func() {
		stop()
		wait, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := runtime.WaitResourceRelease(wait); err != nil {
			t.Error("core resources did not unwind", err)
		}
	})
	return runtime, manager, stop
}

func TestOwnedResourcesRemainUntilActualDrainAfterInventoryRemoval(t *testing.T) {
	var prepared, released atomic.Int32
	runtime, manager, _ := resourceRuntimeFixture(t, func(ctx context.Context, out map[string]any) (func(), error) {
		if tag, _ := out["tag"].(string); tag == "" {
			return nil, errors.New("physical owner missing")
		}
		prepared.Add(1)
		return func() { released.Add(1) }, nil
	})
	lease, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	other, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	_, session := outbound.Acquire(manager, lease.Tag)
	defer session()
	lease.Release()
	if prepared.Load() != 1 || released.Load() != 0 {
		t.Fatal("shared construction duplicated or released helper")
	}
	other.Release()
	deadline := time.Now().Add(time.Second)
	for manager.GetHandler(lease.Tag) != nil {
		if time.Now().After(deadline) {
			t.Fatal("retirement did not unregister old handler")
		}
		time.Sleep(time.Millisecond)
	}
	if released.Load() != 0 {
		t.Fatal("inventory disappearance released a live helper")
	}
	session()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
	if released.Load() != 1 {
		t.Fatal("final drain did not release helper exactly once")
	}
}

func TestOwnedResourcesUnwindPreparationAndConstructorFailures(t *testing.T) {
	for _, preparationError := range []bool{false, true} {
		t.Run(map[bool]string{false: "constructor", true: "preparation"}[preparationError], func(t *testing.T) {
			var released atomic.Int32
			runtime, _, _ := resourceRuntimeFixture(t, func(context.Context, map[string]any) (func(), error) {
				release := func() { released.Add(1) }
				if preparationError {
					return release, errors.New("synthetic helper start failure")
				}
				return release, nil
			})
			definition := ownedBare(t, 443, "")
			if !preparationError {
				definition = json.RawMessage(`{"protocol":"invalid-test-protocol","settings":{}}`)
			}
			if lease, err := runtime.Acquire(t.Context(), definition); err == nil || lease != nil {
				t.Fatal("failed preparation/constructor admitted a path")
			}
			wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if err := runtime.WaitIdle(wait); err != nil {
				t.Fatal(err)
			}
			if released.Load() != 1 {
				t.Fatal("failed path leaked or double-released helper")
			}
		})
	}
}

func TestOwnedResourcesCoreExitReleasesEvenUnreturnedLeases(t *testing.T) {
	var released atomic.Int32
	runtime, _, stop := resourceRuntimeFixture(t, func(context.Context, map[string]any) (func(), error) { return func() { released.Add(1) }, nil })
	lease, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	stop()
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := runtime.WaitResourceRelease(wait); err != nil {
		t.Fatal(err)
	}
	if released.Load() != 1 {
		t.Fatal("actual core exit retained external resource")
	}
	lease.Release()
	lease.Release()
	if released.Load() != 1 {
		t.Fatal("late caller release released helper twice")
	}
}

func TestOwnedResourcesOneCanceledCallerCannotAbortSharedPreparation(t *testing.T) {
	entered, allow := make(chan context.Context, 1), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(allow) })
	defer unblock()
	var released atomic.Int32
	runtime, _, _ := resourceRuntimeFixture(t, func(ctx context.Context, _ map[string]any) (func(), error) {
		entered <- ctx
		select {
		case <-allow:
			return func() { released.Add(1) }, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	first, cancel := context.WithCancel(t.Context())
	defer cancel()
	type result struct {
		lease *OwnedLease
		err   error
	}
	a, b := make(chan result, 1), make(chan result, 1)
	definition := ownedBare(t, 443, "")
	go func() { l, e := runtime.Acquire(first, definition); a <- result{l, e} }()
	var preparation context.Context
	select {
	case preparation = <-entered:
	case <-time.After(time.Second):
		t.Fatal("helper preparation did not start")
	}
	go func() { l, e := runtime.Acquire(t.Context(), definition); b <- result{l, e} }()
	deadline := time.Now().Add(time.Second)
	for {
		runtime.mu.Lock()
		refs := 0
		for entry := range runtime.live {
			refs += entry.refs
		}
		runtime.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second caller did not join")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case got := <-a:
		if got.lease != nil || !errors.Is(got.err, context.Canceled) {
			t.Fatal("first caller did not detach", got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("first caller cancellation blocked")
	}
	if preparation.Err() != nil {
		t.Fatal("one caller canceled the shared helper")
	}
	unblock()
	select {
	case got := <-b:
		if got.err != nil {
			t.Fatal(got.err)
		}
		got.lease.Release()
	case <-time.After(time.Second):
		t.Fatal("second caller lost shared helper")
	}
	wait, done := context.WithTimeout(t.Context(), 3*time.Second)
	defer done()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
	if released.Load() != 1 {
		t.Fatal("shared preparation leaked helper")
	}
}

func TestOwnedResourcesCompletionAndBudgetWaitForRelease(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	runtime, _, _ := resourceRuntimeFixture(t, func(context.Context, map[string]any) (func(), error) {
		return func() { close(entered); <-release }, nil
	})
	lease, err := runtime.Acquire(t.Context(), ownedBare(t, 443, ""))
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("resource release did not start")
	}
	observe, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := lease.WaitReleased(observe); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("entry completed before external resource release", err)
	}
	runtime.mu.Lock()
	used := runtime.used
	live := len(runtime.live)
	runtime.mu.Unlock()
	if used == 0 || live != 1 {
		t.Fatal("blocked resource cleanup lost its memory reservation")
	}
	unblock()
	wait, done := context.WithTimeout(t.Context(), 3*time.Second)
	defer done()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
}
