package refresh

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
)

func TestPublicationRecoveryRetriesOnlyTheUnfinishedPartOfRollback(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	exited := make(chan struct{})
	defer close(exited)
	var allow atomic.Bool
	var selectorCalls, poolCalls atomic.Int32
	publication := &testSwitchPublication{
		coreExited: exited,
		commit: func() error {
			t.Error("a failed candidate was committed")
			return nil
		},
		rollback: func() error {
			selectorCalls.Add(1)
			if !allow.Load() {
				return errors.New("injected lost rollback acknowledgement")
			}
			return nil
		},
	}
	resolved := make(chan struct{}, 1)
	service := Service{
		Store:   store,
		Runtime: &stagedFakeRuntime{publication: publication},
		AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
			return func() error { poolCalls.Add(1); return nil }, errors.New("reject unpublished pool")
		},
		OnRecovery: func(_ string, err error) {
			if err == nil {
				resolved <- struct{}{}
			}
		},
	}
	defer service.Close()
	apply, cancelApply := context.WithCancel(t.Context())
	defer cancelApply()
	if _, err := service.Apply(apply, "provider", []byte(linkCA), 10, "main", firstNode); err == nil {
		t.Fatal("fixture did not reject the candidate")
	}
	cancelApply()
	if service.pending == nil || len(service.pending.release) == 0 || poolCalls.Load() != 1 || selectorCalls.Load() != 1 {
		t.Fatal("uncertain rollback lost the original publication or its readers")
	}
	if _, _, err := store.CurrentMetadata(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed candidate replaced the original catalog", err)
	}
	allow.Store(true)
	lifetime, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- service.RunRecovery(lifetime) }()
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("recovery worker did not stop")
		}
	}()
	select {
	case <-resolved:
	case <-time.After(5 * time.Second):
		t.Fatal("rollback recovery waited for another refresh")
	}
	service.mu.Lock()
	pending := service.pending
	service.mu.Unlock()
	if pending != nil || poolCalls.Load() != 1 || selectorCalls.Load() != 2 {
		t.Fatal("recovery repeated a completed repair or still holds the candidate", poolCalls.Load(), selectorCalls.Load())
	}
}

func TestPublicationRecoveryCompletesWithoutAnotherFetchOrApply(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	caller, cancelCaller := context.WithCancel(t.Context())
	defer cancelCaller()
	lifetime, stop := context.WithCancel(t.Context())
	defer stop()
	var allow atomic.Bool
	var commits, switches atomic.Int32
	problem := errors.New("synthetic local commit unavailable")
	type event struct {
		generation string
		err        error
	}
	events := make(chan event, 4)
	runtime := &stagedFakeRuntime{publication: &testSwitchPublication{commit: func() error {
		commits.Add(1)
		if !allow.Load() {
			return problem
		}
		return nil
	}, rollback: func() error { t.Error("published state rolled back"); return nil }}}
	runtime.afterSwitch = func() { switches.Add(1) }
	service := Service{Store: store, Runtime: runtime, OnRecovery: func(generation string, err error) { events <- event{generation, err} }, publish: func(id string) error {
		if err := store.Publish(id); err != nil {
			return err
		}
		cancelCaller()
		return nil
	}}
	done := make(chan error, 1)
	go func() { done <- service.RunRecovery(lifetime) }()
	defer func() {
		stop()
		service.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("recovery worker failed to stop")
		}
	}()
	result, err := service.Apply(caller, "provider", []byte(linkCA), 10, "main", firstNode)
	if !errors.Is(err, problem) || caller.Err() == nil {
		t.Fatal("late caller cancellation fixture failed", err)
	}
	select {
	case event := <-events:
		if event.generation != result.GenerationID || !errors.Is(event.err, problem) {
			t.Fatal("recovery incident lost its generation", event)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pending publication did not wake independent recovery")
	}
	allow.Store(true)
	select {
	case event := <-events:
		if event.generation != result.GenerationID || event.err != nil {
			t.Fatal("recovery did not finish the original publication", event)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("recovery waited for another fetch or Apply")
	}
	service.mu.Lock()
	pending := service.pending
	service.mu.Unlock()
	if pending != nil || commits.Load() < 2 || switches.Load() != 1 {
		t.Fatal("recovery started another selector transaction or left pending ownership", commits.Load(), switches.Load())
	}
	service.Close()
}

func TestPublicationCloseRetainsReadersUntilActualCoreExit(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	exited := make(chan struct{})
	exit := sync.OnceFunc(func() { close(exited) })
	defer exit()
	runtime := &stagedFakeRuntime{publication: &testSwitchPublication{coreExited: exited, commit: func() error { return errors.New("uncertain") }, rollback: func() error { t.Error("shutdown rolled back published state"); return nil }}}
	service := Service{Store: store, Runtime: runtime}
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err == nil {
		t.Fatal("uncertain fixture did not fail")
	}
	if service.pending == nil || len(service.pending.release) == 0 {
		t.Fatal("uncertain publication not retained")
	}
	var releases atomic.Int32
	count := len(service.pending.release)
	var readers sync.WaitGroup
	readers.Add(count)
	for i, release := range service.pending.release {
		service.pending.release[i] = func() { release(); releases.Add(1); readers.Done() }
	}
	released := make(chan struct{})
	go func() { readers.Wait(); close(released) }()
	defer func() {
		exit()
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Error("actual exit did not release retained readers")
		}
	}()
	closed := make(chan struct{})
	go func() { service.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("coordinator Close waited for supervisor core exit")
	}
	if releases.Load() != 0 {
		t.Fatal("coordinator shutdown released readers before actual core exit")
	}
	service.Close()
	if releases.Load() != 0 {
		t.Fatal("repeated Close released pending readers")
	}
	exit()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("captured actual exit did not release readers")
	}
	if int(releases.Load()) != count {
		t.Fatal("exit released readers more than once", releases.Load(), count)
	}
}

func TestPublicationRecoveryDoesNotOverwriteForeignPointer(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	var commits, rollbacks int
	runtime := &stagedFakeRuntime{publication: &testSwitchPublication{
		commit:   func() error { commits++; return errors.New("uncertain local commit") },
		rollback: func() error { rollbacks++; return nil },
	}}
	service := Service{Store: store, Runtime: runtime}
	defer service.Close()
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err == nil {
		t.Fatal("uncertain fixture did not fail")
	}
	pending := service.pending
	if pending == nil || len(pending.release) == 0 {
		t.Fatal("uncertain readers were not retained")
	}
	foreign, err := store.Stage([]catalog.Node{{ID: "foreign", ProviderID: "other", Protocol: "vless", Server: "foreign.example", Port: 443}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(foreign); err != nil {
		t.Fatal(err)
	}
	var released int
	for i, release := range pending.release {
		pending.release[i] = func() { released++; release() }
	}
	service.mu.Lock()
	err = service.reconcilePublication(t.Context())
	service.mu.Unlock()
	if err == nil || service.pending != pending || commits != 1 || rollbacks != 0 || released != 0 {
		t.Fatal("foreign pointer was reconciled by mutating one side", err, commits, rollbacks, released)
	}
	if current, _, err := store.CurrentMetadata(); err != nil || current != foreign {
		t.Fatal("recovery overwrote a foreign publication", current, err)
	}
}

func TestPublicationRecoveryCancellationRetainsPendingReaders(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	runtime := &stagedFakeRuntime{publication: &testSwitchPublication{
		commit:   func() error { return errors.New("uncertain") },
		rollback: func() error { t.Error("cancelled worker rolled back a visible publication"); return nil },
	}}
	service := Service{Store: store, Runtime: runtime}
	defer service.Close()
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err == nil {
		t.Fatal("uncertain fixture did not fail")
	}
	pending := service.pending
	if pending == nil || len(pending.release) == 0 {
		t.Fatal("uncertain fixture lost its readers")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := service.RunRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if service.pending != pending || service.recoveryRunning {
		t.Fatal("cancelled worker discarded pending ownership or stayed registered")
	}
	if _, _, err := store.CurrentMetadata(); err != nil {
		t.Fatal("cancelled recovery damaged the published catalog", err)
	}
}

func TestPublicationRecoveryCatalogOnlyNeedsNoSelectorOrNewFetch(t *testing.T) {
	for _, offline := range []bool{false, true} {
		name := "unselected-live"
		if offline {
			name = "offline-import"
		}
		t.Run(name, func(t *testing.T) {
			store := generation.Store{Root: t.TempDir()}
			runtime := &fakeRuntime{}
			resolved := make(chan string, 1)
			service := Service{Store: store, OnRecovery: func(id string, err error) {
				if err != nil {
					t.Error("catalog-only durability retry failed", err)
				}
				resolved <- id
			}, publish: func(id string) error {
				if err := store.Publish(id); err != nil {
					return err
				}
				return &generation.PublicationError{GenerationID: id, Visible: true, Err: errors.New("lost directory sync acknowledgement")}
			}}
			defer service.Close()
			var result Result
			var err error
			if offline {
				result, err = service.Import(t.Context(), "provider", []byte(linkCA), 10)
			} else {
				service.Runtime = runtime
				result, err = service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", func([]catalog.Node) (string, error) { return "", nil })
			}
			if !generation.PublicationChanged(err) || service.pending == nil || service.pending.publication != nil || len(service.pending.release) == 0 || runtime.calls != 0 {
				t.Fatal("catalog-only uncertainty was not retained independently of selectors", err, runtime.calls)
			}
			pending := service.pending
			var releases atomic.Int32
			for i, release := range pending.release {
				pending.release[i] = func() { release(); releases.Add(1) }
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- service.RunRecovery(ctx) }()
			defer func() {
				cancel()
				service.Close()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(5 * time.Second):
					t.Error("catalog-only recovery failed to stop")
				}
			}()
			select {
			case id := <-resolved:
				if id != result.GenerationID {
					t.Fatal("recovery committed another generation", id)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("catalog-only publication waited for another fetch or Apply")
			}
			service.mu.Lock()
			remaining := service.pending
			service.mu.Unlock()
			if remaining != nil || int(releases.Load()) != len(pending.release) || runtime.calls != 0 {
				t.Fatal("catalog-only recovery leaked readers or started a selector", releases.Load(), runtime.calls)
			}
		})
	}
}

func TestPublicationRecoveryCancelDuringCommitAndCloseKeepsOriginalReaders(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	exited := make(chan struct{})
	exit := sync.OnceFunc(func() { close(exited) })
	defer exit()
	entered, permit := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(permit) })
	defer unblock()
	var commits atomic.Int32
	runtime := &stagedFakeRuntime{publication: &testSwitchPublication{
		coreExited: exited,
		commit: func() error {
			if commits.Add(1) == 2 {
				close(entered)
				<-permit
			}
			return errors.New("uncertain local ownership")
		},
		rollback: func() error { t.Error("closing recovery rolled back a published catalog"); return nil },
	}}
	service := Service{Store: store, Runtime: runtime}
	defer service.Close()
	if _, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode); err == nil {
		t.Fatal("uncertain fixture did not fail")
	}
	pending := service.pending
	if pending == nil || len(pending.release) == 0 {
		t.Fatal("fixture lost pending readers")
	}
	var releases atomic.Int32
	var readers sync.WaitGroup
	readers.Add(len(pending.release))
	for i, release := range pending.release {
		pending.release[i] = func() { release(); releases.Add(1); readers.Done() }
	}
	released := make(chan struct{})
	go func() { readers.Wait(); close(released) }()
	defer func() {
		unblock()
		service.Close()
		exit()
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Error("actual exit did not release pending readers")
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- service.RunRecovery(ctx) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		unblock()
		t.Fatal("recovery did not reach the local commit")
	}
	cancel()
	closed := make(chan struct{})
	go func() { service.Close(); close(closed) }()
	unblock()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close and recovery deadlocked")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled recovery did not finish")
	}
	if releases.Load() != 0 {
		t.Fatal("worker cancellation or Close impersonated actual core exit")
	}
	exit()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("original core exit did not release its readers")
	}
	service.Close()
	if int(releases.Load()) != len(pending.release) || commits.Load() != 2 {
		t.Fatal("shutdown repeated ownership operations", releases.Load(), commits.Load())
	}
}

func TestPublicationCloseCatalogOnlyReleasesReadersOnce(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	service := Service{Store: store, publish: func(id string) error {
		if err := store.Publish(id); err != nil {
			return err
		}
		return &generation.PublicationError{GenerationID: id, Visible: true, Err: errors.New("uncertain directory sync")}
	}}
	defer service.Close()
	if _, err := service.Import(t.Context(), "provider", []byte(linkCA), 10); !generation.PublicationChanged(err) {
		t.Fatal("catalog-only fixture did not publish uncertainly", err)
	}
	pending := service.pending
	if pending == nil || pending.publication != nil || len(pending.release) == 0 {
		t.Fatal("catalog-only publication not retained")
	}
	var releases int
	for i, release := range pending.release {
		pending.release[i] = func() { release(); releases++ }
	}
	service.Close()
	service.Close()
	if releases != len(pending.release) || service.pending != nil {
		t.Fatal("catalog-only Close leaked or repeated a reader release", releases)
	}
}
