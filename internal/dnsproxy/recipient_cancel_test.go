package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedDNSLeaderCancellationDoesNotCancelOtherRecipient(t *testing.T) {
	s := &server{requestBudget: 64 << 10, config: Config{DefaultPolicy: "main"}}
	r := s.requests()
	t.Cleanup(func() { r.close(); s.workers.Wait() })
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var calls atomic.Int32
	query := dnsQuery("shared.test")
	work := func(ctx context.Context) ([]byte, error) {
		calls.Add(1)
		close(started)
		select {
		case <-release:
			return cacheableDoHReply(query, 11), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	type result struct {
		body []byte
		err  error
	}
	leader, other := make(chan result, 1), make(chan result, 1)
	first, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := r.submit(first, "wan", "same", query, work, func(b []byte, e error) { leader <- result{b, e} }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("work did not start")
	}
	copyQuery := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(copyQuery[:2], 42)
	if err := r.submit(t.Context(), "wan", "same", copyQuery, work, func(b []byte, e error) { other <- result{b, e} }); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case got := <-leader:
		if !errors.Is(got.err, context.Canceled) {
			t.Fatal("leader cancellation not delivered", got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("leader did not detach")
	}
	select {
	case got := <-other:
		t.Fatalf("another client was canceled by the leader: %v", got.err)
	default:
	}
	r.mu.Lock()
	job := r.jobs["same"]
	recipients := len(job.recipients)
	r.mu.Unlock()
	if recipients != 1 || calls.Load() != 1 {
		t.Fatal("shared work was restarted or retained a canceled tombstone")
	}
	unblock()
	select {
	case got := <-other:
		if got.err != nil || len(got.body) < 12 || binary.BigEndian.Uint16(got.body[:2]) != 42 || got.body[len(got.body)-1] != 11 {
			t.Fatalf("follower lost shared result or its ID: %x %v", got.body, got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("follower did not get shared result")
	}
	s.workers.Wait()
	if calls.Load() != 1 || r.stats()["dns_work_bytes"] != 0 {
		t.Fatal("shared cancellation leaked work or restarted lookup")
	}
}

func TestSharedDNSCancellationGroupKeepsMemoryUntilCallbackFinishes(t *testing.T) {
	s := &server{requestBudget: 64 << 10, config: Config{DefaultPolicy: "main"}}
	r := s.requests()
	t.Cleanup(func() { r.close(); s.workers.Wait() })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	query := dnsQuery("charge.test")
	work := func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	if err := r.submit(ctx, "wan", "same", query, work, func([]byte, error) { close(entered); <-release }); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("cancel callback did not start")
	}
	if r.stats()["pending_query_bytes"] < uint64(dnsRecipientMemory) {
		t.Fatal("detached callback lost its memory charge")
	}
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("shutdown did not join detached callback")
	default:
	}
}

func TestCanceledDNSOldCompletionCannotDeleteReplacementJob(t *testing.T) {
	s := &server{requestBudget: 128 << 10, config: Config{DefaultPolicy: "main"}}
	r := s.requests()
	t.Cleanup(func() { r.close(); s.workers.Wait() })
	oldStarted, oldRelease := make(chan struct{}), make(chan struct{})
	newStarted, newRelease := make(chan struct{}), make(chan struct{})
	unblockOld := sync.OnceFunc(func() { close(oldRelease) })
	defer unblockOld()
	unblockNew := sync.OnceFunc(func() { close(newRelease) })
	defer unblockNew()
	oldCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	query := dnsQuery("replace.test")
	oldDone := make(chan struct{}, 1)
	if err := r.submit(oldCtx, "wan", "same", query, func(ctx context.Context) ([]byte, error) {
		close(oldStarted)
		<-ctx.Done()
		<-oldRelease
		return nil, ctx.Err()
	}, func([]byte, error) { oldDone <- struct{}{} }); err != nil {
		t.Fatal(err)
	}
	<-oldStarted
	r.mu.Lock()
	oldJob := r.jobs["same"]
	r.mu.Unlock()
	cancel()
	select {
	case <-oldDone:
	case <-time.After(time.Second):
		t.Fatal("old recipient did not detach")
	}
	var calls atomic.Int32
	newDone := make(chan error, 2)
	work := func(ctx context.Context) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(newStarted)
		}
		select {
		case <-newRelease:
			return cacheableDoHReply(query, 22), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := r.submit(t.Context(), "wan", "same", query, work, func(_ []byte, e error) { newDone <- e }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-newStarted:
	case <-time.After(time.Second):
		t.Fatal("replacement job did not start")
	}
	unblockOld()
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		finished := oldJob.completed
		r.mu.Unlock()
		if finished {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("old work did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	if err := r.submit(t.Context(), "wan", "same", query, work, func(_ []byte, e error) { newDone <- e }); err != nil {
		t.Fatal(err)
	}
	unblockNew()
	for i := 0; i < 2; i++ {
		select {
		case err := <-newDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("replacement recipient lost")
		}
	}
	s.workers.Wait()
	if calls.Load() != 1 || r.stats()["dns_work_bytes"] != 0 {
		t.Fatal("old completion removed replacement or leaked accounting")
	}
}

func TestSharedDNSBulkCancellationPreservesIndependentSurvivor(t *testing.T) {
	s := &server{requestBudget: 2 << 20, config: Config{DefaultPolicy: "main"}}
	r := s.requests()
	t.Cleanup(func() { r.close(); s.workers.Wait() })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	const count = 1200
	canceled := make(chan error, count)
	for i := 0; i < count; i++ {
		query := dnsQuery(fmt.Sprintf("q%d.test", i))
		err := r.submit(ctx, "wan", fmt.Sprint(i), query, func(ctx context.Context) ([]byte, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return cacheableDoHReply(query, 11), nil
			}
		}, func(_ []byte, err error) { canceled <- err })
		if err != nil {
			t.Fatal("bulk fixture exceeded admission", err)
		}
	}
	query := dnsQuery("survivor.test")
	survived := make(chan error, 1)
	if err := r.submit(t.Context(), "wan", "survivor", query, func(ctx context.Context) ([]byte, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return cacheableDoHReply(query, 22), nil
		}
	}, func(_ []byte, err error) { survived <- err }); err != nil {
		t.Fatal(err)
	}
	waitDNSStats(t, s, func(m map[string]uint64) bool { return m["queued_upstream"] > 1000 })
	r.mu.Lock()
	groups := len(r.groups)
	r.mu.Unlock()
	if groups != 2 {
		t.Fatalf("cold burst created %d cancellation groups", groups)
	}
	cancel()
	deadline := time.After(3 * time.Second)
	for i := 0; i < count; i++ {
		select {
		case err := <-canceled:
			if !errors.Is(err, context.Canceled) {
				t.Fatal("client cancellation became upstream failure", err)
			}
		case <-deadline:
			t.Fatal("bulk cancellation did not finish")
		}
	}
	select {
	case err := <-survived:
		t.Fatalf("independent survivor was canceled: %v", err)
	default:
	}
	unblock()
	select {
	case err := <-survived:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("surviving job did not run")
	}
	s.workers.Wait()
	stats := r.stats()
	r.mu.Lock()
	groups = len(r.groups)
	r.mu.Unlock()
	if groups != 0 || stats["dns_work_bytes"] != 0 || stats["pending_query_bytes"] != 0 || stats["queued_upstream"] != 0 {
		t.Fatalf("bulk cancellation retained resources: %v groups=%d", stats, groups)
	}
}

func TestQueuedDNSOwnDeadlineStillFailsLookup(t *testing.T) {
	s := &server{requestBudget: 2 * dnsRequestMemory, config: Config{DefaultPolicy: "main"}}
	r := s.requests()
	t.Cleanup(func() { r.close(); s.workers.Wait() })
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	query := dnsQuery("blocking.test")
	if err := r.submit(t.Context(), "wan", "blocking", query, func(context.Context) ([]byte, error) {
		close(started)
		<-release
		return cacheableDoHReply(query, 11), nil
	}, func([]byte, error) {}); err != nil {
		t.Fatal(err)
	}
	<-started
	done := make(chan error, 1)
	if err := r.submit(t.Context(), "wan", "queued", dnsQuery("queued.test"), func(context.Context) ([]byte, error) { t.Error("expired job was dispatched"); return nil, nil }, func(_ []byte, err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, errDNSQueued) {
			t.Fatal("job deadline not classified as queue failure", err)
		}
	case <-time.After(dnsLookupTimeout + time.Second):
		t.Fatal("job deadline was ignored")
	}
	if r.stats()["dns_queue_timeouts"] != 1 {
		t.Fatal("job deadline was not counted")
	}
}
