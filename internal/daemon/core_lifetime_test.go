package daemon

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCoreLifetimeEndsAfterCloseCompletesAndCloseIsIdempotent(t *testing.T) {
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	closing, finish, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var finishOnce sync.Once
	t.Cleanup(func() { finishOnce.Do(func() { close(finish) }) })
	var calls atomic.Int32
	core := &runningCore{lifetime: life, cancelLifetime: cancel, close: func() error { calls.Add(1); close(closing); <-finish; return nil }}
	go func() { core.Close(); close(closed) }()
	select {
	case <-closing:
	case <-time.After(time.Second):
		t.Fatal("close did not start")
	}
	if life.Err() != nil {
		finishOnce.Do(func() { close(finish) })
		t.Fatal("core lifetime ended before actual Close completed")
	}
	finishOnce.Do(func() { close(finish) })
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close did not complete")
	}
	if life.Err() == nil {
		t.Fatal("closed core lifetime still active")
	}
	if err := core.Close(); err != nil || calls.Load() != 1 {
		t.Fatal("core closed more than once", err, calls.Load())
	}
}
