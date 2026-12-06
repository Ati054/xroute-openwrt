package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/xray"
	command "github.com/xtls/xray-core/app/proxyman/command"
)

type resourceCloseAPI struct{}

func (resourceCloseAPI) OwnedControl(_ context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	result := command.PathControlResponse{CoreID: strings.Repeat("a", 32), Tag: request.Tag, State: "ready"}
	if request.Action == "reserve" {
		result.Tag = "xroute-owned-" + result.CoreID + "-0000000000000001"
	}
	return result, nil
}
func (resourceCloseAPI) OwnedInstall(_ context.Context, tag string, _ json.RawMessage) (command.PathControlResponse, error) {
	return command.PathControlResponse{CoreID: strings.Repeat("a", 32), Tag: tag, State: "installed", Installed: true}, nil
}

func TestCoreCloseJoinsOwnedHelperReleaseAfterActualExit(t *testing.T) {
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, allow := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(allow) })
	defer unblock()
	var closed atomic.Bool
	var released atomic.Int32
	owned, err := xray.NewOwnedRuntimeForCoreWithResources(life, t.Context(), resourceCloseAPI{}, 1<<20, func(context.Context, map[string]any) (func(), error) {
		return func() {
			if !closed.Load() {
				t.Error("helper released before actual core exit")
			}
			released.Add(1)
			close(entered)
			<-allow
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := owned.Acquire(t.Context(), json.RawMessage(`{"protocol":"freedom"}`))
	if err != nil {
		t.Fatal(err)
	}
	core := &runningCore{owned: owned, lifetime: life, cancelLifetime: cancel, close: func() error { closed.Store(true); return nil }}
	finished := make(chan error, 1)
	go func() { finished <- core.Close() }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("core exit did not start owned helper cleanup")
	}
	select {
	case err := <-finished:
		t.Fatalf("Close returned before helper release: %v", err)
	default:
	}
	unblock()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not join released helper")
	}
	lease.Release()
	lease.Release()
	if err := core.Close(); err != nil || released.Load() != 1 {
		t.Fatal("core close or late owner double-released helper", err)
	}
}

func TestCoreCloseErrorRequiresIndependentActualExitProof(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(map[bool]string{false: "unconfirmed", true: "process-exited-with-api-error"}[stopped], func(t *testing.T) {
			life, cancel := context.WithCancel(context.Background())
			defer cancel()
			var actual atomic.Bool
			var released atomic.Int32
			owned, err := xray.NewOwnedRuntimeForCoreWithResources(life, t.Context(), resourceCloseAPI{}, 1<<20, func(context.Context, map[string]any) (func(), error) {
				return func() {
					if !actual.Load() {
						t.Error("unconfirmed close released helper")
					}
					released.Add(1)
				}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			lease, err := owned.Acquire(t.Context(), json.RawMessage(`{"protocol":"freedom"}`))
			if err != nil {
				t.Fatal(err)
			}
			apiError := errors.New("synthetic API close error")
			core := &runningCore{owned: owned, lifetime: life, cancelLifetime: cancel, close: func() error {
				if stopped {
					actual.Store(true)
					cancel()
				}
				return apiError
			}}
			if err := core.Close(); !errors.Is(err, apiError) {
				t.Fatal("close error was lost", err)
			}
			if !stopped && (life.Err() != nil || released.Load() != 0) {
				t.Fatal("API error was treated as actual exit")
			}
			if stopped && released.Load() != 1 {
				t.Fatal("proven process exit did not release helper after API error")
			}
			actual.Store(true)
			cancel()
			wait, done := context.WithTimeout(t.Context(), time.Second)
			defer done()
			if err := owned.WaitResourceRelease(wait); err != nil {
				t.Fatal(err)
			}
			lease.Release()
			if released.Load() != 1 {
				t.Fatal("late proven exit did not release exactly once")
			}
		})
	}
}
