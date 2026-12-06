//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestCoreResourceInitializationCannotAcknowledgeDiscardedHooks(t *testing.T) {
	base := xray.DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := reserveCoreRecoveryPorts(t, &base)
	body, err := xray.RenderBase(base)
	releasePorts()
	if err != nil {
		t.Fatal(err)
	}
	core, err := startCore("embedded", body, "unused", "unused", fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	var prepared, released [2]atomic.Int32
	type result struct {
		index int
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func(index int) {
			<-start
			err := core.prepareOwnedWithResources(t.Context(), func(context.Context, map[string]any) (func(), error) {
				prepared[index].Add(1)
				return func() { released[index].Add(1) }, nil
			})
			results <- result{index, err}
		}(i)
	}
	close(start)
	winner := -1
	for i := 0; i < 2; i++ {
		got := <-results
		if got.err == nil {
			if winner >= 0 {
				t.Fatal("two initializers claimed to install different helper hooks")
			}
			winner = got.index
		}
	}
	if winner < 0 {
		t.Fatal("no resource owner was initialized")
	}
	core.ownedMu.RLock()
	owned := core.owned
	core.ownedMu.RUnlock()
	lease, err := owned.Acquire(t.Context(), json.RawMessage(`{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if prepared[winner].Load() != 1 || prepared[1-winner].Load() != 0 {
		t.Fatal("discarded initializer hook was used")
	}
	if err := core.Close(); err != nil {
		t.Fatal(err)
	}
	if released[winner].Load() != 1 || released[1-winner].Load() != 0 {
		t.Fatal("core exit did not release the installed hook exactly once")
	}
}
