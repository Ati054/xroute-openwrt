package daemon

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type capturedRetirementFake struct {
	exited         chan struct{}
	selected       string
	reads, retired int
}

func (i *capturedRetirementFake) Key() string                 { return "original-core:main:old-tag" }
func (i *capturedRetirementFake) Tag() string                 { return "old-tag" }
func (i *capturedRetirementFake) CoreExited() <-chan struct{} { return i.exited }
func (i *capturedRetirementFake) BeforePublish() error        { return nil }
func (i *capturedRetirementFake) Current(context.Context) (string, error) {
	i.reads++
	return i.selected, nil
}
func (i *capturedRetirementFake) Retire(context.Context) error { i.retired++; return nil }

type capturedRetirementRuntime struct{ intent xray.RetirementIntent }

func (r *capturedRetirementRuntime) Switch(context.Context, string, string, json.RawMessage) (xray.SwitchResult, error) {
	return xray.SwitchResult{Changed: true, SelectedTag: "new-tag", PreviousTag: "old-tag", Retirement: r.intent}, nil
}
func (r *capturedRetirementRuntime) Restore(context.Context, string, string) error { return nil }

func TestCapturedRetirementQueueAcknowledgesOnlyAfterBoundedInsertion(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	intent := &capturedRetirementFake{exited: make(chan struct{}), selected: "new-tag"}
	defer close(intent.exited)
	service := &refresh.Service{Store: generation.Store{Root: t.TempDir()}, Runtime: &capturedRetirementRuntime{intent: intent}}
	defer service.Close()
	feed := []byte("vless://2f1c08fc-3f43-4e95-8f57-f8bded750a1a@edge.example.test:443?security=tls#Test")
	if _, err := service.Apply(t.Context(), "feed", feed, 0, "main", func(nodes []catalog.Node) (string, error) { return nodes[0].ID, nil }); err != nil {
		t.Fatal(err)
	}
	q := &retirementQueue{}
	for i := 0; i < maxDrainingOutbounds; i++ {
		q.entries = append(q.entries, retiredOutbound{tag: "other", addedAt: now})
	}
	q.Receive(service, now)
	if service.PeekRetirement() != intent || len(q.entries) != maxDrainingOutbounds {
		t.Fatal("full queue dropped delivery or exceeded capacity")
	}
	q.entries = q.entries[1:]
	q.Receive(service, now)
	q.Receive(service, now)
	if service.PeekRetirement() != nil || len(q.entries) != maxDrainingOutbounds || q.entries[len(q.entries)-1].intent != intent {
		t.Fatal("cleanup was not inserted and acknowledged once")
	}
	q.entries = q.entries[len(q.entries)-1:]
	foreign := &retirementFake{selected: "old-tag"}
	if err := q.Sweep(t.Context(), now.Add(31*time.Minute), "replacement-main", foreign); err != nil {
		t.Fatal(err)
	}
	if intent.retired != 1 || len(foreign.retired) != 0 || len(q.entries) != 0 {
		t.Fatal("queue borrowed the replacement manager", intent.retired, foreign.retired)
	}
}

func TestCapturedRetirementActualExitDropsCleanupWithoutCallingReplacement(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	intent := &capturedRetirementFake{exited: make(chan struct{}), selected: "new-tag"}
	q := &retirementQueue{entries: []retiredOutbound{{tag: intent.Tag(), intent: intent, addedAt: now}}}
	close(intent.exited)
	foreign := &retirementFake{selected: "old-tag"}
	if err := q.Sweep(t.Context(), now, "replacement-main", foreign); err != nil {
		t.Fatal(err)
	}
	if len(q.entries) != 0 || intent.reads != 0 || intent.retired != 0 || len(foreign.retired) != 0 {
		t.Fatal("actual-exit cleanup touched another core")
	}
}
