package xray

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	managed "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport"
)

type admissionHandler struct {
	tag       string
	failStart bool
	starts    int
	onStart   func()
}

func (h *admissionHandler) Tag() string { return h.tag }
func (h *admissionHandler) Start() error {
	h.starts++
	if h.onStart != nil {
		h.onStart()
	}
	if h.failStart {
		return errors.New("start failed")
	}
	return nil
}

func TestCoreAddCancelledDuringStartDoesNotReplaceSelection(t *testing.T) {
	m, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	active := &admissionHandler{tag: "active"}
	if err := m.AddHandler(t.Context(), active); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	candidate := &admissionHandler{tag: "cancelled-during-start", onStart: cancel}
	if err := m.AddHandler(ctx, candidate); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled candidate published after Start: %v", err)
	}
	if candidate.starts != 1 || m.GetHandler(candidate.tag) != nil || len(m.Select([]string{candidate.tag})) != 0 || m.GetDefaultHandler() != active || m.GetHandler(active.tag) != active {
		t.Fatal("cancelled admission changed the existing handler or selector")
	}
}

func TestCoreCancelledRemovalDoesNotUnregisterWorkingHandler(t *testing.T) {
	m, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	active := &admissionHandler{tag: "active"}
	if err := m.AddHandler(t.Context(), active); err != nil {
		t.Fatal(err)
	}
	// Populate the selector cache too: a rejected remove must preserve both
	// the exact selected handler and its discoverable selector membership.
	if len(m.Select([]string{active.tag})) != 1 {
		t.Fatal("fixture handler not discoverable")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.RemoveHandler(ctx, active.tag); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled removal was accepted", err)
	}
	if m.GetHandler(active.tag) != active || m.GetDefaultHandler() != active || len(m.Select([]string{active.tag})) != 1 {
		t.Fatal("cancelled removal changed the working handler")
	}
}
func (*admissionHandler) Close() error                              { return nil }
func (*admissionHandler) Dispatch(context.Context, *transport.Link) {}
func (*admissionHandler) SenderSettings() *serial.TypedMessage      { return nil }
func (*admissionHandler) ProxySettings() *serial.TypedMessage       { return nil }

func TestCoreDuplicateAddDoesNotBecomeAnUnregisteredDefault(t *testing.T) {
	m, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	a, b := &admissionHandler{tag: "a"}, &admissionHandler{tag: "b"}
	if m.AddHandler(t.Context(), a) != nil || m.AddHandler(t.Context(), b) != nil {
		t.Fatal("initial handlers rejected")
	}
	if err := m.RemoveHandler(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	duplicate := &admissionHandler{tag: "b"}
	if err := m.AddHandler(t.Context(), duplicate); err == nil {
		t.Fatal("duplicate accepted")
	}
	if m.GetDefaultHandler() != nil || m.GetHandler("b") != b {
		t.Fatal("rejected duplicate changed default or registered handler")
	}
	c := &admissionHandler{tag: "c"}
	if err := m.AddHandler(t.Context(), c); err != nil || m.GetDefaultHandler() != c {
		t.Fatal("valid new default was not installed", err)
	}
}

func TestCoreFailedStartDoesNotPublishHandlerOrSelectorMembership(t *testing.T) {
	m, err := managed.New(t.Context(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	failed := &admissionHandler{tag: "candidate", failStart: true}
	if err := m.AddHandler(t.Context(), failed); err == nil {
		t.Fatal("failed start accepted")
	}
	if m.GetDefaultHandler() != nil || m.GetHandler("candidate") != nil || len(m.Select([]string{"candidate"})) != 0 {
		t.Fatal("failed start was published")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.AddHandler(ctx, &admissionHandler{tag: "cancelled"}); err == nil || len(m.ListHandlers(t.Context())) != 0 {
		t.Fatal("cancelled add was published")
	}
}
