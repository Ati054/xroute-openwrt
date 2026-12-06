package dnsroute

import (
	"context"
	"strings"
	"testing"
)

func TestPinnedPathRejectsInvalidScopeAndReleasesExactlyOnce(t *testing.T) {
	for _, tag := range []string{"", "bad\r\nheader", strings.Repeat("x", 257)} {
		released := 0
		if path, err := NewPinnedPath(strings.Repeat("a", 32), tag, t.Context(), func() { released++ }); err == nil || path != nil || released != 1 {
			t.Fatal("invalid path admitted or not released")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	released := 0
	if _, err := NewPinnedPath(strings.Repeat("a", 32), "a", ctx, func() { released++ }); err == nil || released != 1 {
		t.Fatal("dead core admitted")
	}
	p, err := NewPinnedPath(strings.Repeat("a", 32), "a", t.Context(), func() { released++ })
	if err != nil {
		t.Fatal(err)
	}
	h := p.Headers()
	h.Set("X-XRoute-Path", "changed")
	if p.Headers().Get("X-XRoute-Path") != "a" {
		t.Fatal("headers are mutable")
	}
	p.Release()
	p.Release()
	if released != 2 {
		t.Fatal("pin released multiple times")
	}
}
