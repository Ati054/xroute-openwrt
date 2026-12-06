package subscription

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestManualInputConcurrentPublicationKeepsImmutableFile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "inputs")
	body := "http://user:PRIVATE@proxy.example.test:8080"
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	var ref InputRef
	var before os.FileInfo
	var first sync.Mutex
	var workers sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		workers.Go(func() {
			<-start
			for j := 0; j < 10; j++ {
				got, err := PutInput(t.Context(), root, strings.NewReader(body))
				if err != nil {
					t.Error("concurrent immutable input failed", err)
					return
				}
				info, err := os.Stat(filepath.Join(root, string(got)))
				if err != nil {
					t.Error(err)
					return
				}
				first.Lock()
				if before == nil {
					before, ref = info, got
				}
				if got != ref || !os.SameFile(before, info) {
					t.Error("concurrent publication replaced immutable input")
				}
				first.Unlock()
				if data, err := ReadInput(t.Context(), root, got); err != nil || string(data) != body {
					t.Error("concurrent read changed", err)
					return
				}
			}
		})
	}
	close(start)
	workers.Wait()
	after, err := os.Stat(filepath.Join(root, string(ref)))
	if err != nil || before == nil || !os.SameFile(before, after) {
		t.Fatal("identical import replaced immutable file", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary private inputs were retained", err)
	}
}

func TestManualInputPrivateImmutableAndRoundTrips(t *testing.T) {
	root := filepath.Join(t.TempDir(), "inputs")
	for _, body := range []string{"vless://PRIVATE@proxy.example.test:443#DE", "{\"outbounds\":[{\"password\":\"PRIVATE\"}]}"} {
		ref, err := PutInput(t.Context(), root, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if !ref.Valid() || strings.Contains(string(ref), "PRIVATE") {
			t.Fatal("unsafe reference")
		}
		got, err := ReadInput(t.Context(), root, ref)
		if err != nil || string(got) != body {
			t.Fatal("input changed", err)
		}
		again, err := PutInput(t.Context(), root, strings.NewReader(body))
		if err != nil || again != ref {
			t.Fatal("input not idempotent", err)
		}
		info, _ := os.Stat(filepath.Join(root, string(ref)))
		if info.Mode().Perm() != 0600 {
			t.Fatal("private profile permissions")
		}
	}
}

func TestManualInputRejectsInvalidAndUnsafeReferences(t *testing.T) {
	root := filepath.Join(t.TempDir(), "inputs")
	for _, body := range [][]byte{nil, []byte(" \n"), {0xff}, bytes.Repeat([]byte{'x'}, MaxFeedBytes+1)} {
		if _, err := PutInput(t.Context(), root, bytes.NewReader(body)); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	for _, ref := range []InputRef{"../PRIVATE", InputRef(strings.Repeat("A", 64)), ""} {
		if _, err := ReadInput(t.Context(), root, ref); err == nil {
			t.Fatal("invalid reference accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := PutInput(ctx, root, strings.NewReader("PRIVATE")); err != context.Canceled {
		t.Fatal("cancelled input accepted", err)
	}
}

func TestManualInputDetectsTamperingAndRejectsSymlinks(t *testing.T) {
	root := filepath.Join(t.TempDir(), "inputs")
	ref, err := PutInput(t.Context(), root, strings.NewReader("PRIVATE"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, string(ref))
	if err := os.WriteFile(path, []byte("CHANGED"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInput(t.Context(), root, ref); err == nil {
		t.Fatal("tampered input accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("PRIVATE"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := ReadInput(t.Context(), root, ref); err == nil {
		t.Fatal("symlink input accepted")
	}
}
