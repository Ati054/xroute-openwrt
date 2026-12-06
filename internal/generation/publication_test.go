package generation

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

func TestPublishDirectorySyncFailureReportsVisibleCatalogAndRetrySyncs(t *testing.T) {
	store := Store{Root: t.TempDir()}
	nodes := []catalog.Node{{ID: "node", ProviderID: "provider", Protocol: "vless", Server: "edge.example", Port: 443}}
	id, err := store.Stage(nodes)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("injected directory fsync failure")
	err = store.publish(id, func(string) error { return failure })
	var outcome *PublicationError
	if !errors.As(err, &outcome) || !outcome.Visible || outcome.GenerationID != id || !errors.Is(err, failure) {
		t.Fatal("post-rename failure was reported as an unpublished candidate", err)
	}
	if current, _, err := store.Current(); err != nil || current != id {
		t.Fatal("fault did not happen after the real pointer rename", current, err)
	}
	before, err := os.Stat(filepath.Join(store.Root, "CURRENT"))
	if err != nil {
		t.Fatal(err)
	}
	synced := false
	err = store.publish(id, func(path string) error {
		synced = true
		if path != store.Root {
			t.Fatal("retry synced a different directory", path)
		}
		return syncDirectory(path)
	})
	after, statErr := os.Stat(filepath.Join(store.Root, "CURRENT"))
	if err != nil || statErr != nil || !synced || !os.SameFile(before, after) {
		t.Fatal("publication retry did not sync the existing pointer", err, statErr, synced)
	}
}

func TestPublishPreRenameFailureDoesNotClaimChangedPointer(t *testing.T) {
	store := Store{Root: t.TempDir()}
	id, err := store.Stage([]catalog.Node{{ID: "node", ProviderID: "provider", Protocol: "vless", Server: "edge.example", Port: 443}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(store.Root, "CURRENT"), 0700); err != nil {
		t.Fatal(err)
	}
	synced := false
	err = store.publish(id, func(string) error { synced = true; return nil })
	if err == nil || PublicationChanged(err) || synced {
		t.Fatal("failed rename was mistaken for a visible publication", err, synced)
	}
}
