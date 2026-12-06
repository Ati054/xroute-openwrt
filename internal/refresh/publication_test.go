package refresh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
)

func TestPartialPoolFailureRunsReturnedRollbackAndRestoresSelector(t *testing.T) {
	runtime := &fakeRuntime{previousTag: "old-live-tag"}
	rolledBack := false
	service := Service{Store: generation.Store{Root: t.TempDir()}, Runtime: runtime,
		AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
			return func() error { rolledBack = true; return nil }, errors.New("pool partially updated")
		},
	}
	_, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode)
	if err == nil || !rolledBack || runtime.restored != "old-live-tag" {
		t.Fatal("partial pool failure bypassed rollback", err, rolledBack, runtime.restored)
	}
}

func TestFailedPoolRollbackStillAttemptsSelectorRollback(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	runtime := &fakeRuntime{previousTag: "old-live-tag"}
	runtime.afterSwitch = func() {
		if err := os.Mkdir(filepath.Join(store.Root, "CURRENT"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	service := Service{Store: store, Runtime: runtime,
		AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
			return func() error { return errors.New("pool rollback failed") }, nil
		},
	}
	_, err := service.Apply(t.Context(), "provider", []byte(linkCA), 10, "main", firstNode)
	if err == nil || !strings.Contains(err.Error(), "pool rollback failed") || runtime.restored != "old-live-tag" {
		t.Fatal("failed pool rollback skipped independent selector rollback", err, runtime.restored)
	}
}

func TestPostRenamePublicationFailureRetainsLivePoolAndBothPaths(t *testing.T) {
	store := generation.Store{Root: t.TempDir()}
	runtime := &fakeRuntime{previousTag: "old-live-tag"}
	rolledBack := false
	service := Service{Store: store, Runtime: runtime,
		AfterSwitch: func(_, _ []catalog.Node) (func() error, error) {
			return func() error { rolledBack = true; return nil }, nil
		},
		publish: func(id string) error {
			if err := store.Publish(id); err != nil {
				return err
			}
			return &generation.PublicationError{GenerationID: id, Visible: true, Err: errors.New("injected post-rename sync failure")}
		},
	}
	result, err := service.Apply(context.Background(), "provider", []byte(linkCA), 10, "main", firstNode)
	if !generation.PublicationChanged(err) || result.GenerationID == "" || result.OldTag != "" || rolledBack || runtime.restored != "" {
		t.Fatal("visible catalog was rolled back only in memory, or old path released", result, err, rolledBack, runtime.restored)
	}
	if current, _, err := store.Current(); err != nil || current != result.GenerationID {
		t.Fatal("visible pointer and live runtime differ", current, err)
	}
}
