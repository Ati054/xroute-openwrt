package generation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// OfflineCatalog contains only source definitions and selection identities.
// Neither the routing head nor its recovery chain ever points to this file.
type OfflineCatalog struct {
	LegacyHead  string                     `json:"legacy_head"`
	Connections subscriptioncatalog.Ref    `json:"connections"`
	Bindings    connectioncatalog.Bindings `json:"bindings"`
	Sources     []string                   `json:"sources"`
}

const offlineCatalogFile = "offline-catalog.json"

func (s Store) OfflineConnectionsRoot() string { return filepath.Join(s.Root, "offline-connections") }

// OpenOfflineCatalog returns nil if a later routing or flat catalog publication
// has superseded this import. A damaged selected graph fails closed.
func (s Store) OpenOfflineCatalog(ctx context.Context) (OfflineCatalog, *connectioncatalog.Snapshot, error) {
	var m OfflineCatalog
	if _, err := os.Lstat(filepath.Join(s.Root, offlineCatalogFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m, nil, nil
		}
		return m, nil, err
	}
	lock, err := s.lockStateMutation(false, true)
	if err != nil {
		return m, nil, err
	}
	defer lock.Close()
	head, err := readStateHead(lock.root, s.Root)
	if err != nil || head.StateID() != "" {
		return m, nil, err
	}
	body, exists, err := readStateFileLimit(lock.root, offlineCatalogFile, maxStateBytes)
	if err != nil || !exists {
		return m, nil, err
	}
	if json.Unmarshal(body, &m) != nil || !validID(m.LegacyHead) || !validID(m.Connections.Generation) {
		return m, nil, ErrInvalidState
	}
	if head.Token() != m.LegacyHead {
		return OfflineCatalog{}, nil, nil
	}
	graph, err := (connectioncatalog.Store{Root: s.OfflineConnectionsRoot()}).Open(ctx, m.Connections)
	if err != nil {
		return m, nil, err
	}
	if len(m.Bindings) != graph.TargetCount() {
		graph.Close()
		return m, nil, ErrInvalidState
	}
	return m, graph, nil
}

// The daemon's catalog lock serializes complete source imports. Use the same
// mutation lock as routing publications so a late import cannot cover a newer
// head. Keep the previous catalog readable until the atomic rename.
func (s Store) PublishOfflineCatalog(ctx context.Context, m OfflineCatalog) error {
	body, err := json.Marshal(m)
	if err != nil || len(body) > maxStateBytes {
		return ErrInvalidState
	}
	lock, err := s.lockStateMutation(true, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	head, err := readStateHead(lock.root, s.Root)
	if err != nil {
		return err
	}
	if head.StateID() != "" || head.Token() != m.LegacyHead {
		return ErrStateConflict
	}
	current, _, err := readStateFileLimit(lock.root, offlineCatalogFile, maxStateBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, body) {
		name := ".offline-catalog-" + rand.Text()
		f, err := lock.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer lock.root.Remove(name)
		if _, err = f.Write(body); err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close(), ctx.Err()); err != nil {
			return err
		}
		if err = lock.root.Rename(name, offlineCatalogFile); err != nil {
			return err
		}
	}
	return syncStateDirectory(lock.root)
}

// The caller holds the catalog writer lock. Readers have opened a lease before
// the mutation lock is released, so concurrent inventory calls remain valid.
func (s Store) PruneOfflineCatalog(ctx context.Context) error {
	m, graph, err := s.OpenOfflineCatalog(ctx)
	if err != nil {
		return err
	}
	if graph != nil {
		defer graph.Close()
	} else if err := os.Remove(filepath.Join(s.Root, offlineCatalogFile)); err == nil {
		if err := syncDirectory(s.Root); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return walkGraphGenerations(ctx, s.OfflineConnectionsRoot(), func(id string) error {
		if graph != nil && id == m.Connections.Generation {
			return nil
		}
		ref, err := subscriptioncatalog.Inspect(s.OfflineConnectionsRoot(), id)
		if err != nil {
			return err
		}
		err = subscriptioncatalog.RemoveGeneration(ctx, s.OfflineConnectionsRoot(), ref)
		if errors.Is(err, subscriptioncatalog.ErrBusy) {
			return nil
		}
		return err
	})
}
