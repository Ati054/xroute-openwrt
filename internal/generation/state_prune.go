package generation

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// PruneState retains CURRENT-STATE and its immediate rollback references.
// The caller must own the daemon's exclusive catalog writer lock and serialize
// this call against source preparation, which writes graph files before it can
// hold their leases. The publication lock fences pointer mutations here.
func (s Store) PruneState(ctx context.Context, validate StateValidator) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if validate == nil {
		return ErrInvalidState
	}
	mutation, err := s.lockStateMutation(false, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer mutation.Close()
	head, err := readStateHead(mutation.root, s.Root)
	if err != nil {
		return err
	}

	states, connections := map[string]bool{}, map[string]bool{}
	keep := func(ref subscriptioncatalog.Ref) (StateManifest, error) {
		state, err := s.OpenState(ctx, ref, validate)
		if err != nil {
			return StateManifest{}, err
		}
		manifest, err := state.Manifest()
		closeErr := state.Close()
		if err != nil || closeErr != nil {
			return StateManifest{}, errors.Join(err, closeErr)
		}
		states[ref.Generation] = true
		connections[manifest.Connections.Generation] = true
		return manifest, nil
	}
	stateRoot := s.StateRoot()
	if head.StateID() != "" {
		current, err := subscriptioncatalog.Inspect(stateRoot, head.StateID())
		if err != nil {
			return err
		}
		manifest, err := keep(current)
		if err != nil {
			return err
		}
		for _, id := range []string{manifest.Previous, manifest.LastGood} {
			if id == "" || states[id] {
				continue
			}
			ref, err := subscriptioncatalog.Inspect(stateRoot, id)
			if err != nil {
				return err
			}
			if _, err := keep(ref); err != nil {
				return err
			}
		}
	}

	if err := walkGraphGenerations(ctx, stateRoot, func(id string) error {
		if states[id] {
			return nil
		}
		ref, err := subscriptioncatalog.Inspect(stateRoot, id)
		if err != nil {
			return err
		}
		err = subscriptioncatalog.RemoveGeneration(ctx, stateRoot, ref)
		if errors.Is(err, subscriptioncatalog.ErrBusy) {
			return nil
		}
		return err
	}); err != nil {
		return err
	}

	// Read the resulting directory without deleting entries during traversal.
	// A retained reader can reference a connection absent from the current state.
	if err := walkGraphGenerations(ctx, stateRoot, func(id string) error {
		if states[id] {
			return nil
		}
		ref, err := subscriptioncatalog.Inspect(stateRoot, id)
		if err != nil {
			return err
		}
		_, err = keep(ref)
		return err
	}); err != nil {
		return err
	}
	// Every state remaining on disk now has verified references.
	// Leave legacy generations, optional node views and graph assets alone.
	connectionRoot := s.ConnectionsRoot()
	return walkGraphGenerations(ctx, connectionRoot, func(id string) error {
		if connections[id] {
			return nil
		}
		ref, err := subscriptioncatalog.Inspect(connectionRoot, id)
		if err != nil {
			return err
		}
		err = subscriptioncatalog.RemoveGeneration(ctx, connectionRoot, ref)
		if errors.Is(err, subscriptioncatalog.ErrBusy) {
			return nil
		}
		return err
	})
}

func walkGraphGenerations(ctx context.Context, path string, visit func(string) error) error {
	root, err := openStateParent(path, false, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	listing, err := root.Open(".")
	if err != nil {
		return err
	}
	defer listing.Close()
	for {
		entries, readErr := listing.ReadDir(64)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := entry.Name()
			if validID(id) && strings.ToLower(id) == id {
				if err := visit(id); err != nil {
					return err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			return ctx.Err()
		}
	}
}
