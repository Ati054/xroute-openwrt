package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
)

type PathOperations struct {
	// Drained must be backed by the core's actual handler/session lifetime.
	// Absence from ListOutbounds or a zero byte counter is not sufficient.
	Drained func(context.Context, string) (bool, error)
	Present func(context.Context, string) (bool, error)
	Add     func(context.Context, string, json.RawMessage) error
	Remove  func(context.Context, string) error
}

type pathOwnership struct {
	roots  map[string][]string
	owners map[string]int
	// Uncertain cleanup blocks further admission until readback confirms it.
	// This bounds residue to one failed transaction instead of growing it on
	// every subscription retry. Order is parent-first, deletion child-first.
	pending []string
}

var pathOwners = struct {
	sync.Mutex
	scopes map[string]*pathOwnership
}{scopes: map[string]*pathOwnership{}}

func pathScope(scope string) *pathOwnership {
	state := pathOwners.scopes[scope]
	if state == nil {
		state = &pathOwnership{roots: map[string][]string{}, owners: map[string]int{}}
		pathOwners.scopes[scope] = state
	}
	return state
}

func removePathHandler(ctx context.Context, tag string, ops PathOperations) error {
	present, err := ops.Present(ctx, tag)
	if err != nil {
		return errors.New("path cleanup presence is uncertain")
	}
	if !present {
		return nil
	}
	_ = ops.Remove(ctx, tag)
	present, err = ops.Present(ctx, tag)
	if err != nil || present {
		return errors.New("path dependency removal is unconfirmed")
	}
	return nil
}

func (state *pathOwnership) cleanup(ctx context.Context, ops PathOperations) error {
	for len(state.pending) > 0 {
		i := len(state.pending) - 1
		tag := state.pending[i]
		if state.owners[tag] == 0 {
			if err := removePathHandler(ctx, tag, ops); err != nil {
				return err
			}
		}
		state.pending = state.pending[:i]
	}
	return nil
}

// AcquirePath installs parents before their root can be selected. The returned
// rollback releases only this new root; successful callers retain ownership
// until the root itself has been removed after drain. Both the live selector
// and URLtest use the same registry, scoped to one core API endpoint.
func AcquirePath(ctx context.Context, scope, root string, parents []PathHandler, ops PathOperations) (func() error, error) {
	if len(parents) == 0 {
		return func() error { return nil }, nil
	}
	if scope == "" || root == "" || ops.Drained == nil || ops.Present == nil || ops.Add == nil || ops.Remove == nil {
		return nil, errors.New("incomplete path runtime operations")
	}
	pathOwners.Lock()
	defer pathOwners.Unlock()
	state := pathScope(scope)
	if err := state.cleanup(ctx, ops); err != nil {
		return nil, err
	}
	if tags, known := state.roots[root]; known {
		if len(tags) != len(parents) {
			return nil, errors.New("owned path root changed its dependencies")
		}
		for i, parent := range parents {
			if tags[i] != parent.Tag {
				return nil, errors.New("owned path identity changed")
			}
		}
	}
	added := []string{}
	fail := func() (func() error, error) {
		state.pending = append(state.pending, added...)
		_ = state.cleanup(ctx, ops)
		return nil, errors.New("path dependencies were not installed; previous path retained")
	}
	for _, parent := range parents {
		if err := ctx.Err(); err != nil {
			return fail()
		}
		present, err := ops.Present(ctx, parent.Tag)
		if err != nil {
			return fail()
		}
		if present {
			continue
		}
		_ = ops.Add(ctx, parent.Tag, parent.Definition)
		// An acknowledgement can be lost after AddOutbound has succeeded.
		// Readback is authoritative; a retry must never replace the handler.
		added = append(added, parent.Tag)
		present, err = ops.Present(ctx, parent.Tag)
		if err != nil || !present {
			return fail()
		}
	}
	if _, known := state.roots[root]; known {
		return func() error { return nil }, nil
	}
	tags := make([]string, 0, len(parents))
	for _, parent := range parents {
		tags = append(tags, parent.Tag)
		state.owners[parent.Tag]++
	}
	state.roots[root] = tags
	return func() error { return ReleasePath(ctx, scope, root, ops) }, nil
}

// ReleasePath is called only after the root is confirmed absent. Dependencies
// still referenced by another selected, probe or draining root remain alive.
func ReleasePath(ctx context.Context, scope, root string, ops PathOperations) error {
	pathOwners.Lock()
	defer pathOwners.Unlock()
	state := pathOwners.scopes[scope]
	if state == nil {
		return nil
	}
	tags, known := state.roots[root]
	if known {
		if ops.Drained == nil {
			return errors.New("core path drain observation is unavailable")
		}
		drained, err := ops.Drained(ctx, root)
		if err != nil || !drained {
			return errors.New("path root has not finished draining")
		}
		delete(state.roots, root)
		for _, tag := range tags {
			state.owners[tag]--
			if state.owners[tag] == 0 {
				delete(state.owners, tag)
				state.pending = append(state.pending, tag)
			}
		}
	}
	return state.cleanup(ctx, ops)
}
