package xray

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

type OwnedRouteChoice struct {
	Selector   string
	Node       string
	Definition json.RawMessage
	StaticTag  string
}

// OwnedRouteBatch holds all affected selector slots on one observed core
// until the matching routing state has been made durable or reverted.
type OwnedRouteBatch struct {
	mu              sync.Mutex
	scope           *CoreScope
	members         []*OwnedSelection
	ready           bool
	rollbackStarted bool
	finished        bool
	committed       bool
}

// BeginOwnedRouteBatch streams choices into this core. A non-nil batch owns
// every attempted selection even when a later choice or readback fails.
// The caller must ensure the plan preserves the currently authorized exits.
func (scope *CoreScope) BeginOwnedRouteBatch(ctx context.Context, plan func(func(OwnedRouteChoice) error) error) (*OwnedRouteBatch, error) {
	if plan == nil {
		return nil, errors.New("owned route plan is required")
	}
	if err := scope.Err(); err != nil {
		return nil, err
	}
	request, cancel := scope.RequestContext(ctx)
	defer cancel()
	batch := &OwnedRouteBatch{scope: scope}
	seen := map[string]bool{}
	err := plan(func(choice OwnedRouteChoice) error {
		if err := request.Err(); err != nil {
			return err
		}
		if seen[choice.Selector] {
			return errors.New("route plan repeated a selector")
		}
		seen[choice.Selector] = true
		var selection *OwnedSelection
		var err error
		if choice.StaticTag == "" {
			selection, err = scope.Paths.BeginSelection(request, choice.Selector, choice.Node, choice.Definition)
		} else if (choice.StaticTag == "block" || choice.StaticTag == "direct-wan") && choice.Node == "" && len(choice.Definition) == 0 {
			selection, err = scope.Paths.BeginStaticSelection(request, choice.Selector, choice.StaticTag)
		} else {
			return errors.New("route plan supplied an invalid static choice")
		}
		if selection != nil {
			batch.members = append(batch.members, selection)
		}
		return err
	})
	if err == nil {
		err = request.Err()
	}
	if len(batch.members) == 0 {
		return nil, errors.Join(err, errors.New("owned route plan has no selections"))
	}
	batch.ready = err == nil
	return batch, err
}

func (b *OwnedRouteBatch) CoreExited() <-chan struct{} { return b.scope.Paths.ctx.Done() }

func (b *OwnedRouteBatch) BeforePublish() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready || b.finished || b.rollbackStarted {
		return ErrOwnedSelectionUncertain
	}
	return b.scope.Err()
}

func (b *OwnedRouteBatch) Commit() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.committed {
		return nil
	}
	if !b.ready || b.finished || b.rollbackStarted {
		return ErrOwnedSelectionUncertain
	}
	if err := finishOwnedSelections(b.scope.Paths, b.members, true); err != nil {
		return err
	}
	b.finished, b.committed = true, true
	return nil
}

// CommittedTags returns only the selectors acknowledged by this batch. A
// caller cannot turn provisional or rolled-back overrides into route evidence.
func (b *OwnedRouteBatch) CommittedTags() map[string]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.committed {
		return nil
	}
	tags := make(map[string]string, len(b.members))
	for _, member := range b.members {
		tags[member.selector] = member.SelectedTag()
	}
	return tags
}

func (b *OwnedRouteBatch) Rollback() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.finished {
		if b.committed {
			return errors.New("cannot roll back a committed route plan")
		}
		return nil
	}
	b.rollbackStarted = true
	ctx, cancel := context.WithTimeout(b.scope.Paths.ctx, 10*time.Second)
	defer cancel()
	for i := len(b.members) - 1; i >= 0; i-- {
		if err := b.members[i].restoreForGroup(ctx); err != nil {
			return err
		}
	}
	if err := finishOwnedSelections(b.scope.Paths, b.members, false); err != nil {
		return err
	}
	b.finished = true
	return nil
}
