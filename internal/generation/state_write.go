package generation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"

	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// StatePublication is one durable-pointer operation. It holds the candidate's
// complete readers until the coordinator finalizes/rolls back runtime ownership
// or confirms actual core exit. Close releases that hold; it never rolls back a
// visible pointer. Runtime activation and pending/last-good GC remain the
// unified coordinator's responsibilities.
type StatePublication struct {
	mu       sync.Mutex
	store    Store
	expected StateHead
	value    statePointerValue
	ref      subscriptioncatalog.Ref
	release  func() error
	closed   bool
}

func (s Store) NewStatePublication(expected StateHead, candidate *StateSnapshot) (*StatePublication, error) {
	if candidate == nil || expected.root != s.Root || !validID(expected.token) || candidate.storeRoot != s.StateRoot() {
		return nil, ErrInvalidState
	}
	release, err := candidate.Hold()
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			release()
		}
	}()
	m, err := candidate.Manifest()
	if err != nil {
		return nil, err
	}
	ref := candidate.Ref()
	if ref.Generation != expected.StateID() && m.Previous != expected.StateID() {
		return nil, ErrStateConflict
	}
	value := statePointerValue{Schema: StateSchema, Generation: ref.Generation, LegacyCurrent: expected.value.LegacyCurrent, LegacyIndexed: expected.value.LegacyIndexed}
	if ref.Generation == expected.StateID() {
		value = expected.value
	} else {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, err
		}
		value.Nonce = hex.EncodeToString(nonce[:])
	}
	keep = true
	return &StatePublication{store: s, expected: expected, value: value, ref: ref, release: release}, nil
}

func (p *StatePublication) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	release := p.release
	p.mu.Unlock()
	return release()
}

func (p *StatePublication) Publish(ctx context.Context) (StateHead, error) {
	return p.publish(ctx, syncStateDirectory)
}

// Confirm retries durability for this exact visible publication. Recovery can
// use it to check a lost acknowledgement without replacing a previous head.
func (p *StatePublication) Confirm(ctx context.Context) (StateHead, error) {
	return p.settle(ctx, syncStateDirectory, false)
}

func (p *StatePublication) publish(ctx context.Context, syncRoot func(*os.Root) error) (StateHead, error) {
	return p.settle(ctx, syncRoot, true)
}

func (p *StatePublication) settle(ctx context.Context, syncRoot func(*os.Root) error, advance bool) (StateHead, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return StateHead{}, subscriptioncatalog.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return StateHead{}, err
	}
	mutation, err := p.store.lockStateMutation(false, true)
	if err != nil {
		return StateHead{}, err
	}
	defer mutation.Close()
	actual, err := readStateHead(mutation.root, p.store.Root)
	if err != nil {
		return StateHead{}, err
	}
	own := actual.value == p.value
	if !own && !advance {
		return actual, ErrStateConflict
	}
	if actual.token != p.expected.token && !own {
		return StateHead{}, ErrStateConflict
	}
	if !own {
		// Reopen the small sealed descriptor under the mutation lock; a lease
		// protects its files, while this check excludes a different store/ref.
		ref, err := subscriptioncatalog.Inspect(p.store.StateRoot(), p.ref.Generation)
		if err != nil {
			return StateHead{}, err
		}
		if ref != p.ref {
			return StateHead{}, ErrInvalidState
		}
		body, _ := json.Marshal(p.value)
		name := ".state-publish-" + p.value.Nonce
		file, err := mutation.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return StateHead{}, err
		}
		defer mutation.root.Remove(name)
		if _, err = file.Write(append(body, '\n')); err != nil {
			file.Close()
			return StateHead{}, err
		}
		if err = file.Sync(); err != nil {
			file.Close()
			return StateHead{}, err
		}
		if err = file.Close(); err != nil {
			return StateHead{}, err
		}
		if err = ctx.Err(); err != nil {
			return StateHead{}, err
		}
		if err = mutation.root.Rename(name, statePointer); err != nil {
			return StateHead{}, err
		}
		actual, err = readStateHead(mutation.root, p.store.Root)
		if err != nil {
			return StateHead{}, &PublicationError{GenerationID: p.value.Generation, Visible: false, Err: err}
		}
		if actual.value != p.value {
			return StateHead{}, &PublicationError{GenerationID: p.value.Generation, Visible: false, Err: ErrStateConflict}
		}
	}
	// An own lost acknowledgement retries only the directory sync. A foreign
	// writer of the same state ID has another nonce and is never adopted.
	if err := syncRoot(mutation.root); err != nil {
		return actual, &PublicationError{GenerationID: p.value.Generation, Visible: true, Err: err}
	}
	return actual, nil
}

func (s Store) CurrentState(ctx context.Context, validate StateValidator) (StateHead, *StateSnapshot, error) {
	head, err := s.CaptureStateHead()
	if err != nil {
		return head, nil, err
	}
	if head.StateID() == "" {
		return head, nil, os.ErrNotExist
	}
	ref, err := subscriptioncatalog.Inspect(s.StateRoot(), head.StateID())
	if err != nil {
		return head, nil, err
	}
	state, err := s.OpenState(ctx, ref, validate)
	return head, state, err
}
