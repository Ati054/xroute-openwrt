// Package dnsroute carries confirmed live selector identities within one daemon.
package dnsroute

import (
	"strings"
	"sync"
)

const wanFallbackPrefix = "resproxy-rule-wan:"

func WANFallbackSelector(policy string) string { return wanFallbackPrefix + policy }
func IsWANFallbackSelector(selector string) bool {
	return strings.HasPrefix(selector, wanFallbackPrefix)
}

type Core struct {
	PID         int
	StartTicks  string
	Incarnation string // Actual core nonce, distinct even for embedded same-PID replacement.
}

type Stamp struct {
	Epoch  uint64
	Tag    string
	CoreID string
}

// Registry is instance-owned. Callbacks run under its writer lock and must not
// perform network operations or call back into Registry. DNS cache operations
// use Read to make a lookup/insertion atomic with a route publication.
type Registry struct {
	mu         sync.RWMutex
	core       Core
	coreEpoch  uint64
	next       uint64
	routes     map[string]Stamp
	listeners  map[uint64]func(string, Stamp) func()
	listenerID uint64
}

func New(selectors []string) *Registry {
	r := &Registry{routes: make(map[string]Stamp), listeners: make(map[uint64]func(string, Stamp) func())}
	for _, id := range selectors {
		r.routes[id] = Stamp{}
	}
	return r
}

func (r *Registry) HasSelector(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, exists := r.routes[id]
	return exists
}

// SetCore withdraws all previous confirmations, including on PID reuse. Empty
// identity means recovery/shutdown; an old publisher can never revive it.
func (r *Registry) SetCore(core Core) {
	r.mu.Lock()
	if r.core == core {
		r.mu.Unlock()
		return
	}
	r.core, r.coreEpoch = core, r.coreEpoch+1
	var cleanup []func()
	for id := range r.routes {
		cleanup = append(cleanup, r.change(id, "")...)
	}
	r.mu.Unlock()
	for _, closeIdle := range cleanup {
		closeIdle()
	}
}

func (r *Registry) change(id, tag string) []func() {
	r.next++
	stamp := Stamp{Epoch: r.next, Tag: tag, CoreID: r.core.Incarnation}
	r.routes[id] = stamp
	var cleanup []func()
	for _, changed := range r.listeners {
		if closeIdle := changed(id, stamp); closeIdle != nil {
			cleanup = append(cleanup, closeIdle)
		}
	}
	return cleanup
}

// Publisher captures one core incarnation before a readback transaction.
// Temporary probe selectors and unknown policies are never admitted.
func (r *Registry) Publisher(core Core) func(string, string) {
	r.mu.RLock()
	epoch := r.coreEpoch
	r.mu.RUnlock()
	return func(id, tag string) {
		r.mu.Lock()
		if core.PID <= 0 || core.StartTicks == "" || r.core != core || r.coreEpoch != epoch {
			r.mu.Unlock()
			return
		}
		old, ok := r.routes[id]
		if !ok || old.Tag == tag {
			r.mu.Unlock()
			return
		}
		cleanup := r.change(id, tag)
		r.mu.Unlock()
		for _, closeIdle := range cleanup {
			closeIdle()
		}
	}
}

// BatchPublisher installs the committed graph selectors for one core as a
// single view. A reader cannot mix old and new graph selections, and a late
// commit from a replaced core cannot revive its DNS routes.
func (r *Registry) BatchPublisher(core Core) func(map[string]string) {
	return r.batchPublisher(core, nil, nil)
}

// LayoutPublisher admits and removes DNS selectors only with a committed
// routing layout, in the same critical section as its confirmed targets.
func (r *Registry) LayoutPublisher(core Core, added, removed []string) func(map[string]string) {
	return r.batchPublisher(core, added, removed)
}

func (r *Registry) batchPublisher(core Core, added, removed []string) func(map[string]string) {
	r.mu.RLock()
	epoch := r.coreEpoch
	r.mu.RUnlock()
	return func(tags map[string]string) {
		r.mu.Lock()
		if core.PID <= 0 || core.StartTicks == "" || core.Incarnation == "" || r.core != core || r.coreEpoch != epoch {
			r.mu.Unlock()
			return
		}
		var cleanup []func()
		for _, id := range removed {
			if _, exists := r.routes[id]; exists {
				cleanup = append(cleanup, r.change(id, "")...)
				delete(r.routes, id)
			}
		}
		for _, id := range added {
			if _, exists := r.routes[id]; !exists {
				r.routes[id] = Stamp{}
			}
		}
		for id, tag := range tags {
			if old, exists := r.routes[id]; exists && old.Tag != tag {
				cleanup = append(cleanup, r.change(id, tag)...)
			}
		}
		r.mu.Unlock()
		for _, closeIdle := range cleanup {
			closeIdle()
		}
	}
}

// Generation also distinguishes an embedded core recreated in the same PID.
func (r *Registry) Generation(core Core) uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if core.PID <= 0 || core.StartTicks == "" || r.core != core {
		return 0
	}
	return r.coreEpoch
}

// Capture binds a checked process identity to the exact admitted core nonce in
// one read. ProcessCore alone cannot distinguish embedded same-PID instances.
// A caller already carrying a nonce may not silently adopt a newer one.
func (r *Registry) Capture(process Core) (Core, uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if process.PID <= 0 || process.StartTicks == "" || process.PID != r.core.PID || process.StartTicks != r.core.StartTicks || process.Incarnation != "" && process.Incarnation != r.core.Incarnation {
		return Core{}, 0
	}
	return r.core, r.coreEpoch
}

func (r *Registry) Read(id string, read func(Stamp)) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	read(r.routes[id])
}

// WANFallbackActive requires live readback from two selectors on one core.
// A retained health file may still describe an outage after recovery.
func (r *Registry) WANFallbackActive(policy string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.routes["resproxy-"+policy].Tag == "block" && r.routes[WANFallbackSelector(policy)].Tag == "direct-wan"
}

// PoolFallback reads the preferred and backup selectors from one observed
// core. Unconfirmed selections never authorize the final WAN exit.
func (r *Registry) PoolFallback(pool, list string, allowWAN bool) (useList, useWAN bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.routes["resproxy-"+pool].Tag != "block" {
		return false, false
	}
	switch r.routes["resproxy-"+list].Tag {
	case "", "direct-wan":
		return false, false
	case "block":
		return false, allowWAN && r.routes[WANFallbackSelector(pool)].Tag == "direct-wan"
	default:
		return true, false
	}
}

// Subscribe also supplies current state atomically, avoiding startup gaps.
func (r *Registry) Subscribe(changed func(string, Stamp) func()) func() {
	r.mu.Lock()
	r.listenerID++
	id := r.listenerID
	r.listeners[id] = changed
	var cleanup []func()
	for policy, stamp := range r.routes {
		if closeIdle := changed(policy, stamp); closeIdle != nil {
			cleanup = append(cleanup, closeIdle)
		}
	}
	r.mu.Unlock()
	for _, closeIdle := range cleanup {
		closeIdle()
	}
	return func() { r.mu.Lock(); delete(r.listeners, id); r.mu.Unlock() }
}
