package outbound

import (
	"context"
	"github.com/xtls/xray-core/common"
	"sync"
)

// Handler retirement is distinct from forced core shutdown. Cached dialers,
// proxies and Mux workers remain available to every session which acquired
// the handler before retirement, including a pending dispatch or handshake.
type handlerLifetime struct {
	mu                                sync.Mutex
	active                            uint64
	retired, closing, resourcesClosed bool
	done                              chan struct{}
	doneOnce                          sync.Once
	closeOnce                         sync.Once
	proxyCloseOnce                    sync.Once
	forced                            bool
	admitted                          bool
	dispatches                        map[*dispatchCancellation]struct{}
}

type dispatchCancellation struct{ cancel context.CancelFunc }

func (h *Handler) markAdmitted() {
	h.lifetime.mu.Lock()
	h.lifetime.admitted = true
	h.lifetime.mu.Unlock()
}

// WasAdmitted survives unregistration. A missing inventory tag cannot tell a
// rejected candidate from an admitted handler whose sessions are still alive.
func (h *Handler) WasAdmitted() bool {
	h.lifetime.mu.Lock()
	defer h.lifetime.mu.Unlock()
	return h.lifetime.admitted
}

// Planned retirement never cancels sessions. Forced core shutdown must also
// stop ordinary (non-Mux) producers before waiting for their dialer leases.
func (h *Handler) trackDispatch(ctx context.Context, complete func()) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	entry := &dispatchCancellation{cancel: cancel}
	h.lifetime.mu.Lock()
	if h.lifetime.dispatches == nil {
		h.lifetime.dispatches = make(map[*dispatchCancellation]struct{})
	}
	h.lifetime.dispatches[entry] = struct{}{}
	forced := h.lifetime.forced
	h.lifetime.mu.Unlock()
	if forced {
		cancel()
	}
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			cancel()
			h.lifetime.mu.Lock()
			delete(h.lifetime.dispatches, entry)
			h.lifetime.mu.Unlock()
			complete()
		})
	}
}

func (h *Handler) Retain() (func(), bool) {
	h.lifetime.mu.Lock()
	if h.lifetime.retired {
		h.lifetime.mu.Unlock()
		return nil, false
	}
	h.lifetime.active++
	h.lifetime.mu.Unlock()
	var once sync.Once
	return func() { once.Do(h.releaseSession) }, true
}

func (h *Handler) Drained() <-chan struct{} {
	h.lifetime.mu.Lock()
	defer h.lifetime.mu.Unlock()
	if h.lifetime.done == nil {
		h.lifetime.done = make(chan struct{})
	}
	if h.lifetime.resourcesClosed && h.lifetime.active == 0 {
		h.lifetime.doneOnce.Do(func() { close(h.lifetime.done) })
	}
	return h.lifetime.done
}

func (h *Handler) releaseSession() {
	h.lifetime.mu.Lock()
	if h.lifetime.active == 0 {
		h.lifetime.mu.Unlock()
		panic("outbound session lease underflow")
	}
	h.lifetime.active--
	start := h.lifetime.retired && h.lifetime.active == 0 && !h.lifetime.closing
	if start {
		h.lifetime.closing = true
	}
	if h.lifetime.resourcesClosed && h.lifetime.active == 0 && h.lifetime.done != nil {
		h.lifetime.doneOnce.Do(func() { close(h.lifetime.done) })
	}
	h.lifetime.mu.Unlock()
	// A Mux session invokes completion while holding its session-manager lock.
	// Closing its transport there would deadlock; cleanup never runs inline.
	if start {
		go h.closeResources()
	}
}

func (h *Handler) closeResources() {
	h.lifetime.closeOnce.Do(func() {
		h.mux.Retire()
		h.xudp.Retire()
		h.closeProxy()
		h.streamSettings.RetireDialers()
		h.streamSettings.WaitDialers()
		h.lifetime.mu.Lock()
		h.lifetime.resourcesClosed = true
		if h.lifetime.active == 0 && h.lifetime.done != nil {
			h.lifetime.doneOnce.Do(func() { close(h.lifetime.done) })
		}
		h.lifetime.mu.Unlock()
	})
}

func (h *Handler) closeProxy() { h.lifetime.proxyCloseOnce.Do(func() { common.Close(h.proxy) }) }

// Close is the forced-shutdown path, not the planned tag-removal path.
func (h *Handler) Close() error {
	h.lifetime.mu.Lock()
	h.lifetime.retired, h.lifetime.closing, h.lifetime.forced = true, true, true
	cancels := make([]context.CancelFunc, 0, len(h.lifetime.dispatches))
	for entry := range h.lifetime.dispatches {
		cancels = append(cancels, entry.cancel)
	}
	h.lifetime.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	h.closeProxy()
	common.Close(h.mux)
	common.Close(h.xudp)
	h.closeResources()
	return nil
}

func (h *Handler) Retire() {
	h.lifetime.mu.Lock()
	h.lifetime.retired = true
	start := h.lifetime.active == 0 && !h.lifetime.closing
	if start {
		h.lifetime.closing = true
	}
	h.lifetime.mu.Unlock()
	if start {
		go h.closeResources()
	}
}
