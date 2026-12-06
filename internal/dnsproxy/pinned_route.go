package dnsproxy

import (
	"context"
	"net/http"
	"sync"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

type pinnedRouteOwner struct {
	mu              sync.Mutex
	refs            int
	retired, closed bool
	client          *http.Client
	path            *dnsroute.PinnedPath
	systemVPN       *systemVPNUpstreams
}

func (o *pinnedRouteOwner) acquire() (func(), bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.retired || o.closed || o.path.Context().Err() != nil {
		return nil, false
	}
	o.refs++
	var once sync.Once
	return func() { once.Do(o.release) }, true
}

func (o *pinnedRouteOwner) release() {
	o.mu.Lock()
	o.refs--
	close := o.retired && o.refs == 0 && !o.closed
	if close {
		o.closed = true
	}
	o.mu.Unlock()
	if close {
		o.close()
	}
}

func (o *pinnedRouteOwner) close() {
	o.client.CloseIdleConnections()
	o.path.Release()
}

// Marking retirement is local and may happen under the registry writer lock.
// Socket cleanup and releasing the core pin happen only in the returned work.
func (o *pinnedRouteOwner) retire() func() {
	o.mu.Lock()
	o.retired = true
	close := o.refs == 0 && !o.closed
	if close {
		o.closed = true
	}
	o.mu.Unlock()
	return func() {
		if close {
			o.close()
			return
		}
		if transport, ok := o.client.Transport.(*recoveringTransport); ok {
			transport.dropIdleConnections()
		}
	}
}

type pinnedPathContextKey struct{}

func withPinnedPath(ctx context.Context, path *dnsroute.PinnedPath) (context.Context, func()) {
	bound, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(path.Context(), cancel)
	if path.Context().Err() != nil {
		cancel()
	}
	return context.WithValue(bound, pinnedPathContextKey{}, path), func() { stop(); cancel() }
}

func pinnedPathHeaders(ctx context.Context) (http.Header, error) {
	path, _ := ctx.Value(pinnedPathContextKey{}).(*dnsroute.PinnedPath)
	if path == nil {
		return nil, nil
	}
	if path.Context().Err() != nil {
		return nil, errDNSRouteChanged
	}
	return path.Headers(), nil
}
