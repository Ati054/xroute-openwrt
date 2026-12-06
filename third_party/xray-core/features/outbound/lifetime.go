package outbound

import (
	"context"
	"github.com/xtls/xray-core/transport"
)

// HandlerAcquirer closes the lookup-to-dispatch race. A handler retained under
// the manager read lock remains alive even if its tag is removed before the
// caller dispatches. The release must follow the actual session lifetime.
type HandlerAcquirer interface {
	AcquireHandler(string) (Handler, func())
	AcquireDefaultHandler() (Handler, func())
}

type RetainableHandler interface {
	Retain() (func(), bool)
	Drained() <-chan struct{}
}

type CompletingHandler interface {
	DispatchWithCompletion(context.Context, *transport.Link, func())
}

// OwnedPathScope exposes only this core incarnation's public identity to the
// private local DNS transport. Credentials and mutation APIs remain separate.
type OwnedPathScope interface{ CoreIdentity() string }

func OwnedPathScopeType() any { return (*OwnedPathScope)(nil) }

func Acquire(manager Manager, tag string) (Handler, func()) {
	if owned, ok := manager.(HandlerAcquirer); ok {
		return owned.AcquireHandler(tag)
	}
	return manager.GetHandler(tag), func() {}
}

func AcquireDefault(manager Manager) (Handler, func()) {
	if owned, ok := manager.(HandlerAcquirer); ok {
		return owned.AcquireDefaultHandler()
	}
	return manager.GetDefaultHandler(), func() {}
}

// DispatchRetained transfers the lookup lease to a handler which can dispatch
// asynchronously (Mux), or releases it after a synchronous handler returns.
func DispatchRetained(ctx context.Context, h Handler, link *transport.Link, release func()) {
	if asynchronous, ok := h.(CompletingHandler); ok {
		asynchronous.DispatchWithCompletion(ctx, link, release)
		return
	}
	defer release()
	h.Dispatch(ctx, link)
}
