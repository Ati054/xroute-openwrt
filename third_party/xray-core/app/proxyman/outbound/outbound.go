package outbound

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// Manager is to manage all outbound handlers.
type Manager struct {
	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	running          bool
	closed           bool
	retiring         map[outbound.Handler]struct{}
	tagsCache        *sync.Map
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandler: make(map[string]outbound.Handler),
		tagsCache:     &sync.Map{},
		retiring:      make(map[outbound.Handler]struct{}),
	}
	return m, nil
}

// Type implements common.HasType.
func (m *Manager) Type() interface{} {
	return outbound.ManagerType()
}

// Start implements core.Feature
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return errors.New("outbound manager is closed")
	}

	m.running = true

	for _, h := range m.taggedHandler {
		if err := h.Start(); err != nil {
			return err
		}
	}

	for _, h := range m.untaggedHandlers {
		if err := h.Start(); err != nil {
			return err
		}
	}

	return nil
}

// Close implements core.Feature
func (m *Manager) Close() error {
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		return nil
	}
	m.closed = true
	m.running = false
	handlers := append([]outbound.Handler(nil), m.untaggedHandlers...)
	for _, h := range m.taggedHandler {
		handlers = append(handlers, h)
	}
	for h := range m.retiring {
		handlers = append(handlers, h)
	}
	m.defaultHandler, m.taggedHandler, m.untaggedHandlers, m.retiring = nil, nil, nil, nil
	m.tagsCache = &sync.Map{}
	m.access.Unlock()
	// Closing a proxy can wait for its producer/dialer. Those paths may need
	// manager lookup to unwind, so no handler Close runs under the write lock.
	var errs []error
	for _, h := range handlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

// GetDefaultHandler implements outbound.Manager.
func (m *Manager) GetDefaultHandler() outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	if m.defaultHandler == nil {
		return nil
	}
	return m.defaultHandler
}

// GetHandler implements outbound.Manager.
func (m *Manager) GetHandler(tag string) outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()
	if handler, found := m.taggedHandler[tag]; found {
		return handler
	}
	return nil
}

func retainHandler(h outbound.Handler) (outbound.Handler, func()) {
	if h == nil {
		return nil, func() {}
	}
	if retained, ok := h.(outbound.RetainableHandler); ok {
		release, live := retained.Retain()
		if !live {
			return nil, func() {}
		}
		return h, release
	}
	return h, func() {}
}

func (m *Manager) AcquireHandler(tag string) (outbound.Handler, func()) {
	m.access.RLock()
	defer m.access.RUnlock()
	return retainHandler(m.taggedHandler[tag])
}

func (m *Manager) AcquireDefaultHandler() (outbound.Handler, func()) {
	m.access.RLock()
	defer m.access.RUnlock()
	return retainHandler(m.defaultHandler)
}

// AddHandler implements outbound.Manager.
func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return errors.New("outbound manager is closed")
	}

	tag := handler.Tag()
	if len(tag) > 0 {
		if _, found := m.taggedHandler[tag]; found {
			return errors.New("existing tag found: " + tag)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Failed or duplicate adds must not publish a candidate or change the
	// default. The caller still owns, and may close, a rejected candidate.
	if m.running {
		if err := handler.Start(); err != nil {
			return err
		}
	}
	// Starting a transport can outlive the request which prepared it. Keep
	// ownership with the caller when that request was cancelled, rather than
	// exposing a late candidate to routing after its apply has rolled back.
	if err := ctx.Err(); err != nil {
		return err
	}
	if managed, ok := handler.(*Handler); ok {
		managed.markAdmitted()
	}
	if len(tag) > 0 {
		m.taggedHandler[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	if m.defaultHandler == nil {
		m.defaultHandler = handler
	}
	m.tagsCache = &sync.Map{}

	return nil
}

// RemoveHandler implements outbound.Manager.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	return m.removeHandler(ctx, tag, nil, false)
}

// RemoveHandlerExact cannot retire a replacement installed under the same tag.
// Owned path tickets use it to reconcile a lost admission acknowledgement.
func (m *Manager) RemoveHandlerExact(ctx context.Context, tag string, expected outbound.Handler) error {
	if expected == nil {
		return common.ErrNoClue
	}
	return m.removeHandler(ctx, tag, expected, true)
}

func (m *Manager) removeHandler(ctx context.Context, tag string, expected outbound.Handler, exact bool) error {
	if tag == "" {
		return common.ErrNoClue
	}
	m.access.Lock()
	if err := ctx.Err(); err != nil {
		m.access.Unlock()
		return err
	}

	handler := m.taggedHandler[tag]
	if exact && handler != nil && handler != expected {
		m.access.Unlock()
		return errors.New("outbound handler identity changed")
	}
	m.tagsCache = &sync.Map{}
	delete(m.taggedHandler, tag)
	if m.defaultHandler != nil && m.defaultHandler.Tag() == tag {
		m.defaultHandler = nil
	}
	managed, observed := handler.(*Handler)
	if observed {
		m.retiring[handler] = struct{}{}
	}
	m.access.Unlock()
	if retiring, ok := handler.(interface{ Retire() }); ok {
		retiring.Retire()
	}
	if observed {
		go func() {
			<-managed.Drained()
			m.access.Lock()
			delete(m.retiring, handler)
			m.access.Unlock()
		}()
	}

	return nil
}

// ListHandlers implements outbound.Manager.
func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response
}

// Select implements outbound.HandlerSelector.
func (m *Manager) Select(selectors []string) []string {
	m.access.RLock()
	defer m.access.RUnlock()

	key := strings.Join(selectors, ",")
	if cache, ok := m.tagsCache.Load(key); ok {
		return cache.([]string)
	}

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			if strings.HasPrefix(tag, selector) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	m.tagsCache.Store(key, tags)

	return tags
}

func init() {
	common.Must(common.RegisterConfig((*proxyman.OutboundConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*proxyman.OutboundConfig))
	}))
	common.Must(common.RegisterConfig((*core.OutboundHandlerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewHandler(ctx, config.(*core.OutboundHandlerConfig))
	}))
}
