package xray

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

// GraphLayout keeps the old routing rules in service while the new graph's
// selector handles are prepared and checked on the same core.
type GraphLayout struct {
	mu                   sync.Mutex
	manager              *Manager
	scope                *CoreScope
	previousBody         []byte
	preparedBody         []byte
	nextBody             []byte
	previous, next       map[string]string
	oldBudget, newBudget time.Duration
	releaseRouting       func()
	ready, active        bool
	closed, committed    bool
}

func (t *GraphLayout) CoreExited() <-chan struct{} { return t.scope.Paths.ctx.Done() }

// BeginGraphLayout declares only new graph balancers. No LAN or internal rule
// refers to them until Activate. Any non-nil layout must be committed or
// rolled back; a lost response can leave the unused slots installed.
func (m *Manager) BeginGraphLayout(ctx context.Context, previous, next BaseConfig) (*GraphLayout, error) {
	comparable := next
	comparable.GraphRoutes = previous.GraphRoutes
	if len(previous.GraphRoutes) != 0 || len(next.GraphRoutes) == 0 ||
		!reflect.DeepEqual(comparable, previous) {
		return nil, errors.New("graph layout requires an unchanged applied routing configuration")
	}
	return m.beginGraphLayout(ctx, previous, next)
}

// BeginGraphRuleLayout changes rules without moving any listener. The old
// selectors remain declared while the transaction releases their owned paths.
func (m *Manager) BeginGraphRuleLayout(ctx context.Context, previous, next BaseConfig) (*GraphLayout, error) {
	comparable := next
	comparable.GraphRoutes = previous.GraphRoutes
	comparable.Policies = slices.Clone(next.Policies)
	comparable.ServiceNetworkProof, comparable.ServiceNetworkSources = previous.ServiceNetworkProof, previous.ServiceNetworkSources
	if len(previous.GraphRoutes) == 0 || len(next.GraphRoutes) == 0 || len(previous.Policies) != len(next.Policies) {
		return nil, errors.New("rule layout requires the same active profiles")
	}
	for i := range comparable.Policies {
		comparable.Policies[i].Rules = previous.Policies[i].Rules
		comparable.Policies[i].PoolWAN = previous.Policies[i].PoolWAN
	}
	if !reflect.DeepEqual(comparable, previous) {
		return nil, errors.New("rule layout cannot change active listeners")
	}
	return m.beginGraphLayout(ctx, previous, next)
}

// BeginGraphProfileLayout is used after the added profile handlers are
// listening. The transaction preserves all existing routing selectors.
func (m *Manager) BeginGraphProfileLayout(ctx context.Context, previous, next BaseConfig) (*GraphLayout, error) {
	if len(previous.Policies) >= len(next.Policies) || len(previous.GraphRoutes) == 0 || len(next.GraphRoutes) == 0 {
		return nil, errors.New("profile layout requires an existing graph and additional policies")
	}
	return m.beginGraphLayout(ctx, previous, next)
}

func (m *Manager) beginGraphLayout(ctx context.Context, previous, next BaseConfig) (*GraphLayout, error) {
	if previous.Validate() != nil || next.Validate() != nil || m.CoreScope == nil || m.Binary == "" || m.Server == "" {
		return nil, errors.New("invalid graph layout configuration")
	}
	routingMu.Lock()
	keep := false
	defer func() {
		if !keep {
			routingMu.Unlock()
		}
	}()
	scope, err := m.CoreScope()
	if err != nil {
		return nil, err
	}
	manager := &Manager{
		Binary: m.Binary, Server: m.Server, TempDir: m.TempDir, Run: scope.Command,
		RouteObserver: m.RouteObserver, CoreScope: func() (*CoreScope, error) { return scope, scope.Err() },
	}
	oldTags, err := manager.routingSelections(ctx, balancerTags(previous))
	if err != nil {
		return nil, err
	}
	newTags := make(map[string]string, len(balancerTags(next)))
	for _, tag := range balancerTags(next) {
		newTags[tag] = oldTags[tag]
		if newTags[tag] == "" {
			newTags[tag] = "block"
		}
	}
	oldBody, err := routingDocument(previous, routingBalancers(previous, oldTags))
	if err != nil {
		return nil, err
	}
	allTags := maps.Clone(newTags)
	maps.Copy(allTags, oldTags)
	newBalancers := routingBalancersFor(slices.Sorted(maps.Keys(allTags)), allTags)
	newBody, err := routingDocument(next, newBalancers)
	if err != nil {
		return nil, err
	}
	preparedBody, err := routingDocument(previous, newBalancers)
	if err != nil {
		return nil, err
	}
	layout := &GraphLayout{manager: manager, scope: scope, previousBody: oldBody, preparedBody: preparedBody, nextBody: newBody,
		previous: oldTags, next: newTags, oldBudget: RoutingTimeout(previous), newBudget: RoutingTimeout(next)}
	keep = true
	unlock := sync.OnceFunc(routingMu.Unlock)
	stopRelease := context.AfterFunc(scope.Paths.ctx, unlock)
	layout.releaseRouting = func() { stopRelease(); unlock() }
	if len(allTags) > len(oldTags) {
		err = manager.applyRouting(ctx, preparedBody, oldTags, layout.newBudget)
	}
	if err == nil {
		// A newly declared balancer has a static block default. A recently
		// removed rule can also have a confirmed block override from retirement.
		for tag := range newTags {
			if _, existing := oldTags[tag]; existing {
				continue
			}
			actual, readErr := manager.Current(ctx, tag)
			if readErr != nil || actual != "" && actual != "block" {
				err = errors.Join(readErr, ErrOwnedSelectionUncertain)
				break
			}
		}
	}
	layout.ready = err == nil
	return layout, err
}

// Activate installs only the final rules after their target selectors have
// read-back receipts. References on a replacement core are never touched.
func (t *GraphLayout) Activate(ctx context.Context, routes *OwnedRouteBatch) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.ready {
		return ErrOwnedSelectionUncertain
	}
	if t.active {
		return nil
	}
	if routes != nil && (routes.scope.Paths != t.scope.Paths || routes.BeforePublish() != nil) {
		return ErrOwnedSelectionUncertain
	}
	targets := make(map[string]string)
	if routes != nil {
		for _, member := range routes.members {
			if _, known := t.next[member.selector]; !known || t.previous[member.selector] != "" {
				return ErrOwnedSelectionUncertain
			}
			targets[member.selector] = member.SelectedTag()
		}
	}
	for tag := range t.next {
		if _, existing := t.previous[tag]; !existing && targets[tag] == "" && strings.HasPrefix(tag, "resproxy-graph:") {
			return ErrOwnedSelectionUncertain
		}
	}
	if err := t.manager.applyRouting(ctx, t.nextBody, t.previous, t.newBudget); err != nil {
		return err
	}
	for tag, want := range targets {
		actual, err := t.manager.Current(ctx, tag)
		if err != nil || actual != want {
			return errors.Join(err, ErrOwnedSelectionUncertain)
		}
	}
	t.active = true
	return nil
}

func (t *GraphLayout) Commit() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.committed {
		return nil
	}
	if t.closed || !t.active {
		return ErrOwnedSelectionUncertain
	}
	t.closed, t.committed = true, true
	t.releaseRouting()
	return nil
}

func (t *GraphLayout) Rollback(ctx context.Context, routes *OwnedRouteBatch) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		if t.committed {
			return errors.New("cannot roll back a committed graph layout")
		}
		return nil
	}
	if t.scope.Paths.ctx.Err() == nil {
		if routes != nil {
			if routes.scope.Paths != t.scope.Paths {
				return ErrOwnedSelectionUncertain
			}
			// Move new requests back first. Keep the graph slots present
			// until their selector rollback has finished on this core.
			if err := t.manager.applyRouting(ctx, t.preparedBody, t.previous, t.newBudget); err != nil {
				return err
			}
			if err := routes.Rollback(); err != nil {
				return err
			}
		}
		if err := t.manager.applyRouting(ctx, t.previousBody, t.previous, t.oldBudget); err != nil {
			return err
		}
	}
	t.closed = true
	t.releaseRouting()
	return nil
}
