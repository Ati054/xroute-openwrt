package daemon

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// refreshGraphOnce uses the configured source transport and keeps the exact
// source settings fenced through activation. The caller supplies the current
// eligibility view for this graph epoch and records the ETag only on success.
func (s *supervisedCore) refreshGraphOnce(ctx, work context.Context, service *refresh.Service, paths Paths,
	source settings.Subscription, proxyAvailable bool, proxyPort int, etag string, epoch uint64,
	available connectiongraph.Availability, sourceCurrent func() bool,
) (string, refresh.GraphSourceResult, error) {
	var empty refresh.GraphSourceResult
	release, err := resources.BeginUpdate(work)
	if err != nil {
		return "", empty, sourceWorkError(work, err)
	}
	defer release()
	body, nextETag, unchanged, err := fetchConfiguredSource(work, source, paths, proxyAvailable, proxyPort, etag)
	if work.Err() != nil {
		return "", empty, sourceWorkError(work, work.Err())
	}
	if sourceCurrent == nil || !sourceCurrent() {
		return "", empty, errSubscriptionSettingsChanged
	}
	if err != nil || unchanged {
		return nextETag, empty, err
	}
	result, err := service.ApplyGraphSource(ctx, source.ID, body, source.MaxNodes, nil, validateGraphNetworkState,
		func(ctx context.Context, previous, next *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
			if !sourceCurrent() {
				return nil, errSubscriptionSettingsChanged
			}
			return s.stageGraphRuntime(ctx, previous, next, epoch, available, sourceCurrent)
		})
	if err != nil {
		return "", result, err
	}
	return nextETag, result, nil
}

type graphRoutePublication struct {
	*xray.OwnedRouteBatch
	publishDNS    func(map[string]string)
	sourceCurrent func() bool
	published     sync.Once
}

type firstGraphPublication struct {
	ctx            context.Context
	layout         *xray.GraphLayout
	routes         *xray.OwnedRouteBatch
	graph          *graphRoutePublication
	rollbackBudget time.Duration
}

func (p *firstGraphPublication) CoreExited() <-chan struct{} { return p.layout.CoreExited() }

func (p *firstGraphPublication) BeforePublish() error {
	if p.graph == nil {
		return xray.ErrOwnedSelectionUncertain
	}
	if err := p.graph.BeforePublish(); err != nil {
		return err
	}
	if err := p.layout.Activate(p.ctx, p.routes); err != nil {
		return err
	}
	return p.graph.BeforePublish()
}

func (p *firstGraphPublication) Commit() error {
	if p.graph == nil {
		return xray.ErrOwnedSelectionUncertain
	}
	if err := p.graph.Commit(); err != nil {
		return err
	}
	return p.layout.Commit()
}

func (p *firstGraphPublication) Rollback() error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(p.ctx), p.rollbackBudget)
	defer cancel()
	return p.layout.Rollback(ctx, p.routes)
}

// stageFirstGraph installs the first graph's slots alongside working legacy
// routes. The layout and its scoped path selections have one rollback owner.
func (s *supervisedCore) stageFirstGraph(ctx context.Context, manager *xray.Manager, before xray.BaseConfig,
	next *generation.StateSnapshot, epoch uint64, available connectiongraph.Availability, sourceCurrent func() bool,
) (refresh.GraphRuntimePublication, error) {
	if next == nil || manager == nil {
		return nil, generation.ErrInvalidState
	}
	manifest, err := next.Manifest()
	if err != nil {
		return nil, err
	}
	var resolved xray.BaseConfig
	if json.Unmarshal(manifest.Resolved, &resolved) != nil {
		return nil, generation.ErrInvalidState
	}
	scope, publish, err := s.captureGraphCore()
	if err != nil {
		return nil, err
	}
	local := xray.NewManager(manager.Binary, manager.Server, manager.TempDir)
	local.CoreScope = func() (*xray.CoreScope, error) { return scope, scope.Err() }
	layout, err := local.BeginGraphLayout(ctx, before, resolved)
	if layout == nil {
		return nil, err
	}
	publication := &firstGraphPublication{ctx: ctx, layout: layout, rollbackBudget: 2*xray.RoutingTimeout(before) + 15*time.Second}
	if err != nil {
		return publication, err
	}
	publication.routes, err = refresh.StageGraphRoutes(ctx, scope, next, epoch, available, resolved.DefaultPolicy)
	if publication.routes != nil {
		publication.graph = &graphRoutePublication{OwnedRouteBatch: publication.routes, publishDNS: publish, sourceCurrent: sourceCurrent}
	}
	return publication, err
}

func (p *graphRoutePublication) BeforePublish() error {
	if p.sourceCurrent != nil && !p.sourceCurrent() {
		return errSubscriptionSettingsChanged
	}
	return p.OwnedRouteBatch.BeforePublish()
}

func (p *graphRoutePublication) Commit() error {
	if err := p.OwnedRouteBatch.Commit(); err != nil {
		return err
	}
	p.published.Do(func() { p.publishDNS(p.CommittedTags()) })
	return nil
}

// stageGraphRuntime captures the core and DNS publisher together. Only the
// transaction's confirmed selectors become visible to DNS after commit.
func (s *supervisedCore) stageGraphRuntime(ctx context.Context, previous, next *generation.StateSnapshot, epoch uint64,
	available connectiongraph.Availability, sourceCurrent func() bool,
) (refresh.GraphRuntimePublication, error) {
	if next == nil || previous != nil && previous.PolicyDigest() != next.PolicyDigest() {
		return nil, generation.ErrInvalidState
	}
	manifest, err := next.Manifest()
	if err != nil {
		return nil, err
	}
	var routing struct{ DefaultPolicy string }
	if json.Unmarshal(manifest.Resolved, &routing) != nil || routing.DefaultPolicy == "" {
		return nil, generation.ErrInvalidState
	}
	scope, publish, err := s.captureGraphCore()
	if err != nil {
		return nil, err
	}
	batch, err := refresh.StageGraphRoutes(ctx, scope, next, epoch, available, routing.DefaultPolicy)
	if batch == nil {
		return nil, err
	}
	return &graphRoutePublication{OwnedRouteBatch: batch, publishDNS: publish, sourceCurrent: sourceCurrent}, err
}

func (s *supervisedCore) captureGraphCore() (*xray.CoreScope, func(map[string]string), error) {
	s.mu.RLock()
	core, ready, admission := s.current, s.ready && !s.closed, s.generation
	registry, identity := s.routes, s.routeCore
	s.mu.RUnlock()
	if !ready || core == nil || registry == nil {
		return nil, nil, errCoreRecovering
	}
	scope, err := core.pathScope(admission)
	if err != nil {
		return nil, nil, err
	}
	if identity.Incarnation != scope.ID || registry.Generation(identity) == 0 {
		return nil, nil, errCoreRecovering
	}
	return scope, registry.BatchPublisher(identity), nil
}
