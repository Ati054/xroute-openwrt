package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type graphRulesetPublication struct {
	scope    *xray.CoreScope
	exit     <-chan struct{}
	rollback func() error
	commit   func()
}

func (p *graphRulesetPublication) BeforePublish() error        { return p.scope.Err() }
func (p *graphRulesetPublication) CoreExited() <-chan struct{} { return p.exit }
func (p *graphRulesetPublication) Rollback() error             { return p.rollback() }
func (p *graphRulesetPublication) Commit() error {
	p.commit()
	return nil
}

func (s *supervisedCore) applyGraphRulesets(ctx context.Context, service *refresh.Service, manager *xray.Manager,
	active *atomic.Pointer[xray.BaseConfig], paths Paths, snapshot rulesets.Snapshot, updateDNS func([]dnsproxy.Policy) error,
) (generation.StateHead, error) {
	var empty generation.StateHead
	head, previous, err := service.Store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return empty, err
	}
	defer previous.Close()
	manifest, err := previous.Manifest()
	if err != nil {
		return empty, err
	}
	var applied settings.Config
	var old xray.BaseConfig
	if json.Unmarshal(manifest.Applied, &applied) != nil || json.Unmarshal(manifest.Resolved, &old) != nil {
		return empty, generation.ErrInvalidState
	}
	next, err := withRulesets(applied.Base, applied.Policies, snapshot, filepath.Join(paths.DataRoot, "geoip-assets"))
	if err != nil {
		return empty, err
	}
	next.GraphRoutes = old.GraphRoutes
	if reflect.DeepEqual(old, next) {
		return head, nil
	}
	if err := retainGeoIPAssets(paths, old, next); err != nil {
		return empty, err
	}
	manifest.Resolved, err = json.Marshal(next)
	if err != nil {
		return empty, err
	}
	manifest.Previous = head.StateID()
	candidate, err := service.Store.PrepareState(ctx, manifest, validateGraphNetworkState)
	if err != nil {
		return empty, err
	}
	defer candidate.Close()
	return service.CommitGraph(ctx, head, previous, candidate, func(ctx context.Context, _ *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		s.mu.RLock()
		core, admission, ready := s.current, s.generation, s.ready && !s.closed
		s.mu.RUnlock()
		if !ready || core == nil || core.lifetime == nil {
			return nil, errCoreRecovering
		}
		scope, err := core.pathScope(admission)
		if err != nil {
			return nil, err
		}
		runtime := &xray.Manager{
			Binary: manager.Binary, Server: manager.Server, TempDir: manager.TempDir,
			Run: scope.Command, RouteObserver: manager.RouteObserver,
			CoreScope: func() (*xray.CoreScope, error) { return scope, scope.Err() },
		}
		dnsAttempted := false
		publication := &graphRulesetPublication{
			scope: scope, exit: core.lifetime.Done(), commit: func() { active.Store(&next) },
			rollback: func() error {
				rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 330*time.Second)
				defer cancel()
				routeErr := runtime.PublishRouting(rollback, next, old)
				var dnsErr error
				if dnsAttempted {
					dnsErr = updateDNS(dnsPoliciesFromBase(old))
				}
				return errors.Join(routeErr, dnsErr)
			},
		}
		if err := runtime.PublishRouting(ctx, old, next); err != nil {
			return publication, err
		}
		if updateDNS != nil {
			dnsAttempted = true
			err = updateDNS(dnsPoliciesFromBase(next))
		}
		return publication, err
	})
}
