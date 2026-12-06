package daemon

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func graphResolverSettingsOnly(previous, next settings.Config) bool {
	if previous.DNSProxyURL == next.DNSProxyURL && previous.DNSDirectURL == next.DNSDirectURL {
		return false
	}
	previous.DNSProxyURL, previous.DNSDirectURL = next.DNSProxyURL, next.DNSDirectURL
	return graphRoutingSettingsEqual(previous, next)
}

type graphResolverPublication struct {
	apply  func() error
	active context.Context
	exit   <-chan struct{}
}

func (p *graphResolverPublication) BeforePublish() error        { return p.active.Err() }
func (p *graphResolverPublication) CoreExited() <-chan struct{} { return p.exit }
func (p *graphResolverPublication) Rollback() error             { return nil }
func (p *graphResolverPublication) Commit() error               { return p.apply() }

func (s *supervisedCore) applyGraphResolvers(ctx context.Context, service *refresh.Service, next settings.Config,
	prepare func(context.Context, string, string) (func() error, error),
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
	var resolved xray.BaseConfig
	if json.Unmarshal(manifest.Applied, &applied) != nil || json.Unmarshal(manifest.Resolved, &resolved) != nil ||
		!graphResolverSettingsOnly(applied, next) {
		return empty, generation.ErrInvalidState
	}
	applied.DNSProxyURL, applied.DNSDirectURL = next.DNSProxyURL, next.DNSDirectURL
	authorized, err := graphNetworkManifest(applied, resolved, manifest.Routes, manifest.PoolChoices, manifest.Assets)
	if err != nil {
		return empty, err
	}
	manifest.Applied, manifest.Authorization = authorized.Applied, authorized.Authorization
	manifest.Previous = head.StateID()
	candidate, err := service.Store.PrepareState(ctx, manifest, validateGraphNetworkState)
	if err != nil {
		return empty, err
	}
	defer candidate.Close()
	apply := func() error { return nil }
	if prepare != nil {
		apply, err = prepare(ctx, next.DNSProxyURL, next.DNSDirectURL)
		if err != nil {
			return empty, err
		}
	} else if next.DNSMode != "system" {
		return empty, errors.New("managed DNS listener is unavailable")
	}
	return service.CommitGraph(ctx, head, previous, candidate, func(ctx context.Context, _ *generation.StateSnapshot) (refresh.GraphRuntimePublication, error) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if !s.ready || s.closed || s.current == nil || s.current.lifetime == nil || s.generation.Err() != nil {
			return nil, errCoreRecovering
		}
		return &graphResolverPublication{apply: apply, active: s.generation, exit: s.current.lifetime.Done()}, ctx.Err()
	})
}
