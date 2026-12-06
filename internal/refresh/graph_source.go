package refresh

import (
	"context"
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type GraphSourceCandidate struct {
	State      *generation.StateSnapshot
	Delta      connectioncatalog.Delta
	ParseStats subscription.ParseStats
}

type GraphSourceResult struct {
	Head       generation.StateHead
	Delta      connectioncatalog.Delta
	ParseStats subscription.ParseStats
}

type GraphSourceInput struct {
	ID       string
	MaxNodes int
	Fetch    func(context.Context) ([]byte, error)
	Legacy   []catalog.Node
}

// ApplyGraphPoolChoices retains the current source generation and the same
// route authorization while advancing only confirmed member selections.
func (s *Service) ApplyGraphPoolChoices(ctx context.Context, expected generation.StateHead, updates map[string]string, refreshRuntime bool, validate generation.StateValidator,
	activate func(context.Context, *generation.StateSnapshot, *generation.StateSnapshot) (GraphRuntimePublication, error),
) (generation.StateHead, error) {
	var empty generation.StateHead
	if validate == nil || activate == nil {
		return empty, generation.ErrInvalidState
	}
	head, previous, err := s.Store.CurrentState(ctx, validate)
	if err != nil {
		return empty, err
	}
	defer previous.Close()
	if head.Token() != expected.Token() {
		return empty, generation.ErrStateConflict
	}
	next, err := s.Store.PreparePoolUpdate(ctx, previous, updates, refreshRuntime, validate)
	if err != nil || next == nil {
		return head, err
	}
	defer next.Close()
	return s.CommitGraph(ctx, head, previous, next, func(ctx context.Context, candidate *generation.StateSnapshot) (GraphRuntimePublication, error) {
		return activate(ctx, previous, candidate)
	})
}

// PrepareFirstGraph builds the catalog from the complete configured source
// set and the router's own targets. The compiler binds applied rules after
// reconciliation assigns logical IDs. This operation never changes CURRENT.
func (s *Service) PrepareFirstGraph(ctx context.Context, inputs []GraphSourceInput, local connectioncatalog.Draft,
	compile func(*connectioncatalog.Snapshot, connectioncatalog.Bindings) (generation.StateManifest, error),
	validate generation.StateValidator,
) (generation.StateHead, *generation.StateSnapshot, error) {
	var empty generation.StateHead
	if compile == nil || validate == nil {
		return empty, nil, generation.ErrInvalidState
	}
	head, err := s.Store.CaptureStateHead()
	if err != nil {
		return empty, nil, err
	}
	if head.StateID() != "" {
		return empty, nil, generation.ErrStateConflict
	}
	for _, target := range local.Targets {
		if target.Source != connectioncatalog.LocalSource {
			return empty, nil, generation.ErrInvalidState
		}
	}
	for _, base := range local.Bases {
		if base.Source != connectioncatalog.LocalSource {
			return empty, nil, generation.ErrInvalidState
		}
	}
	draft := connectioncatalog.Draft{
		Bases:   append([]connectioncatalog.Base(nil), local.Bases...),
		Targets: append([]connectioncatalog.Target(nil), local.Targets...),
	}
	seen := make(map[string]bool, len(inputs))
	providers := s.providerSnapshot()
	for _, input := range inputs {
		if seen[input.ID] {
			return empty, nil, errors.New("duplicate graph subscription source")
		}
		if input.Fetch == nil && len(input.Legacy) == 0 {
			return empty, nil, errors.New("graph subscription source has no input reader")
		}
		seen[input.ID] = true
		if providers != nil && !providers[input.ID] {
			return empty, nil, errors.New("subscription source is no longer configured")
		}
	}
	for id, required := range providers {
		if required && !seen[id] {
			return empty, nil, errors.New("graph is missing a configured subscription source")
		}
	}
	for _, input := range inputs {
		var source connectioncatalog.Draft
		if len(input.Legacy) > 0 {
			source, err = subscription.LegacyCatalogDraft(ctx, input.ID, input.Legacy, xray.RenderOutbound, xray.AdmitOwnOutbound)
		} else {
			var body []byte
			body, err = input.Fetch(ctx)
			if err == nil {
				source, _, err = AdmitSourceGraph(ctx, input.ID, body, input.MaxNodes)
			}
		}
		if err != nil {
			return empty, nil, err
		}
		draft.Bases = append(draft.Bases, source.Bases...)
		draft.Targets = append(draft.Targets, source.Targets...)
	}
	return s.prepareFirstGraphDraft(ctx, head, draft, nil, nil, compile, validate)
}

// PrepareStoredGraph builds the first routing candidate entirely from an
// admitted offline catalog and the current router's locally derived targets.
// The caller publishes only after runtime startup acknowledges its routes.
func (s *Service) PrepareStoredGraph(ctx context.Context, prior *connectioncatalog.Snapshot, bindings connectioncatalog.Bindings,
	compile func(*connectioncatalog.Snapshot, connectioncatalog.Bindings) (generation.StateManifest, error),
	validate generation.StateValidator,
) (generation.StateHead, *generation.StateSnapshot, error) {
	head, err := s.Store.CaptureStateHead()
	if err != nil {
		return head, nil, err
	}
	if head.StateID() != "" || prior == nil || compile == nil || validate == nil {
		return head, nil, generation.ErrInvalidState
	}
	draft, err := prior.SourceDraft(ctx, s.providerSnapshot())
	if err != nil {
		return head, nil, err
	}
	return s.prepareFirstGraphDraft(ctx, head, draft, prior, bindings, compile, validate)
}

func (s *Service) prepareFirstGraphDraft(ctx context.Context, head generation.StateHead, draft connectioncatalog.Draft, prior *connectioncatalog.Snapshot, old connectioncatalog.Bindings,
	compile func(*connectioncatalog.Snapshot, connectioncatalog.Bindings) (generation.StateManifest, error),
	validate generation.StateValidator,
) (generation.StateHead, *generation.StateSnapshot, error) {
	var empty generation.StateHead
	catalog := connectioncatalog.Store{Root: s.Store.ConnectionsRoot(), Admit: xray.AdmitOwnOutbound, DerivedTargets: s.GraphTargets}
	ref, err := catalog.Build(ctx, draft)
	if err != nil {
		return empty, nil, err
	}
	graph, err := catalog.Open(ctx, ref)
	if err != nil {
		return empty, nil, err
	}
	defer graph.Close()
	bindings, _, err := connectioncatalog.Reconcile(ctx, prior, graph, old)
	if err != nil {
		return empty, nil, err
	}
	manifest, err := compile(graph, bindings)
	if err != nil {
		return empty, nil, err
	}
	manifest.Connections, manifest.Bindings = ref, bindings
	manifest.PoolChoices, err = graph.InitialPoolChoices(bindings, manifest.PoolChoices)
	if err != nil {
		return empty, nil, err
	}
	if s.InitialGraphChoices != nil {
		if err := s.InitialGraphChoices(ctx, graph, bindings, manifest.PoolChoices); err != nil {
			return empty, nil, err
		}
	}
	state, err := s.Store.PrepareState(ctx, manifest, validate)
	if err != nil {
		return empty, nil, err
	}
	return head, state, nil
}

// ApplyGraphSource is the refresh entry point for an already graph-managed
// configuration. The captured head and candidate are passed through one
// source transaction; a stale request cannot publish over a newer state.
func (s *Service) ApplyGraphSource(ctx context.Context, source string, body []byte, maxNodes int, nodeView *subscriptioncatalog.Ref,
	validate generation.StateValidator,
	activate func(context.Context, *generation.StateSnapshot, *generation.StateSnapshot) (GraphRuntimePublication, error),
) (GraphSourceResult, error) {
	var result GraphSourceResult
	if validate == nil || activate == nil {
		return result, generation.ErrInvalidState
	}
	if s.GraphSourceAllowed != nil {
		if !s.GraphSourceAllowed(source) {
			return result, errors.New("subscription source is no longer configured")
		}
	} else if providers := s.providerSnapshot(); providers != nil && !providers[source] {
		return result, errors.New("subscription source is no longer configured")
	}
	head, previous, err := s.Store.CurrentState(ctx, validate)
	if err != nil {
		return result, err
	}
	defer previous.Close()
	derived := s.GraphTargets
	if s.GraphTargetsFor != nil {
		manifest, err := previous.Manifest()
		if err != nil {
			return result, err
		}
		derived, err = s.GraphTargetsFor(manifest)
		if err != nil {
			return result, err
		}
	}
	candidate, err := PrepareGraphSource(ctx, s.Store, previous, source, body, maxNodes, nodeView, derived, validate)
	if err != nil {
		return result, err
	}
	result.Delta, result.ParseStats = candidate.Delta, candidate.ParseStats
	if candidate.State == nil {
		return result, nil
	}
	defer candidate.State.Close()
	result.Head, err = s.CommitGraph(ctx, head, previous, candidate.State, func(ctx context.Context, next *generation.StateSnapshot) (GraphRuntimePublication, error) {
		return activate(ctx, previous, next)
	})
	return result, err
}

// PrepareGraphSource parses the complete provider document against the
// pinned core and prepares a replacement from the acknowledged state. A
// limit applies to the whole source: cutting it could drop an upstream
// dependency or change the behavior of an imported group. Runtime activation
// and publication belong to the caller, which also owns the candidate lease.
func PrepareGraphSource(ctx context.Context, store generation.Store, previous *generation.StateSnapshot, source string, body []byte, maxNodes int, nodeView *subscriptioncatalog.Ref, derived *connectioncatalog.DerivedTargets, validate generation.StateValidator) (GraphSourceCandidate, error) {
	var result GraphSourceCandidate
	if maxNodes < 0 || previous == nil || validate == nil {
		return result, generation.ErrInvalidState
	}
	draft, stats, err := AdmitSourceGraph(ctx, source, body, maxNodes)
	if err != nil {
		return result, err
	}
	state, delta, err := store.PrepareSourceUpdate(ctx, previous, source, draft, nodeView, xray.AdmitOwnOutbound, derived, validate)
	if err != nil {
		return result, err
	}
	return GraphSourceCandidate{State: state, Delta: delta, ParseStats: stats}, nil
}

func AdmitSourceGraph(ctx context.Context, source string, body []byte, maxNodes int) (connectioncatalog.Draft, subscription.ParseStats, error) {
	var draft connectioncatalog.Draft
	if maxNodes < 0 || source == "" || source == connectioncatalog.LocalSource {
		return draft, subscription.ParseStats{}, generation.ErrInvalidState
	}
	graph, err := subscription.ParseSubscriptionGraph(ctx, source, body, xray.ValidateOutbound, xray.AdmitNodeOutbound)
	if err != nil {
		return draft, graph.Stats, err
	}
	if maxNodes > 0 && len(graph.Connections) > maxNodes {
		return draft, graph.Stats, errors.New("subscription graph exceeds the configured node limit")
	}
	draft, err = graph.CatalogDraft(ctx, source, xray.RenderOutbound, xray.AdmitOwnOutbound)
	return draft, graph.Stats, err
}
