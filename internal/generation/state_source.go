package generation

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// PreparePoolUpdate changes selected members without changing routes, source
// definitions or the authorization digest. A caller publishes the candidate
// only after exact Xray readback; lost choices never fall through by order.
func (s Store) PreparePoolUpdate(ctx context.Context, previous *StateSnapshot, updates map[string]string, refreshRuntime bool, validate StateValidator) (*StateSnapshot, error) {
	if previous == nil || previous.storeRoot != s.StateRoot() || len(updates) == 0 || validate == nil {
		return nil, ErrInvalidState
	}
	release, err := previous.Hold()
	if err != nil {
		return nil, err
	}
	defer release()
	manifest, err := previous.Manifest()
	if err != nil {
		return nil, err
	}
	changed := false
	for logical, member := range updates {
		old, known := manifest.PoolChoices[logical]
		if !known {
			return nil, ErrInvalidState
		}
		changed = changed || old != member
	}
	if !changed && !refreshRuntime {
		return nil, nil
	}
	maps.Copy(manifest.PoolChoices, updates)
	manifest.Previous = previous.Ref().Generation
	return s.PrepareState(ctx, manifest, validate)
}

// PrepareDerivedGraph changes local paths and their pool choices while
// retaining the exact acknowledged route authorization and source bytes.
func (s Store) PrepareDerivedGraph(ctx context.Context, previous *StateSnapshot, applied, resolved json.RawMessage, sources map[string]bool,
	admit func(context.Context, json.RawMessage) (connectiongraph.Transport, error),
	derived *connectioncatalog.DerivedTargets,
	choose func(context.Context, *connectioncatalog.Snapshot, connectioncatalog.Bindings, map[string]string) error,
	validate StateValidator,
) (*StateSnapshot, error) {
	return s.prepareDerivedGraph(ctx, previous, applied, resolved, sources, admit, derived, nil, choose, nil, validate)
}

// PrepareReconfiguredGraph reuses the acknowledged source bytes when the
// router's own route policy changes. The returned state is still unpublished.
func (s Store) PrepareReconfiguredGraph(ctx context.Context, previous *StateSnapshot, sources map[string]bool,
	admit func(context.Context, json.RawMessage) (connectiongraph.Transport, error), derived *connectioncatalog.DerivedTargets,
	choose func(context.Context, *connectioncatalog.Snapshot, connectioncatalog.Bindings, map[string]string) error,
	configure func(connectioncatalog.Bindings, map[string]string) (StateManifest, error), validate StateValidator,
) (*StateSnapshot, error) {
	if configure == nil {
		return nil, ErrInvalidState
	}
	return s.prepareDerivedGraph(ctx, previous, nil, nil, sources, admit, derived, nil, choose, configure, validate)
}

// PrepareRetiredDerivedGraph reuses admitted records when the desired graph
// is an exact subset. An edit to any surviving definition still rebuilds.
func (s Store) PrepareRetiredDerivedGraph(ctx context.Context, previous *StateSnapshot, sources, removable map[string]bool,
	admit func(context.Context, json.RawMessage) (connectiongraph.Transport, error), derived *connectioncatalog.DerivedTargets,
	configure func(connectioncatalog.Bindings, map[string]string) (StateManifest, error), validate StateValidator,
) (*StateSnapshot, error) {
	if configure == nil || len(removable) == 0 {
		return nil, ErrInvalidState
	}
	return s.prepareDerivedGraph(ctx, previous, nil, nil, sources, admit, derived, removable, nil, configure, validate)
}

func (s Store) prepareDerivedGraph(ctx context.Context, previous *StateSnapshot, applied, resolved json.RawMessage, sources map[string]bool,
	admit func(context.Context, json.RawMessage) (connectiongraph.Transport, error), derived *connectioncatalog.DerivedTargets,
	removable map[string]bool,
	choose func(context.Context, *connectioncatalog.Snapshot, connectioncatalog.Bindings, map[string]string) error,
	configure func(connectioncatalog.Bindings, map[string]string) (StateManifest, error), validate StateValidator,
) (*StateSnapshot, error) {
	if previous == nil || previous.storeRoot != s.StateRoot() || admit == nil || derived == nil || validate == nil {
		return nil, ErrInvalidState
	}
	release, err := previous.Hold()
	if err != nil {
		return nil, err
	}
	defer release()
	manifest, err := previous.Manifest()
	if err != nil || manifest.Nodes != nil {
		return nil, ErrInvalidState
	}
	store := connectioncatalog.Store{Root: s.ConnectionsRoot(), Admit: admit, DerivedTargets: derived}
	var graph *connectioncatalog.Snapshot
	var ref subscriptioncatalog.Ref
	var retired map[string]bool
	if len(removable) != 0 {
		graph, retired, err = store.ReuseDerived(ctx, previous.graph, sources, removable)
		if errors.Is(err, connectioncatalog.ErrDerivedRetirementNotApplicable) {
			ref, retired, err = store.RetireDerived(ctx, previous.graph, sources, removable)
		}
		if err != nil && !errors.Is(err, connectioncatalog.ErrDerivedRetirementNotApplicable) {
			return nil, err
		}
	}
	if len(retired) == 0 {
		ref, err = store.RebuildDerived(ctx, previous.graph, sources)
	}
	if err != nil {
		return nil, err
	}
	reusing := graph != nil
	if reusing {
		ref = graph.Ref()
	} else {
		graph, err = store.Open(ctx, ref)
		if err != nil {
			return nil, err
		}
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = graph.Close()
		}
	}()
	var bindings connectioncatalog.Bindings
	var delta connectioncatalog.Delta
	if len(retired) == 0 {
		bindings, delta, err = connectioncatalog.Reconcile(ctx, previous.graph, graph, manifest.Bindings)
		if err != nil {
			return nil, err
		}
	} else {
		bindings = manifest.Bindings
		if !reusing {
			maps.DeleteFunc(bindings, func(_, id string) bool { return retired[id] })
		}
	}
	choices, err := graph.RebasePoolChoices(bindings, manifest.PoolChoices)
	if err != nil {
		return nil, err
	}
	if reusing {
		for logical := range choices {
			if retired[bindings[logical]] {
				choices[logical] = ""
			}
		}
	}
	if configure != nil {
		manifest, err = configure(bindings, choices)
		if err != nil {
			return nil, err
		}
		applied = manifest.Applied
	}
	if choose != nil {
		changed := make(map[string]bool, len(delta.Changed))
		for _, id := range delta.Changed {
			changed[id] = true
		}
		for id, member := range choices {
			if changed[member] {
				choices[id] = ""
			}
		}
		if err := choose(ctx, graph, bindings, choices); err != nil {
			return nil, err
		}
	}
	if len(resolved) != 0 {
		manifest.Resolved = resolved
	}
	manifest.Previous, manifest.Applied, manifest.Connections = previous.Ref().Generation, applied, ref
	manifest.Bindings, manifest.PoolChoices = bindings, choices
	if reusing {
		for _, route := range manifest.Routes {
			if retired[bindings[route.Target]] || retired[bindings[route.FallbackTarget]] {
				return nil, ErrInvalidState
			}
		}
	}
	next, err := s.prepareState(ctx, manifest, validate, graph)
	if err != nil {
		return nil, err
	}
	transferred = true
	if configure == nil && next.PolicyDigest() != previous.PolicyDigest() {
		next.Close()
		return nil, ErrInvalidState
	}
	return next, nil
}

// PrepareSourceUpdate derives one replacement state from an acknowledged
// snapshot. It preserves user route bindings and existing pool choices. A
// removed member makes its pool unselected until that pool's controller
// authorizes another member. A removed route target rejects the candidate.
// The caller still owns runtime activation and StatePublication.
func (s Store) PrepareSourceUpdate(ctx context.Context, previous *StateSnapshot, source string, incoming connectioncatalog.Draft, nodeView *subscriptioncatalog.Ref, admit func(context.Context, json.RawMessage) (connectiongraph.Transport, error), derived *connectioncatalog.DerivedTargets, validate StateValidator) (*StateSnapshot, connectioncatalog.Delta, error) {
	var empty connectioncatalog.Delta
	if previous == nil || previous.storeRoot != s.StateRoot() || admit == nil || validate == nil {
		return nil, empty, ErrInvalidState
	}
	release, err := previous.Hold()
	if err != nil {
		return nil, empty, err
	}
	defer release()
	manifest, err := previous.Manifest()
	if err != nil {
		return nil, empty, err
	}
	// The caller must explicitly supply the compatibility view, when in
	// use, and verify its coherence in the typed state validator.
	if manifest.Nodes != nil && nodeView == nil {
		return nil, empty, ErrInvalidState
	}
	connections := connectioncatalog.Store{Root: s.ConnectionsRoot(), Admit: admit, DerivedTargets: derived}
	ref, err := connections.ReplaceSource(ctx, previous.graph, source, incoming)
	if err != nil {
		return nil, empty, err
	}
	if ref == manifest.Connections && reflect.DeepEqual(nodeView, manifest.Nodes) {
		return nil, empty, nil
	}
	graph, err := connections.Open(ctx, ref)
	if err != nil {
		return nil, empty, err
	}
	defer graph.Close()
	bindings, delta, err := connectioncatalog.Reconcile(ctx, previous.graph, graph, manifest.Bindings)
	if err != nil {
		return nil, empty, err
	}
	choices, err := graph.RebasePoolChoices(bindings, manifest.PoolChoices)
	if err != nil {
		return nil, empty, err
	}
	manifest.Previous = previous.Ref().Generation
	manifest.Connections = ref
	manifest.Nodes = nodeView
	manifest.Bindings = bindings
	manifest.PoolChoices = choices
	next, err := s.PrepareState(ctx, manifest, validate)
	if err != nil {
		return nil, empty, err
	}
	return next, delta, nil
}
