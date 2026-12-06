package connectioncatalog

import (
	"context"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// ReplaceSource seals one candidate graph from a subscription and the
// unchanged sources. It does not publish a pointer. A missing dependency
// rejects the complete candidate, including dependencies in locally made
// cascades or pools. A separate explicit deletion flow can change those links.
func (store Store) ReplaceSource(ctx context.Context, previous *Snapshot, source string, incoming Draft) (subscriptioncatalog.Ref, error) {
	return store.ReplaceConfiguredSource(ctx, previous, source, incoming, nil)
}

// ReplaceConfiguredSource also retires providers removed from an offline catalog.
func (store Store) ReplaceConfiguredSource(ctx context.Context, previous *Snapshot, source string, incoming Draft, providers map[string]bool) (subscriptioncatalog.Ref, error) {
	var zero subscriptioncatalog.Ref
	if !validSourceID(source) || source == LocalSource || len(incoming.Targets) == 0 {
		return zero, ErrInvalid
	}
	for _, base := range incoming.Bases {
		if base.Source != source {
			return zero, ErrInvalid
		}
	}
	aliases := make(map[string]bool, len(incoming.Targets))
	for _, target := range incoming.Targets {
		if target.Source != source || aliases[target.Graph.ID] {
			return zero, ErrInvalid
		}
		aliases[target.Graph.ID] = true
	}
	for _, target := range incoming.Targets {
		for _, ref := range targetRefs(target) {
			if !aliases[ref] {
				// A source document can refer only to its own aliases.
				// User-defined targets may depend on source targets.
				return zero, ErrInvalid
			}
		}
	}
	if previous == nil {
		return store.Build(ctx, incoming)
	}
	unchanged, err := previous.retainTargets(ctx, func(target Target) bool {
		return target.Source != source && !store.DerivedTargets.owns(target) && (providers == nil || providers[target.Source])
	})
	if err != nil {
		return zero, err
	}
	candidate := Draft{
		Bases:   append(unchanged.Bases, incoming.Bases...),
		Targets: append(unchanged.Targets, incoming.Targets...),
	}
	old, err := previous.metadataView()
	if err != nil {
		return zero, err
	}
	return store.build(ctx, candidate, &sourceReplacement{source: source, old: old}, false)
}

// RebuildDerived changes locally generated routes using acknowledged source
// payloads. An explicit source set drops removed providers before rebuilding.
func (store Store) RebuildDerived(ctx context.Context, previous *Snapshot, sources map[string]bool) (subscriptioncatalog.Ref, error) {
	if previous == nil || store.DerivedTargets == nil {
		return subscriptioncatalog.Ref{}, ErrInvalid
	}
	draft, err := previous.retainDerivedTargets(ctx, func(target Target) bool {
		// A derived cascade can share its exit's private base. Exclude it
		// before materializing records so it cannot retain a removed source.
		return !store.DerivedTargets.owns(target) && (sources == nil || target.Source == LocalSource || sources[target.Source])
	})
	if err != nil {
		return subscriptioncatalog.Ref{}, err
	}
	return store.build(ctx, draft, nil, true)
}

type sourceReplacement struct {
	source string
	old    metadataView
}

// Rebind only the router's detached references. Source aliases are granted
// no special trust: a provider may reuse a name for a different endpoint or
// even change its kind. Resolve the same identity before sealing the graph.
func (r *sourceReplacement) rebase(ctx context.Context, targets []Target, bases map[string]baseMetadata) error {
	referenced := map[string]bool{}
	for _, target := range targets {
		if target.Source != LocalSource {
			continue
		}
		for _, ref := range targetRefs(target) {
			if r.old.targets[ref].Source == r.source {
				referenced[ref] = true
			}
		}
	}
	updated := make(map[string]Target)
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if target.Source == r.source {
			current, err := targetWithRevision(target, bases)
			if err != nil {
				return err
			}
			updated[current.Graph.ID] = current
		}
	}
	graph, err := validateTargets(updated, bases)
	if err != nil {
		return err
	}
	matched, _, err := matchTargets(ctx, r.old, metadataView{targets: updated, bases: bases, graph: graph})
	if err != nil {
		return err
	}
	aliases := make(map[string]string)
	for id, previous := range matched {
		if referenced[previous] {
			aliases[previous] = id
		}
	}
	if len(aliases) != len(referenced) {
		return ErrInvalid
	}
	rebind := func(ref *string) {
		if next, ok := aliases[*ref]; ok {
			*ref = next
		}
	}
	for i := range targets {
		target := &targets[i]
		if target.Source == r.source && target.Node != nil {
			previous := r.old.targets[matched[target.Graph.ID]].Node
			if previous != nil && previous.SelectionIdentity != "" {
				node := *target.Node
				node.SelectionIdentity = previous.SelectionIdentity
				target.Node = &node
			}
		}
		if target.Source != LocalSource {
			continue
		}
		rebind(&target.Graph.Transit)
		for j := range target.Graph.Members {
			rebind(&target.Graph.Members[j])
		}
		for j := range target.Graph.Fallback {
			rebind(&target.Graph.Fallback[j])
		}
		if target.Graph.Kind == connectiongraph.Pool {
			rebind(&target.Pool.Preferred)
		}
	}
	return nil
}

// SourceDraft reads admitted source-owned records for a catalog-only import
// or its later promotion into a routing state. Local targets are derived
// separately from the configuration that actually authorizes the routing.
func (s *Snapshot) SourceDraft(ctx context.Context, sources map[string]bool) (Draft, error) {
	return s.retainDerivedTargets(ctx, func(target Target) bool {
		return target.Source != LocalSource && sources[target.Source]
	})
}

func (s *Snapshot) retainTargets(ctx context.Context, keep func(Target) bool) (Draft, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return Draft{}, ErrClosed
	}
	// The existing plan byte limit bounds the amount of private data held
	// while constructing the next immutable catalog.
	retained := planMaterializer{s: s, loaded: make(map[string]bool)}
	for _, id := range s.graph.Order() {
		if keep(s.targets[id]) {
			if err := retained.append(ctx, id); err != nil {
				return Draft{}, err
			}
		}
	}
	return Draft{Bases: retained.plan.Bases, Targets: retained.plan.Targets}, nil
}

func (s *Snapshot) retainDerivedTargets(ctx context.Context, keep func(Target) bool) (Draft, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return Draft{}, ErrClosed
	}
	retained := planMaterializer{s: s, loaded: make(map[string]bool)}
	bounds := make(map[string]int64)
	var ids []string
	for _, id := range s.graph.Order() {
		if !keep(s.targets[id]) {
			continue
		}
		base, err := retained.appendTarget(ctx, id)
		if err != nil {
			return Draft{}, err
		}
		recordID := "base:" + base
		if base == "" || bounds[recordID] != 0 {
			continue
		}
		bound, err := retained.baseRecordBound(base)
		if err != nil {
			return Draft{}, err
		}
		bounds[recordID] = bound
		ids = append(ids, recordID)
	}
	appendBase := func(record subscriptioncatalog.Record) error {
		return retained.appendBase(strings.TrimPrefix(record.ID, "base:"), record)
	}
	if len(bounds) == len(s.bases) {
		if err := s.reader.WalkBoundedIDs(ctx, bounds, appendBase); err != nil {
			return Draft{}, err
		}
	} else {
		// Removing a provider can leave only a small part of the catalog.
		// Preserve bounded point reads for that case.
		for _, id := range ids {
			record, err := s.reader.GetBounded(ctx, id, bounds[id])
			if err != nil {
				return Draft{}, err
			}
			if err := appendBase(record); err != nil {
				return Draft{}, err
			}
		}
	}
	return Draft{Bases: retained.plan.Bases, Targets: retained.plan.Targets}, nil
}
