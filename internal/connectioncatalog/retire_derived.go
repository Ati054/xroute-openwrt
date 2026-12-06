package connectioncatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

var ErrDerivedRetirementNotApplicable = errors.New("acknowledged catalog is not an exact derived target subset")

// RetireDerived drops only named router-derived targets from the same store.
// The remaining records must be exactly those admitted in the acknowledged
// snapshot. A change in source, target definition or retained dependency goes
// through the ordinary rebuild. No inactive aliases survive in the new catalog.
func (store Store) RetireDerived(ctx context.Context, previous *Snapshot, sources, removable map[string]bool) (subscriptioncatalog.Ref, map[string]bool, error) {
	var empty subscriptioncatalog.Ref
	if previous == nil || previous.Root() != store.Root || store.DerivedTargets == nil || len(removable) == 0 {
		return empty, nil, ErrDerivedRetirementNotApplicable
	}
	storeLimits, err := limits(store.Limits)
	if err != nil {
		return empty, nil, err
	}
	previous.mu.RLock()
	defer previous.mu.RUnlock()
	if previous.reader == nil {
		return empty, nil, ErrClosed
	}
	removed, err := store.derivedRetirements(ctx, previous, sources, removable)
	if err != nil {
		return empty, nil, err
	}
	ref, err := copyRetainedGraphRecords(ctx, store.Root, storeLimits, previous, removed)
	if err != nil {
		return empty, nil, err
	}
	return ref, removed, nil
}

func (store Store) derivedRetirements(ctx context.Context, previous *Snapshot, sources, removable map[string]bool) (map[string]bool, error) {
	derived := store.DerivedTargets
	if derived.Prefix == "" || derived.Build == nil {
		return nil, ErrInvalid
	}
	input := make([]Target, 0, len(previous.targets))
	for _, id := range previous.graph.Order() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target := previous.targets[id]
		if derived.owns(target) {
			continue
		}
		if sources != nil && target.Source != LocalSource && !sources[target.Source] {
			return nil, ErrDerivedRetirementNotApplicable
		}
		detached := detachDerivedInput(target)
		detached.CascadeExitUnsupported = previous.bases[target.Base].Transport.UnresolvedDetour
		input = append(input, detached)
	}
	next, err := derived.Build(input)
	if err != nil {
		return nil, err
	}
	surviving := make(map[string]bool, len(next))
	for _, target := range next {
		id := target.Graph.ID
		if !derived.owns(target) || surviving[id] {
			return nil, ErrInvalid
		}
		normalized, err := targetWithRevision(target, previous.bases)
		if err != nil {
			return nil, ErrDerivedRetirementNotApplicable
		}
		normalized.CascadeExitUnsupported = false
		if !reflect.DeepEqual(normalized, previous.targets[id]) {
			return nil, ErrDerivedRetirementNotApplicable
		}
		surviving[id] = true
	}
	removed := make(map[string]bool)
	for id, target := range previous.targets {
		if !derived.owns(target) || surviving[id] {
			continue
		}
		if !removable[id] || target.Base != "" || (target.Graph.Kind != connectiongraph.Pool && target.Graph.Kind != connectiongraph.Block) {
			return nil, ErrDerivedRetirementNotApplicable
		}
		removed[id] = true
	}
	if len(removed) == 0 {
		return nil, ErrDerivedRetirementNotApplicable
	}
	for id, target := range previous.targets {
		if removed[id] {
			continue
		}
		for _, dependency := range targetRefs(target) {
			if removed[dependency] {
				return nil, ErrDerivedRetirementNotApplicable
			}
		}
	}
	return removed, ctx.Err()
}

// The builder can modify its input. Copy mutable metadata from the verified
// snapshot without serializing every retained target back through JSON.
func detachDerivedInput(target Target) Target {
	target.Node = copyMetadataValue(target.Node)
	target.Pool = copyMetadataValue(target.Pool)
	if pool := target.Pool; pool != nil {
		pool.IntervalMS = copyMetadataValue(pool.IntervalMS)
		pool.ToleranceMS = copyMetadataValue(pool.ToleranceMS)
		pool.IdleTimeoutMS = copyMetadataValue(pool.IdleTimeoutMS)
		pool.TimeoutMS = copyMetadataValue(pool.TimeoutMS)
		pool.MaxFailures = copyMetadataValue(pool.MaxFailures)
		pool.Lazy = copyMetadataValue(pool.Lazy)
	}
	target.InterfaceDNS = slices.Clone(target.InterfaceDNS)
	target.Graph.Members = slices.Clone(target.Graph.Members)
	target.Graph.Fallback = slices.Clone(target.Graph.Fallback)
	target.Graph.UDP443 = copyMetadataValue(target.Graph.UDP443)
	target.Graph.Requirements = copyMetadataValue(target.Graph.Requirements)
	if requirements := target.Graph.Requirements; requirements != nil {
		requirements.TCP = slices.Clone(requirements.TCP)
		requirements.UDP = slices.Clone(requirements.UDP)
		requirements.UDP443 = slices.Clone(requirements.UDP443)
	}
	return target
}

func copyMetadataValue[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

type retainedGraphRecord struct {
	metadata   []byte
	stable     subscriptioncatalog.Key
	digest     string
	payloadLen int64
}

func copyRetainedGraphRecords(ctx context.Context, root string, limits Limits, previous *Snapshot, removed map[string]bool) (subscriptioncatalog.Ref, error) {
	var empty subscriptioncatalog.Ref
	expected := make(map[string]retainedGraphRecord, len(previous.targets)+len(previous.bases)-len(removed))
	save := func(id string, privateSize int64, m metadata, stableKind, source, revision, payloadDigest string) error {
		meta, err := json.Marshal(m)
		if err != nil {
			return err
		}
		expected[id] = retainedGraphRecord{metadata: meta, stable: identity(source, stableKind, revision), digest: payloadDigest, payloadLen: privateSize}
		return nil
	}
	for id, base := range previous.bases {
		if err := save("base:"+id, base.Bytes, metadata{Schema: Schema, Kind: "base", Base: &base}, "base", base.Source, base.Revision, base.Revision); err != nil {
			return empty, err
		}
	}
	bodyDigest := digest([]byte(targetRecordBody))
	for id, target := range previous.targets {
		if removed[id] {
			continue
		}
		kind := "target"
		if target.Graph.Kind == connectiongraph.Pool {
			kind += ":" + id
		}
		if err := save("target:"+id, int64(len(targetRecordBody)), metadata{Schema: Schema, Kind: "target", Target: &target},
			kind, target.Source, target.Graph.Revision, bodyDigest); err != nil {
			return empty, err
		}
	}
	bounds := make(map[string]int64, len(expected))
	for id, record := range expected {
		bounds[id] = int64(len(record.metadata)) + record.payloadLen + 1024
	}
	builder, err := subscriptioncatalog.NewBuilder(root, limits.Storage)
	if err != nil {
		return empty, err
	}
	defer builder.Abort()
	err = previous.reader.WalkBoundedIDs(ctx, bounds, func(record subscriptioncatalog.Record) error {
		want := expected[record.ID]
		if !bytes.Equal(record.Metadata, want.metadata) || int64(len(record.Node)) != want.payloadLen ||
			digest(record.Node) != want.digest || record.Stable != want.stable ||
			record.Endpoint != (subscriptioncatalog.Key{}) || record.Logical != (subscriptioncatalog.Key{}) || string(record.Secrets) != "null" {
			return ErrIntegrity
		}
		return builder.Append(ctx, record)
	})
	if err != nil {
		return empty, err
	}
	return builder.Seal(ctx)
}
