package connectioncatalog

import (
	"context"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

const DerivedPolicyPoolPrefix = "route-pool:policy:"
const DerivedEmptyPoolMember = "route-pool:empty"

func canRetainRetiredTarget(target Target) bool {
	if target.Source != LocalSource || target.Base != "" {
		return false
	}
	if target.Graph.ID == DerivedEmptyPoolMember {
		return target.Graph.Kind == connectiongraph.Block
	}
	return strings.HasPrefix(target.Graph.ID, DerivedPolicyPoolPrefix) &&
		len(target.Graph.ID) > len(DerivedPolicyPoolPrefix) &&
		target.Graph.Kind == connectiongraph.Pool && target.Pool != nil && target.Pool.Dialect == "xroute"
}

// ReuseDerived proves an exact derived subset and gives the candidate its own
// lease on the same fully admitted catalog. The caller must clear all retired
// choices and exclude their aliases from route roots and probe scheduling.
func (store Store) ReuseDerived(ctx context.Context, previous *Snapshot, sources, removable map[string]bool) (*Snapshot, map[string]bool, error) {
	if previous == nil || previous.Root() != store.Root || store.DerivedTargets == nil || len(removable) == 0 {
		return nil, nil, ErrDerivedRetirementNotApplicable
	}
	previous.mu.RLock()
	defer previous.mu.RUnlock()
	if previous.reader == nil {
		return nil, nil, ErrClosed
	}
	removed, err := store.derivedRetirements(ctx, previous, sources, removable)
	if err != nil {
		return nil, nil, err
	}
	for alias := range removed {
		if !canRetainRetiredTarget(previous.targets[alias]) {
			return nil, nil, ErrDerivedRetirementNotApplicable
		}
	}
	previous.leases.Add(1)
	return &Snapshot{reader: previous.reader, leases: previous.leases, root: previous.root, ref: previous.ref,
		bases: previous.bases, targets: previous.targets, graph: previous.graph, limits: previous.limits}, removed, nil
}
