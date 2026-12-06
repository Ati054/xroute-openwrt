package connectioncatalog

import (
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

type PoolSelection struct {
	ID      string
	Members []string
	Options PoolOptions
	Local   bool
}

// Pools returns pool definitions with logical IDs in dependency order so
// an available transit can be confirmed before its consumers are tested.
func (s *Snapshot) Pools(bindings Bindings) ([]PoolSelection, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return nil, ErrClosed
	}
	byAlias := make(map[string]string, len(bindings))
	for logical, physical := range bindings {
		if _, ok := s.targets[physical]; !ok || !validID(logical) || byAlias[physical] != "" {
			return nil, ErrInvalid
		}
		byAlias[physical] = logical
	}
	if len(byAlias) != len(s.targets) {
		return nil, ErrInvalid
	}
	var pools []PoolSelection
	for _, id := range s.graph.Order() {
		pool := s.targets[id]
		if pool.Graph.Kind != connectiongraph.Pool {
			continue
		}
		members := slices.Clone(pool.Graph.Members)
		for i, member := range members {
			members[i] = byAlias[member]
		}
		options := *pool.Pool
		options.IntervalMS = copyPoolValue(options.IntervalMS)
		options.ToleranceMS = copyPoolValue(options.ToleranceMS)
		options.IdleTimeoutMS = copyPoolValue(options.IdleTimeoutMS)
		options.TimeoutMS = copyPoolValue(options.TimeoutMS)
		options.MaxFailures = copyPoolValue(options.MaxFailures)
		options.Lazy = copyPoolValue(options.Lazy)
		options.Preferred = byAlias[options.Preferred]
		pools = append(pools, PoolSelection{ID: byAlias[id], Members: members, Options: options, Local: pool.Source == LocalSource})
	}
	return pools, nil
}

func copyPoolValue[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
