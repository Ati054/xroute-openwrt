package connectioncatalog

import (
	"cmp"
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

// SelectionNodes projects the existing location and protocol filter input from
// graph metadata without reading any private outbound or endpoint. The source
// order is the router's configured order, followed by the provider's order.
func (s *Snapshot) SelectionNodes(bindings Bindings, sources []string) ([]catalog.Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return nil, ErrClosed
	}
	order := make(map[string]int, len(sources))
	for i, id := range sources {
		if _, duplicate := order[id]; duplicate || id == "" {
			return nil, ErrInvalid
		}
		order[id] = i
	}
	type choice struct {
		node     catalog.Node
		source   int
		position int
	}
	rows := make([]choice, 0, len(bindings))
	for logical, id := range bindings {
		target, ok := s.targets[id]
		if !ok || !validID(logical) {
			return nil, ErrInvalid
		}
		source, configured := order[target.Source]
		if target.Node == nil || !configured {
			continue
		}
		meta := target.Node
		location := meta.SelectionIdentity
		if location == "" {
			location = digest([]byte(logical))[:24]
		}
		rows = append(rows, choice{source: source, position: meta.Position, node: catalog.Node{
			ID: logical, SelectionIdentity: location, ProviderID: target.Source, Label: target.Label,
			Protocol: meta.Protocol, Transport: meta.Transport, Country: meta.Country, City: meta.City,
			HasTransit: target.Graph.Transit != "", CascadeExitChecked: true, CascadeExitUnsupported: s.bases[target.Base].Transport.UnresolvedDetour,
		}})
	}
	slices.SortFunc(rows, func(a, b choice) int {
		if a.source != b.source {
			return cmp.Compare(a.source, b.source)
		}
		if a.position != b.position {
			return cmp.Compare(a.position, b.position)
		}
		return cmp.Compare(a.node.ID, b.node.ID)
	})
	result := make([]catalog.Node, 0, len(rows))
	for _, row := range rows {
		result = append(result, row.node)
	}
	return result, nil
}

// Labels returns display metadata keyed by the catalog target ID.
func (s *Snapshot) Labels() map[string]string {
	labels := make(map[string]string, len(s.targets))
	for id, target := range s.targets {
		if target.Label != "" {
			labels[id] = target.Label
		}
	}
	return labels
}

// TargetCount counts logical graph records, excluding private base records.
func (s *Snapshot) TargetCount() int { return len(s.targets) }

// ResolveBindings checks persisted logical rule references and pool selections
// against this exact immutable catalog. It never guesses by name, promotes a
// surviving child, or substitutes WAN for a deleted target. The result contains
// detached graph values and concrete catalog pool IDs, with no credentials.
func (s *Snapshot) ResolveBindings(bindings Bindings, choices map[string]string) (map[string]connectiongraph.Target, map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return nil, nil, ErrClosed
	}
	targets := make(map[string]connectiongraph.Target, len(bindings))
	for logical, id := range bindings {
		if !validID(logical) {
			return nil, nil, ErrInvalid
		}
		target, ok := s.graph.Target(id)
		if !ok {
			return nil, nil, ErrInvalid
		}
		targets[logical] = target
	}
	resolved := make(map[string]string, len(choices))
	var standby []connectiongraph.Target
	for logical, member := range choices {
		pool, ok := targets[logical]
		if !ok || pool.Kind != connectiongraph.Pool {
			return nil, nil, ErrInvalid
		}
		if s.targets[pool.ID].Pool.Mode == StandbyPoolMode {
			if member != "" {
				return nil, nil, ErrInvalid
			}
			standby = append(standby, pool)
		}
		selected := ""
		if member != "" {
			target, ok := targets[member]
			if !ok {
				return nil, nil, ErrInvalid
			}
			selected = target.ID
			known := false
			for _, id := range pool.Members {
				known = known || selected == id
			}
			if !known {
				return nil, nil, ErrInvalid
			}
		}
		if previous, exists := resolved[pool.ID]; exists && previous != selected {
			return nil, nil, ErrInvalid
		}
		resolved[pool.ID] = selected
	}
	// A missing selection is distinct from an explicitly unavailable pool.
	// Capturing every pool prevents later callers borrowing mutable defaults.
	for id, target := range s.targets {
		if target.Graph.Kind == connectiongraph.Pool {
			if _, exists := resolved[id]; !exists {
				return nil, nil, ErrInvalid
			}
		}
	}
	if len(standby) > 0 {
		// The children are probed independently. Their published selections
		// determine the exit for all flows, including DNS, in the same epoch.
		evaluation, err := s.graph.Evaluate(0, nil, resolved)
		if err != nil {
			return nil, nil, err
		}
		for _, pool := range standby {
			for _, child := range pool.Members {
				paths, err := evaluation.EligibleFor(child, "tcp", 0)
				if err != nil {
					return nil, nil, err
				}
				if len(paths) != 0 {
					resolved[pool.ID] = child
					break
				}
			}
		}
	}
	return targets, resolved, nil
}

// RebasePoolChoices preserves only a previous logical member still belonging
// to that pool. A newly added pool or one that lost its selected member stays
// unselected until its own controller authorizes an exit.
func (s *Snapshot) RebasePoolChoices(bindings Bindings, previous map[string]string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return nil, ErrClosed
	}
	result := make(map[string]string)
	for logical, id := range bindings {
		target, ok := s.targets[id]
		if !ok || !validID(logical) {
			return nil, ErrInvalid
		}
		if target.Graph.Kind != connectiongraph.Pool {
			continue
		}
		member := previous[logical]
		if target.Pool.Mode == StandbyPoolMode || member == "" || !slices.Contains(target.Graph.Members, bindings[member]) {
			member = ""
		}
		result[logical] = member
	}
	return result, nil
}

// InitialPoolChoices honors an imported selector's configured default or
// first member on first use. Automatic pools stay unselected until a probe
// authorizes a member. Existing and explicitly empty choices take precedence.
func (s *Snapshot) InitialPoolChoices(bindings Bindings, explicit map[string]string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return nil, ErrClosed
	}
	logicalIDs := make(map[string]string, len(bindings))
	for logical, physical := range bindings {
		if _, ok := s.targets[physical]; !ok || !validID(logical) || logicalIDs[physical] != "" {
			return nil, ErrInvalid
		}
		logicalIDs[physical] = logical
	}
	choices := make(map[string]string, len(explicit))
	for logical, physical := range bindings {
		pool := s.targets[physical]
		if pool.Graph.Kind != connectiongraph.Pool {
			continue
		}
		member, specified := explicit[logical]
		if !specified && pool.Pool.Mode == "select" {
			preferred := pool.Pool.Preferred
			if preferred == "" {
				preferred = pool.Graph.Members[0]
			}
			member = logicalIDs[preferred]
			if member == "" {
				return nil, ErrInvalid
			}
		}
		if member != "" && !slices.Contains(pool.Graph.Members, bindings[member]) {
			return nil, ErrInvalid
		}
		if member != "" && pool.Pool.Mode == StandbyPoolMode {
			return nil, ErrInvalid
		}
		choices[logical] = member
	}
	for logical := range explicit {
		if _, ok := choices[logical]; !ok {
			return nil, ErrInvalid
		}
	}
	return choices, nil
}
