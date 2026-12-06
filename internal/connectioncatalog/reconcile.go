package connectioncatalog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

// Bindings belongs in the authoritative settings/catalog generation manifest.
// Keys are persistent logical IDs used by user rules; values are references
// within exactly that manifest's immutable connection catalog. Physical record
// IDs are not assumed stable when a provider renames or reorders profiles.
type Bindings map[string]string

type Delta struct {
	Added           []string
	Changed         []string
	MetadataChanged []string
	Removed         []string
}

type metadataView struct {
	targets map[string]Target
	bases   map[string]baseMetadata
	graph   *connectiongraph.Validated
}

func (s *Snapshot) metadataView() (metadataView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return metadataView{}, ErrClosed
	}
	// These maps and the validated graph are immutable. Close only releases
	// the disk reader; it never mutates metadata borrowed by this operation.
	return metadataView{s.targets, s.bases, s.graph}, nil
}

func key(parts ...string) string {
	b, _ := json.Marshal(parts)
	return digest(b)
}

func endpointKeys(v metadataView) map[string]string {
	result := map[string]string{}
	for _, id := range v.graph.Order() {
		t := v.targets[id]
		parts := []string{string(t.Graph.Kind)}
		valid := true
		if t.Base != "" {
			endpoint := v.bases[t.Base].Transport.Endpoint
			if endpoint == "" {
				valid = false
			}
			parts = append(parts, endpoint)
		}
		if t.Interface != "" {
			parts = append(parts, t.Interface)
		}
		if t.Pool != nil {
			parts = append(parts, t.Pool.Mode)
		}
		for role, refs := range [][]string{{t.Graph.Transit}, t.Graph.Members, t.Graph.Fallback} {
			parts = append(parts, string(rune('0'+role)))
			for _, ref := range refs {
				if ref != "" {
					if result[ref] == "" {
						valid = false
					}
					parts = append(parts, result[ref])
				}
			}
		}
		if valid {
			result[id] = key(parts...)
		}
	}
	return result
}

func reconcileKeys(v metadataView) [3]map[string]string {
	result := [3]map[string]string{{}, {}, {}}
	endpoints := endpointKeys(v)
	for id, t := range v.targets {
		if t.Source == LocalSource {
			continue
		}
		prefix := []string{t.Source, string(t.Graph.Kind)}
		fp, _ := v.graph.Fingerprint(id)
		result[0][id] = key(append(prefix, fp)...)
		if endpoint := endpoints[id]; endpoint != "" {
			result[1][id] = key(append(prefix, endpoint)...)
		}
		if t.LogicalIdentity != "" {
			result[2][id] = key(append(prefix, t.LogicalIdentity)...)
		}
	}
	return result
}

func uniqueKeys(keys map[string]string) map[string]string {
	result := map[string]string{}
	for id, k := range keys {
		if k == "" {
			continue
		}
		if _, seen := result[k]; seen {
			result[k] = ""
		} else {
			result[k] = id
		}
	}
	return result
}

// Reconcile matches admitted source identities first, then exact and unique
// endpoint paths. Every match stays within the source and target kind.
// Provider order and already-consumed duplicates cannot disambiguate a match.
// No private definitions are read and no catalog pointer/settings are changed.
func Reconcile(ctx context.Context, previous, next *Snapshot, old Bindings) (Bindings, Delta, error) {
	var delta Delta
	if next == nil {
		return nil, delta, ErrInvalid
	}
	nv, err := next.metadataView()
	if err != nil {
		return nil, delta, err
	}
	ov := metadataView{targets: map[string]Target{}, bases: map[string]baseMetadata{}}
	if previous != nil {
		ov, err = previous.metadataView()
		if err != nil {
			return nil, delta, err
		}
	} else if len(old) != 0 {
		return nil, delta, ErrInvalid
	}
	if len(old) != len(ov.targets) {
		return nil, delta, ErrInvalid
	}
	oldLogical := map[string]string{}
	reserved := map[string]bool{}
	for logical, physical := range old {
		if !validID(logical) {
			return nil, delta, ErrInvalid
		}
		if _, exists := ov.targets[physical]; !exists || oldLogical[physical] != "" {
			return nil, delta, ErrInvalid
		}
		oldLogical[physical] = logical
		reserved[logical] = true
	}
	matched, used, err := matchTargets(ctx, ov, nv)
	if err != nil {
		return nil, delta, err
	}
	bindings := Bindings{}
	ids := nv.graph.Order()
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, Delta{}, err
		}
		logical := ""
		if before := matched[id]; before != "" {
			logical = oldLogical[before]
			a, _ := ov.graph.Fingerprint(before)
			b, _ := nv.graph.Fingerprint(id)
			if a != b {
				delta.Changed = append(delta.Changed, logical)
			} else if ov.targets[before].LogicalIdentity != nv.targets[id].LogicalIdentity ||
				ov.targets[before].Label != nv.targets[id].Label || !sameNodeClassification(ov.targets[before].Node, nv.targets[id].Node) {
				delta.MetadataChanged = append(delta.MetadataChanged, logical)
			}
		} else {
			for logical == "" || reserved[logical] {
				var nonce [16]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					return nil, Delta{}, ErrInvalid
				}
				logical = "target-" + hex.EncodeToString(nonce[:])
			}
			reserved[logical] = true
			delta.Added = append(delta.Added, logical)
		}
		bindings[logical] = id
	}
	for physical, logical := range oldLogical {
		if !used[physical] {
			delta.Removed = append(delta.Removed, logical)
		}
	}
	for _, values := range [][]string{delta.Added, delta.Changed, delta.MetadataChanged, delta.Removed} {
		sort.Strings(values)
	}
	return bindings, delta, nil
}

func sameNodeClassification(a, b *NodeClassification) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func matchTargets(ctx context.Context, ov, nv metadataView) (map[string]string, map[string]bool, error) {
	newKeys := reconcileKeys(nv)
	var oldKeys [3]map[string]string
	if ov.graph != nil {
		oldKeys = reconcileKeys(ov)
	}
	matched := map[string]string{}
	used := map[string]bool{}
	for id, next := range nv.targets {
		before, ok := ov.targets[id]
		// Router settings own these IDs. Refreshing a referenced provider
		// changes the path fingerprint without changing the user's pool or
		// cascade identity. Provider aliases have no such trust.
		if ok && next.Source == LocalSource && before.Source == LocalSource && next.Graph.Kind == before.Graph.Kind {
			matched[id] = id
			used[id] = true
		}
	}
	for _, phase := range []int{2, 0, 1} {
		oldUnique, newUnique := uniqueKeys(oldKeys[phase]), uniqueKeys(newKeys[phase])
		for k, id := range newUnique {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			before := oldUnique[k]
			if id == "" || before == "" || matched[id] != "" || used[before] {
				continue
			}
			if phase != 2 && nv.targets[id].LogicalIdentity != "" && ov.targets[before].LogicalIdentity != "" {
				// Two explicitly identified targets cannot substitute for
				// each other merely because they share a runtime endpoint.
				continue
			}
			matched[id] = before
			used[before] = true
		}
		if phase == 0 {
			// Older imports could publish the same standalone bridge twice
			// under one location. Keep that selection when it becomes unique.
			for id, before := range collapsedIdenticalNodes(ov, nv, oldKeys[0], oldUnique, newUnique) {
				if matched[id] == "" {
					matched[id], used[before] = before, true
				}
			}
		}
	}
	return matched, used, nil
}

func collapsedIdenticalNodes(ov, nv metadataView, previousKeys, oldUnique, newUnique map[string]string) map[string]string {
	type previousNodes struct {
		id, location, label string
		count               int
		ambiguous           bool
	}
	var groups map[string]previousNodes
	for id, fingerprint := range previousKeys {
		if fingerprint == "" || oldUnique[fingerprint] != "" || newUnique[fingerprint] == "" {
			continue
		}
		target := ov.targets[id]
		if groups == nil {
			groups = make(map[string]previousNodes)
		}
		group := groups[fingerprint]
		if target.Node == nil || target.Graph.Transit != "" || target.Node.SelectionIdentity == "" || target.LogicalIdentity != "" {
			group.ambiguous = true
		} else if group.count == 0 {
			group.location, group.label = target.Node.SelectionIdentity, target.Label
		} else if target.Node.SelectionIdentity != group.location || target.Label != group.label {
			group.ambiguous = true
		}
		if group.id == "" || id < group.id {
			group.id = id
		}
		group.count++
		groups[fingerprint] = group
	}
	var result map[string]string
	for fingerprint, group := range groups {
		id := newUnique[fingerprint]
		target := nv.targets[id]
		if id != "" && group.count > 1 && !group.ambiguous && target.Node != nil && target.Label == group.label && target.LogicalIdentity == "" {
			if result == nil {
				result = make(map[string]string)
			}
			result[id] = group.id
		}
	}
	return result
}
