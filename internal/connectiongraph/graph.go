// Package connectiongraph validates the shared dependency model before any
// routing, DNS or core mutation. Definitions and credentials stay with their
// source; this graph holds stable references and runtime fingerprints only.
package connectiongraph

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

type Kind string

const (
	Node      Kind = "node"
	Pool      Kind = "pool"
	Interface Kind = "interface"
	WAN       Kind = "wan"
	Block     Kind = "block"
)

type Target struct {
	ID   string `json:"id"`
	Kind Kind   `json:"kind"`
	// Revision includes actual connection parameters, credentials and device
	// generation, but not display names. A revision is a SHA256, never a secret.
	Revision string   `json:"revision"`
	Transit  string   `json:"transit,omitempty"`
	Members  []string `json:"members,omitempty"`
	Fallback []string `json:"fallback,omitempty"`
	// Capabilities describe accepted inner traffic, not the outer transport.
	TCP bool `json:"tcp"`
	UDP bool `json:"udp"`
	// UDP describes non-443 flows. Nil UDP443 follows UDP/DenyUDP443;
	// validated paths expose an explicit value, including UDP443-only paths.
	UDP443 *bool `json:"udp443,omitempty"`
	// OuterUDP is required by WireGuard, Hysteria2 and MASQUE H3; MASQUE H2
	// carries inner UDP in a TCP tunnel and therefore does not set it.
	OuterUDP bool `json:"outer_udp,omitempty"`
	// OuterTCP together with OuterUDP requires both networks (for example
	// separate XHTTP upload/download legs). Otherwise OuterUDP selects one.
	OuterTCP  bool   `json:"outer_tcp,omitempty"`
	OuterPort uint16 `json:"outer_port,omitempty"`
	// Some transports accept UDP except destination port 443, notably ordinary
	// VLESS Vision and an explicitly rejecting XUDP policy. Keep that restriction.
	DenyUDP443 bool `json:"deny_udp443,omitempty"`
	// DisableUDP applies to a pool as a whole, including UDP-capable members.
	DisableUDP   bool              `json:"disable_udp,omitempty"`
	Requirements *FlowRequirements `json:"requirements,omitempty"`
}

type Graph struct {
	Targets []Target `json:"targets"`
}

type Validated struct {
	byID         map[string]Target
	order        []string
	fingerprints map[string]string
}

// ValidationError intentionally contains only a code and numeric positions.
// Provider-controlled names, URLs and credentials never enter daemon errors.
type ValidationError struct {
	Code   string
	Target int
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("connection graph: %s (entry %d)", e.Code, e.Target+1)
}

func validID(id string) bool {
	if id == "" || len(id) > 160 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':' || c == '.') {
			return false
		}
	}
	return true
}

func validRevision(revision string) bool {
	decoded, err := hex.DecodeString(revision)
	return err == nil && len(decoded) == sha256.Size && revision == strings.ToLower(revision)
}

func dependencies(t Target) []string {
	refs := make([]string, 0, len(t.Members)+len(t.Fallback)+1)
	if t.Transit != "" {
		refs = append(refs, t.Transit)
	}
	refs = append(refs, t.Members...)
	return append(refs, t.Fallback...)
}

func (g Graph) Validate() (*Validated, error) {
	v := &Validated{byID: make(map[string]Target, len(g.Targets)), fingerprints: make(map[string]string, len(g.Targets))}
	indexes := make(map[string]int, len(g.Targets))
	for i, target := range g.Targets {
		fail := func(code string) (*Validated, error) { return nil, &ValidationError{code, i} }
		if !validID(target.ID) {
			return fail("invalid-id")
		}
		if _, exists := v.byID[target.ID]; exists {
			return fail("duplicate-id")
		}
		if !validRevision(target.Revision) {
			return fail("invalid-revision")
		}
		if target.DisableUDP && target.Kind != Pool {
			return fail("invalid-pool-capability")
		}
		if target.Requirements != nil {
			if target.Kind != Node {
				return fail("invalid-flow-requirements")
			}
			var valid bool
			target.Requirements, valid = canonicalRequirements(target.Requirements)
			allow443 := target.UDP && !target.DenyUDP443
			if target.UDP443 != nil {
				allow443 = *target.UDP443
			}
			if !valid || target.TCP && len(target.Requirements.TCP) == 0 || target.UDP && len(target.Requirements.UDP) == 0 || allow443 && (target.Requirements.UDP443 == nil && len(target.Requirements.UDP) == 0 || target.Requirements.UDP443 != nil && len(target.Requirements.UDP443) == 0) {
				return fail("invalid-flow-requirements")
			}
			normalizeLegacySummary(&target)
		}
		switch target.Kind {
		case Node:
			if len(target.Members) > 0 || !target.TCP && !target.UDP && (target.UDP443 == nil || !*target.UDP443) {
				return fail("invalid-node")
			}
		case Pool:
			if target.Transit != "" || len(target.Members) == 0 || target.OuterUDP || target.OuterTCP || target.OuterPort != 0 {
				return fail("invalid-pool")
			}
		case Interface, WAN:
			if len(target.Members) > 0 || target.Transit != "" || target.OuterUDP || target.OuterTCP || target.OuterPort != 0 || !target.TCP && !target.UDP && (target.UDP443 == nil || !*target.UDP443) {
				return fail("invalid-network-exit")
			}
		case Block:
			if target.Transit != "" || len(target.Members) > 0 || len(target.Fallback) > 0 || target.TCP || target.UDP || target.UDP443 != nil || target.OuterUDP || target.OuterTCP || target.OuterPort != 0 || target.DenyUDP443 {
				return fail("invalid-block")
			}
		default:
			return fail("unknown-kind")
		}
		for _, ref := range dependencies(target) {
			if !validID(ref) {
				return fail("invalid-reference")
			}
		}
		for _, refs := range [][]string{target.Members, target.Fallback} {
			seen := make(map[string]bool)
			for _, ref := range refs {
				if seen[ref] {
					return fail("duplicate-reference")
				}
				seen[ref] = true
			}
		}
		// Own immutable slices: later edits of a draft must not mutate a
		// validated snapshot while DNS and health readers still use it.
		target.Members = append([]string(nil), target.Members...)
		target.Fallback = append([]string(nil), target.Fallback...)
		if target.UDP443 != nil {
			copy := *target.UDP443
			target.UDP443 = &copy
		}
		v.byID[target.ID], indexes[target.ID] = target, i
	}
	// Kahn's algorithm avoids recursion limits on untrusted provider graphs.
	remaining := make(map[string]int, len(v.byID))
	dependents := make(map[string][]string)
	for _, target := range g.Targets {
		for _, ref := range dependencies(target) {
			dependency, exists := v.byID[ref]
			if !exists {
				return nil, &ValidationError{"missing-reference", indexes[target.ID]}
			}
			if target.Transit == ref && dependency.Kind == Block {
				return nil, &ValidationError{"blocked-transit", indexes[target.ID]}
			}
			remaining[target.ID]++
			dependents[ref] = append(dependents[ref], target.ID)
		}
	}
	ready := make([]string, 0)
	for id := range v.byID {
		if remaining[id] == 0 {
			ready = append(ready, id)
		}
	}
	sort.Strings(ready)
	for pos := 0; pos < len(ready); pos++ {
		id := ready[pos]
		v.order = append(v.order, id)
		for _, dependent := range dependents[id] {
			remaining[dependent]--
			if remaining[dependent] == 0 {
				ready = append(ready, dependent)
			}
		}
	}
	if len(v.order) != len(v.byID) {
		return nil, &ValidationError{"dependency-cycle", 0}
	}
	states := v.transportStates(nil, nil, false)
	for _, id := range v.order {
		target := v.byID[id]
		tcp, udp, udp443 := states[id].supports(capTCP), states[id].supports(capUDP), states[id].supports(capUDP443)
		if target.Kind == Pool {
			if target.TCP && !tcp || target.UDP && !udp {
				return nil, &ValidationError{"member-capability-mismatch", indexes[id]}
			}
		}
		if target.Transit != "" && !tcp && !udp && !udp443 {
			return nil, &ValidationError{"transit-capability-mismatch", indexes[id]}
		}
		if target.Transit != "" && target.Requirements == nil && (target.TCP && !tcp || target.UDP && !udp) {
			return nil, &ValidationError{"transit-capability-mismatch", indexes[id]}
		}
		target.TCP, target.UDP = tcp, udp
		target.DenyUDP443 = udp && !udp443
		if target.Kind != Block {
			copy := udp443
			target.UDP443 = &copy
		}
		v.byID[id] = target
		// IDs resolve edges in this snapshot; they are not transport settings.
		// Provider labels can rename every alias while leaving the same path.
		// Hash edge roles/order and parent semantics, never those alias strings.
		members, fallback := make([]string, 0, len(target.Members)), make([]string, 0, len(target.Fallback))
		for _, ref := range target.Members {
			members = append(members, v.fingerprints[ref])
		}
		for _, ref := range target.Fallback {
			fallback = append(fallback, v.fingerprints[ref])
		}
		transit := ""
		if target.Transit != "" {
			transit = v.fingerprints[target.Transit]
		}
		body, err := json.Marshal(struct {
			Kind                         Kind
			Revision                     string
			TCP, UDP, OuterUDP, OuterTCP bool
			OuterPort                    uint16
			DenyUDP443                   bool
			DisableUDP                   bool
			Transit                      string
			Members, Fallback            []string
			Requirements                 *FlowRequirements
			UDP443                       *bool
		}{target.Kind, target.Revision, target.TCP, target.UDP, target.OuterUDP, target.OuterTCP, target.OuterPort, target.DenyUDP443, target.DisableUDP, transit, members, fallback, target.Requirements, target.UDP443})
		if err != nil {
			return nil, errors.New("connection graph: invalid canonical data")
		}
		sum := sha256.Sum256(body)
		v.fingerprints[id] = hex.EncodeToString(sum[:])
	}
	return v, nil
}

// Fingerprint covers transitive connection and fallback changes. It can be
// used to invalidate dependent measurements and DNS contexts together.
func (v *Validated) Fingerprint(id string) (string, bool) {
	stamp, ok := v.fingerprints[id]
	return stamp, ok
}

// Order returns dependencies before consumers for installation and rollback.
func (v *Validated) Order() []string { return append([]string(nil), v.order...) }

func (v *Validated) Target(id string) (Target, bool) {
	t, ok := v.byID[id]
	t.Members = append([]string(nil), t.Members...)
	t.Fallback = append([]string(nil), t.Fallback...)
	t.Requirements, _ = canonicalRequirements(t.Requirements)
	if t.UDP443 != nil {
		copy := *t.UDP443
		t.UDP443 = &copy
	}
	return t, ok
}
