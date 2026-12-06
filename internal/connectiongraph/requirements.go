package connectiongraph

import (
	"encoding/json"
	"slices"
	"sort"
)

// Requirement is an outer dial made by one concrete path. UDP port zero is
// dynamic (for example a SOCKS relay reply), and therefore may include 443.
type Requirement struct {
	Network string `json:"network"`
	Port    uint16 `json:"port"`
}

type FlowRequirements struct {
	TCP    []Requirement `json:"tcp"`
	UDP    []Requirement `json:"udp"`
	UDP443 []Requirement `json:"udp443,omitempty"`
}

func canonicalRequirements(value *FlowRequirements) (*FlowRequirements, bool) {
	if value == nil {
		return nil, true
	}
	copy := &FlowRequirements{}
	for i, original := range [][]Requirement{value.TCP, value.UDP, value.UDP443} {
		if original == nil {
			continue
		}
		refs := append([]Requirement{}, original...)
		for _, r := range refs {
			if r.Network != "tcp" && r.Network != "udp" {
				return nil, false
			}
		}
		sort.Slice(refs, func(a, b int) bool {
			if refs[a].Network != refs[b].Network {
				return refs[a].Network < refs[b].Network
			}
			return refs[a].Port < refs[b].Port
		})
		refs = slices.Compact(refs)
		switch i {
		case 0:
			copy.TCP = refs
		case 1:
			copy.UDP = refs
		case 2:
			copy.UDP443 = refs
		}
	}
	return copy, true
}

// When flow requirements exist, legacy summary fields are derived from its
// TCP-flow legs once. They are never a second source of admission decisions.
func normalizeLegacySummary(t *Target) {
	if t.Requirements == nil {
		return
	}
	var tcp, udp bool
	var port uint16
	for i, r := range t.Requirements.TCP {
		tcp = tcp || r.Network == "tcp"
		udp = udp || r.Network == "udp"
		if i == 0 {
			port = r.Port
		} else if port != r.Port {
			if port == 443 || r.Port == 443 {
				port = 443
			} else {
				port = 0
			}
		}
	}
	t.OuterUDP, t.OuterTCP, t.OuterPort = udp, udp && tcp, port
}

func sameRequirements(a, b *FlowRequirements) bool {
	x, ok := canonicalRequirements(a)
	if !ok {
		return false
	}
	y, ok := canonicalRequirements(b)
	if !ok {
		return false
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return string(xb) == string(yb)
}

const (
	capTCP uint8 = 1 << iota
	capUDP
	capUDP443
)

func requirementMask(t Target, flow uint8) uint8 {
	if t.Requirements == nil {
		if t.OuterUDP {
			mask := capUDP
			if t.OuterPort == 443 {
				mask = capUDP443
			}
			if t.OuterTCP {
				mask |= capTCP
			}
			return mask
		}
		return capTCP
	}
	refs := t.Requirements.TCP
	if flow == capUDP {
		refs = t.Requirements.UDP
	}
	if flow == capUDP443 {
		refs = t.Requirements.UDP443
		if refs == nil {
			refs = t.Requirements.UDP
		}
	}
	var mask uint8
	for _, r := range refs {
		if r.Network == "tcp" {
			mask |= capTCP
		} else {
			switch r.Port {
			case 0:
				mask |= capUDP | capUDP443
			case 443:
				mask |= capUDP443
			default:
				mask |= capUDP
			}
		}
	}
	return mask
}

type capabilityStates uint8 // bit m represents one feasible capability mask m

func (s capabilityStates) supports(mask uint8) bool {
	for m := uint8(1); m < 8; m++ {
		if s&(1<<m) != 0 && m&mask == mask {
			return true
		}
	}
	return false
}

// ThroughStandalone accepts only entries that preserve the exit's flows.
// Both definitions are still validated by the catalog before publication.
func ThroughStandalone(exit, entry Target) (Target, bool) {
	if entry.Kind != Node || entry.Transit != "" || entry.ID == exit.ID || !exit.TCP {
		return Target{}, false
	}
	for _, flow := range []uint8{capTCP, capUDP, capUDP443} {
		if need := requirementMask(exit, flow); maskFor(exit)&flow != 0 && maskFor(entry)&need != need {
			return Target{}, false
		}
	}
	exit.Transit, exit.Fallback = entry.ID, nil
	return exit, true
}

func maskFor(t Target) uint8 {
	var m uint8
	if t.TCP {
		m |= capTCP
	}
	if t.UDP {
		m |= capUDP
		if !t.DenyUDP443 {
			m |= capUDP443
		}
	}
	if t.UDP443 != nil {
		if *t.UDP443 {
			m |= capUDP443
		} else {
			m &= ^capUDP443
		}
	}
	return m
}

// Each state belongs to one concrete path. A pool cannot fabricate a parent
// supporting TCP+UDP by adding TCP-only and UDP-only members together.
func (v *Validated) transportStates(available Availability, selected map[string]string, considerUnselected bool) map[string]capabilityStates {
	states := map[string]capabilityStates{}
	for _, id := range v.order {
		t := v.byID[id]
		if t.Kind == Pool {
			var result capabilityStates
			members := t.Members
			if selected != nil && (selected[id] != "" || !considerUnselected) {
				members = []string{selected[id]}
			}
			for _, member := range members {
				for m := uint8(1); m < 8; m++ {
					if states[member]&(1<<m) == 0 {
						continue
					}
					if t.DisableUDP {
						m2 := m & capTCP
						if m2 != 0 {
							result |= 1 << m2
						}
						continue
					}
					m2 := m
					if t.DenyUDP443 || t.UDP443 != nil && !*t.UDP443 {
						m2 &= ^capUDP443
					}
					if m2 != 0 {
						result |= 1 << m2
					}
				}
			}
			states[id] = result
			continue
		}
		allowed := maskFor(t)
		if available != nil {
			copy, _ := v.Target(id)
			if !available(copy, TCPFlow) {
				allowed &= ^capTCP
			}
			copy, _ = v.Target(id)
			if !available(copy, UDPFlow) {
				allowed &= ^capUDP
			}
			copy, _ = v.Target(id)
			if !available(copy, UDP443Flow) {
				allowed &= ^capUDP443
			}
		}
		if t.Transit == "" {
			if allowed != 0 {
				states[id] = 1 << allowed
			}
			continue
		}
		var result capabilityStates
		for parent := uint8(1); parent < 8; parent++ {
			if states[t.Transit]&(1<<parent) == 0 {
				continue
			}
			var child uint8
			for _, flow := range []uint8{capTCP, capUDP, capUDP443} {
				if allowed&flow != 0 {
					need := requirementMask(t, flow)
					if parent&need == need {
						child |= flow
					}
				}
			}
			if child != 0 {
				result |= 1 << child
			}
		}
		states[id] = result
	}
	return states
}
