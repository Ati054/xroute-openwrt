package connectiongraph

// Transport describes a base definition after the actual core compiler has
// accepted it. Target restrictions may narrow inner TCP/UDP support, but may
// not claim a different outer network/port or remove a UDP/443 restriction.
type Transport struct {
	// Endpoint excludes credentials and display labels. It is an optional
	// opaque digest used only for unambiguous logical-ID reconciliation.
	Endpoint         string            `json:"endpoint,omitempty"`
	Requirements     *FlowRequirements `json:"requirements,omitempty"`
	UnresolvedDetour bool              `json:"unresolved_detour,omitempty"`
	TCP              bool              `json:"tcp"`
	UDP              bool              `json:"udp"`
	OuterUDP         bool              `json:"outer_udp"`
	OuterTCP         bool              `json:"outer_tcp,omitempty"`
	OuterPort        uint16            `json:"outer_port"`
	DenyUDP443       bool              `json:"deny_udp443,omitempty"`
}

func (c Transport) Allows(t Target) bool {
	return (!t.TCP || c.TCP) && (!t.UDP || c.UDP) &&
		(t.UDP443 == nil || !*t.UDP443 || c.UDP && !c.DenyUDP443) &&
		t.OuterUDP == c.OuterUDP && t.OuterTCP == c.OuterTCP && t.OuterPort == c.OuterPort &&
		(!t.UDP || !c.DenyUDP443 || t.DenyUDP443) &&
		sameRequirements(t.Requirements, c.Requirements) && (!c.UnresolvedDetour || t.Transit == "")
}
