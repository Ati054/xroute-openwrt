package connectiongraph

import (
	"strings"
	"testing"
)

func TestMixedTransitPoolDoesNotSelectTCPOnlyMemberForUDPOuter(t *testing.T) {
	revision := strings.Repeat("1", 64)
	g := Graph{Targets: []Target{
		{ID: "http", Kind: Node, Revision: revision, TCP: true},
		{ID: "vless", Kind: Node, Revision: revision, TCP: true, UDP: true},
		{ID: "wan", Kind: WAN, Revision: revision, TCP: true, UDP: true},
		{ID: "pool", Kind: Pool, Revision: revision, Members: []string{"http", "vless"}},
		{ID: "wg", Kind: Node, Revision: revision, TCP: true, UDP: true, OuterUDP: true, Transit: "pool", Fallback: []string{"wan"}},
	}}
	v, err := g.Validate()
	if err != nil {
		t.Fatal(err)
	}
	udp, err := v.EligibleMembers("pool", "udp", nil)
	if err != nil || len(udp) != 1 || udp[0].ID != "vless" {
		t.Fatal("UDP selected TCP-only parent", udp, err)
	}
	tcp, err := v.EligibleMembers("pool", "tcp", nil)
	if err != nil || len(tcp) != 2 {
		t.Fatal("TCP unnecessarily lost compatible member", tcp, err)
	}
	leaf, err := v.EligibleMembers("wg", "tcp", func(target Target, network string) bool { return target.ID != "vless" || network != "udp" })
	if err != nil || len(leaf) != 0 {
		t.Fatal("TCP inside WG ignored its UDP outer dependency or silently used WAN", leaf, err)
	}
	wan, err := v.EligibleMembers("wan", "tcp", nil)
	if err != nil || len(wan) != 1 {
		t.Fatal("explicit WAN target lost availability", wan, err)
	}
}

func TestGraphUDP443RestrictionSurvivesDeclaredAndNestedPools(t *testing.T) {
	for _, nested := range []bool{false, true} {
		for _, mixed := range []bool{false, true} {
			revision := strings.Repeat("1", 64)
			members := []string{"vision"}
			if mixed {
				members = append(members, "plain")
			}
			targets := []Target{
				{ID: "vision", Kind: Node, Revision: revision, TCP: true, UDP: true, DenyUDP443: true},
				{ID: "plain", Kind: Node, Revision: revision, TCP: true, UDP: true},
				{ID: "pool", Kind: Pool, Revision: revision, UDP: true, Members: members},
			}
			parent := "pool"
			if nested {
				targets = append(targets, Target{ID: "nested", Kind: Pool, Revision: revision, UDP: true, Members: []string{"pool"}})
				parent = "nested"
			}
			targets = append(targets, Target{ID: "quic", Kind: Node, Revision: revision, TCP: true, UDP: true, OuterUDP: true, OuterPort: 443, Transit: parent})
			validated, err := (Graph{Targets: targets}).Validate()
			if (err == nil) != mixed {
				t.Fatal("pool erased members' UDP/443 restriction", nested, mixed, err)
			}
			if err == nil {
				eligible, err := validated.EligibleFor("pool", "udp", 443, nil)
				if err != nil || len(eligible) != 1 || eligible[0].ID != "plain" {
					t.Fatal("mixed pool chose Vision for UDP/443", eligible, err)
				}
			}
		}
	}
}
