package connectiongraph

import (
	"strings"
	"testing"
)

func TestPoolDisableUDPAppliesAtRootAndNestedEdges(t *testing.T) {
	r := strings.Repeat("a", 64)
	g := Graph{Targets: []Target{
		{ID: "node", Kind: Node, Revision: r, TCP: true, UDP: true},
		{ID: "inner", Kind: Pool, Revision: r, DisableUDP: true, Members: []string{"node"}},
		{ID: "outer", Kind: Pool, Revision: r, Members: []string{"inner"}},
	}}
	v, err := g.Validate()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"inner", "outer"} {
		target, _ := v.Target(id)
		if target.UDP {
			t.Fatal("disabled UDP inferred as enabled")
		}
		for _, port := range []uint16{53, 443} {
			members, err := v.EligibleFor(id, "udp", port, nil)
			if err != nil || len(members) != 0 {
				t.Fatal("disabled pool admitted UDP", id, port, members, err)
			}
		}
		members, err := v.EligibleFor(id, "tcp", 443, nil)
		if err != nil || len(members) != 1 {
			t.Fatal("TCP was disabled", id, err)
		}
	}
	g.Targets = append(g.Targets, Target{ID: "hy2", Kind: Node, Revision: r, TCP: true, UDP: true, OuterUDP: true, OuterPort: 443, Transit: "outer"})
	if _, err := g.Validate(); err == nil {
		t.Fatal("UDP outer transport used a disabled pool")
	}
}
