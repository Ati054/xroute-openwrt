package connectiongraph

import (
	"strings"
	"testing"
)

func graphFixture() Graph {
	return Graph{Targets: []Target{
		{ID: "transit", Kind: Node, Revision: strings.Repeat("a", 64), TCP: true, UDP: true},
		{ID: "exit", Kind: Node, Revision: strings.Repeat("b", 64), Transit: "transit", TCP: true, UDP: true, OuterUDP: true},
		{ID: "pool", Kind: Pool, Revision: strings.Repeat("c", 64), Members: []string{"exit"}, TCP: true, UDP: true, Fallback: []string{"wan"}},
		{ID: "wan", Kind: WAN, Revision: strings.Repeat("d", 64), TCP: true, UDP: true},
	}}
}

func TestDependencyChangeInvalidatesConsumersOnly(t *testing.T) {
	g := graphFixture()
	before, err := g.Validate()
	if err != nil {
		t.Fatal(err)
	}
	g.Targets[0].Revision = strings.Repeat("e", 64)
	after, err := g.Validate()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"transit", "exit", "pool"} {
		a, _ := before.Fingerprint(id)
		b, _ := after.Fingerprint(id)
		if a == b {
			t.Fatalf("stale dependent %s", id)
		}
	}
	a, _ := before.Fingerprint("wan")
	b, _ := after.Fingerprint("wan")
	if a != b {
		t.Fatal("unrelated WAN changed")
	}
}

func TestGraphUnselectedTransitIsNotATransportRestriction(t *testing.T) {
	g := graphFixture()
	g.Targets[1].Transit = "transit-pool"
	g.Targets[0].DenyUDP443 = true
	g.Targets = append(g.Targets, Target{
		ID: "transit-pool", Kind: Pool, Revision: strings.Repeat("e", 64), Members: []string{"transit"},
	})
	graph, err := g.Validate()
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := graph.Evaluate(1, nil, map[string]string{"pool": "exit", "transit-pool": ""})
	if err != nil {
		t.Fatal(err)
	}
	if can, err := evaluation.CouldCarry("pool", "tcp", 443); err != nil || !can {
		t.Fatal("missing transit choice hid a possible TCP route", err)
	}
	if _, err := evaluation.Witness("pool", "tcp", 443); err == nil {
		t.Fatal("an unselected transit became an executable route")
	}
	g.Targets[1].TCP = false
	g.Targets[1].UDP = true
	g.Targets[1].OuterPort = 443
	// A Hysteria-like UDP carrier to port 443 requires UDP/443 on
	// the transit, irrespective of the inner flow's destination port.
	if _, err := g.Validate(); err == nil {
		t.Fatal("a transport restriction became possible by considering other members")
	}
}

func TestGraphRejectsCyclesMissingAndIncompatibleTransit(t *testing.T) {
	for _, mutate := range []func(*Graph){
		func(g *Graph) { g.Targets[0].Transit = "exit" },
		func(g *Graph) { g.Targets[0].Fallback = []string{"pool"} },
		func(g *Graph) { g.Targets[1].Transit = "missing" },
		func(g *Graph) { g.Targets[0].UDP = false },
		func(g *Graph) { g.Targets[1].ID = "transit" },
	} {
		g := graphFixture()
		mutate(&g)
		if _, err := g.Validate(); err == nil {
			t.Fatal("invalid graph accepted")
		}
	}
}

func TestValidatedGraphOwnsDraftSlices(t *testing.T) {
	g := graphFixture()
	v, err := g.Validate()
	if err != nil {
		t.Fatal(err)
	}
	g.Targets[2].Members[0] = "missing"
	target, _ := v.Target("pool")
	if target.Members[0] != "exit" {
		t.Fatal("draft mutated snapshot")
	}
	target.Members[0] = "missing"
	target, _ = v.Target("pool")
	if target.Members[0] != "exit" {
		t.Fatal("reader mutated snapshot")
	}
}

func TestHTTP2TunnelCanCarryUDPOverTCPTransit(t *testing.T) {
	g := graphFixture()
	g.Targets[0].UDP = false
	g.Targets[1].OuterUDP = false
	if _, err := g.Validate(); err != nil {
		t.Fatal("inner UDP confused with outer TCP", err)
	}
}
