package connectiongraph

import (
	"strings"
	"testing"
)

func flowFixture(parent string, reqs []Requirement) Target {
	return Target{ID: "child", Kind: Node, Revision: strings.Repeat("b", 64), TCP: true, UDP: true, Transit: parent, Requirements: &FlowRequirements{TCP: reqs, UDP: append([]Requirement(nil), reqs...)}}
}

func TestFlowRequirementsKeepTCPAndUDPPortsSeparate(t *testing.T) {
	parent := Target{ID: "vision", Kind: Node, Revision: strings.Repeat("a", 64), TCP: true, UDP: true, DenyUDP443: true}
	for _, test := range []struct {
		tcp, udp uint16
		allowed  bool
	}{{443, 8443, true}, {8443, 443, false}} {
		child := flowFixture("vision", []Requirement{{Network: "tcp", Port: test.tcp}, {Network: "udp", Port: test.udp}})
		v, err := (Graph{Targets: []Target{parent, child}}).Validate()
		if (err == nil) != test.allowed {
			t.Fatal("TCP port was mistaken for UDP port", test, err)
		}
		if err == nil {
			for _, network := range []string{"tcp", "udp"} {
				members, err := v.EligibleFor("child", network, 443, nil)
				if err != nil || len(members) != 1 {
					t.Fatal(network, members, err)
				}
			}
		}
	}
}

func TestPoolCannotCombineDifferentMembersIntoOneJointParent(t *testing.T) {
	r := strings.Repeat("a", 64)
	targets := []Target{
		{ID: "tcp", Kind: Node, Revision: r, TCP: true},
		{ID: "udp", Kind: Node, Revision: r, UDP: true},
		{ID: "pool", Kind: Pool, Revision: r, Members: []string{"tcp", "udp"}},
		flowFixture("pool", []Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}}),
	}
	if _, err := (Graph{Targets: targets}).Validate(); err == nil {
		t.Fatal("joint requirement fabricated from separate members")
	}
	targets = append(targets, Target{ID: "both", Kind: Node, Revision: r, TCP: true, UDP: true})
	targets[2].Members = append(targets[2].Members, "both")
	v, err := (Graph{Targets: targets}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	if members, err := v.EligibleFor("child", "udp", 53, func(t Target, n string) bool { return t.ID != "both" || n != "udp" }); err != nil || len(members) != 0 {
		t.Fatal("dynamic pool combined different members", members, err)
	}
}

func TestFlowRequirementsNarrowOnlyUnsupportedInnerFlows(t *testing.T) {
	r := strings.Repeat("a", 64)
	child := flowFixture("vision", []Requirement{{Network: "tcp", Port: 1080}})
	child.Requirements.UDP = []Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}}
	v, err := (Graph{Targets: []Target{{ID: "vision", Kind: Node, Revision: r, TCP: true, UDP: true, DenyUDP443: true}, child}}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	target, _ := v.Target("child")
	if !target.TCP || target.UDP {
		t.Fatal("SOCKS dynamic relay capability was invented", target)
	}
	if members, err := v.EligibleFor("child", "tcp", 443, nil); err != nil || len(members) != 1 {
		t.Fatal(members, err)
	}
	if members, err := v.EligibleFor("child", "udp", 53, nil); err != nil || len(members) != 0 {
		t.Fatal(members, err)
	}
}

func TestUDP443CanUseDifferentNativeRequirementsFromMuxUDP(t *testing.T) {
	r := strings.Repeat("a", 64)
	child := flowFixture("http", []Requirement{{Network: "tcp", Port: 443}})
	child.Requirements.UDP443 = []Requirement{{Network: "udp", Port: 443}}
	v, err := (Graph{Targets: []Target{{ID: "http", Kind: Node, Revision: r, TCP: true}, child}}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	target, _ := v.Target("child")
	if !target.UDP || !target.DenyUDP443 {
		t.Fatal("native skip path ignored", target)
	}
	if members, err := v.EligibleFor("child", "udp", 53, nil); err != nil || len(members) != 1 {
		t.Fatal(members, err)
	}
	if members, err := v.EligibleFor("child", "udp", 443, nil); err != nil || len(members) != 0 {
		t.Fatal(members, err)
	}
}

func TestRequirementsAreCanonicalAndImmutable(t *testing.T) {
	child := flowFixture("", []Requirement{{Network: "udp", Port: 8443}, {Network: "tcp", Port: 443}, {Network: "udp", Port: 8443}})
	v, err := (Graph{Targets: []Target{child}}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := v.Fingerprint("child")
	child.Requirements.TCP[0].Network = "bad"
	copy, _ := v.Target("child")
	copy.Requirements.TCP[0].Network = "mutated"
	got, _ := v.Fingerprint("child")
	if got != fp {
		t.Fatal("validated requirements aliased caller")
	}
	copy, _ = v.Target("child")
	if copy.Requirements.TCP[0].Network != "tcp" || len(copy.Requirements.TCP) != 2 {
		t.Fatal("requirements not canonical", copy.Requirements)
	}
	for _, refs := range [][]Requirement{nil, {}, {{Network: "unknown", Port: 443}}} {
		bad := flowFixture("", refs)
		if _, err := (Graph{Targets: []Target{bad}}).Validate(); err == nil {
			t.Fatal("empty/invalid allowed flow admitted")
		}
	}
}

func TestOnlyUDP443FlowRemainsARealSupportedState(t *testing.T) {
	r := strings.Repeat("a", 64)
	child := flowFixture("vision", []Requirement{{Network: "udp", Port: 443}})
	child.Requirements.UDP443 = []Requirement{{Network: "udp", Port: 8443}}
	v, err := (Graph{Targets: []Target{{ID: "vision", Kind: Node, Revision: r, TCP: true, UDP: true, DenyUDP443: true}, child}}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	target, _ := v.Target("child")
	if target.TCP || target.UDP || target.UDP443 == nil || !*target.UDP443 {
		t.Fatal("UDP443-only path was erased", target)
	}
	for _, test := range []struct {
		network string
		port    uint16
		want    int
	}{{"tcp", 443, 0}, {"udp", 53, 0}, {"udp", 443, 1}} {
		members, err := v.EligibleFor("child", test.network, test.port, nil)
		if err != nil || len(members) != test.want {
			t.Fatal(test, members, err)
		}
	}
}
