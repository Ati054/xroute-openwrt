package connectiongraph

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestGraphFingerprintTracksSemanticsAndEdgeRolesNotAliasIDs(t *testing.T) {
	stamp := func(value string) string { h := sha256.Sum256([]byte(value)); return hex.EncodeToString(h[:]) }
	makeGraph := func(prefix, credential string, swapped bool) *Validated {
		members := []string{prefix + "leaf", prefix + "wan"}
		if swapped {
			members[0], members[1] = members[1], members[0]
		}
		graph, err := (Graph{Targets: []Target{
			{ID: prefix + "transit", Kind: Node, Revision: stamp(credential), TCP: true, UDP: true},
			{ID: prefix + "leaf", Kind: Node, Revision: stamp("leaf"), Transit: prefix + "transit", TCP: true, UDP: true},
			{ID: prefix + "wan", Kind: WAN, Revision: stamp("wan"), TCP: true, UDP: true},
			{ID: prefix + "pool", Kind: Pool, Revision: stamp("select"), Members: members},
		}}).Validate()
		if err != nil {
			t.Fatal(err)
		}
		return graph
	}
	a, b := makeGraph("old-", "credential-one", false), makeGraph("renamed-", "credential-one", false)
	for _, suffix := range []string{"transit", "leaf", "wan", "pool"} {
		first, _ := a.Fingerprint("old-" + suffix)
		second, _ := b.Fingerprint("renamed-" + suffix)
		if first != second {
			t.Fatal("alias rename invalidated path semantics", suffix)
		}
	}
	c := makeGraph("old-", "credential-two", false)
	for _, suffix := range []string{"transit", "leaf", "pool"} {
		first, _ := a.Fingerprint("old-" + suffix)
		changed, _ := c.Fingerprint("old-" + suffix)
		if first == changed {
			t.Fatal("parent change did not reach descendant", suffix)
		}
	}
	d := makeGraph("old-", "credential-one", true)
	first, _ := a.Fingerprint("old-pool")
	changed, _ := d.Fingerprint("old-pool")
	if first == changed {
		t.Fatal("ordered pool priority was erased from identity")
	}
}
