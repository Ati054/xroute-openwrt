package connectiongraph

import (
	"reflect"
	"strings"
	"testing"
)

func TestEvaluationCapturesChoicesAndDoesNotRescanForEveryCandidate(t *testing.T) {
	r := strings.Repeat("a", 64)
	v, err := (Graph{Targets: []Target{
		{ID: "http", Kind: Node, Revision: r, TCP: true},
		{ID: "vless", Kind: Node, Revision: r, TCP: true, UDP: true},
		{ID: "manual", Kind: Pool, Revision: r, Members: []string{"http", "vless"}},
	}}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	choices := map[string]string{"manual": "http"}
	e, err := v.Evaluate(42, func(Target, FlowClass) bool { calls++; return true }, choices)
	if err != nil {
		t.Fatal(err)
	}
	before := calls
	choices["manual"] = "vless"
	for range 50 {
		members, err := e.EligibleFor("manual", "tcp", 443)
		if err != nil || len(members) != 1 || members[0].ID != "http" {
			t.Fatal(members, err)
		}
		members, err = e.EligibleFor("manual", "udp", 53)
		if err != nil || len(members) != 0 {
			t.Fatal("manual choice silently changed", members, err)
		}
	}
	if calls != before {
		t.Fatal("queries rescanned availability", before, calls)
	}
	w, err := e.Witness("manual", "tcp", 443)
	if err != nil {
		t.Fatal(err)
	}
	if w.Epoch() != 42 || !w.BelongsTo(v) || !reflect.DeepEqual(w.IDs(), []string{"manual", "http"}) {
		t.Fatal("wrong path witness", w.IDs())
	}
	ids := w.IDs()
	ids[0] = "mutated"
	if w.IDs()[0] != "manual" {
		t.Fatal("witness aliases caller")
	}
	if _, err := e.Witness("manual", "udp", 53); err == nil {
		t.Fatal("unavailable manual flow admitted")
	}
	structural, err := v.Evaluate(0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := structural.Witness("manual", "udp", 53); err == nil {
		t.Fatal("structural alternatives became an executable choice")
	}
}

func TestEvaluationWitnessCarriesJointOuterRequirementsThroughNestedPools(t *testing.T) {
	r := strings.Repeat("a", 64)
	child := flowFixture("inner", []Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}})
	v, err := (Graph{Targets: []Target{
		{ID: "http", Kind: Node, Revision: r, TCP: true},
		{ID: "vless", Kind: Node, Revision: r, TCP: true, UDP: true},
		{ID: "inner", Kind: Pool, Revision: r, Members: []string{"http", "vless"}},
		child,
		{ID: "outer", Kind: Pool, Revision: r, Members: []string{"child"}},
	}}).Validate()
	if err != nil {
		t.Fatal(err)
	}
	choices := map[string]string{"outer": "child", "inner": "vless"}
	e, err := v.Evaluate(1, nil, choices)
	if err != nil {
		t.Fatal(err)
	}
	w, err := e.Witness("outer", "udp", 53)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w.IDs(), []string{"outer", "child", "inner", "vless"}) {
		t.Fatal(w.IDs())
	}
	choices["inner"] = "http"
	bad, err := v.Evaluate(2, nil, choices)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Witness("outer", "udp", 53); err == nil {
		t.Fatal("joint parent requirement was ignored")
	}
	for _, badChoices := range []map[string]string{{}, {"outer": "child"}, {"outer": "child", "inner": "missing"}, {"outer": "child", "inner": "vless", "unknown": "vless"}} {
		if _, err := v.Evaluate(1, nil, badChoices); err == nil {
			t.Fatal("incomplete/foreign pool state accepted")
		}
	}
}
