package subscription

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const inlineProviderFixture = `
proxies:
  - {name: Entry, type: socks5, server: entry.example.test, port: 1080}
proxy-groups:
  - {name: Transit, type: select, proxies: [Entry]}
  - {name: Destinations, type: select, proxies: [Entry], use: [second, first]}
proxy-providers:
  first:
    type: inline
    override: {dialer-proxy: Transit, udp: false}
    payload:
      - {name: Exit, type: socks5, server: first.example.test, port: 1080, udp: true, dialer-proxy: RemovedByOverride}
  second:
    type: inline
    payload:
      - {name: Exit, type: socks5, server: second.example.test, port: 1080}
`

func TestConnectionGraphInlineProvidersKeepOrderScopeAndOverrides(t *testing.T) {
	ctx := t.Context()
	g, err := ParseConnectionGraph(ctx, "inline", []byte(inlineProviderFixture), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Connections) != 3 || len(g.Pools) != 2 {
		t.Fatalf("missing inline definitions: %d connections, %d pools", len(g.Connections), len(g.Pools))
	}
	entry, first, second := g.Connections[0], g.Connections[1], g.Connections[2]
	if first.ID == second.ID || first.Base.Label != second.Base.Label || first.Base.Server != "first.example.test" || second.Base.Server != "second.example.test" {
		t.Fatal("local aliases of separate providers lost their scopes")
	}
	if first.Transit != g.Pools[0].ID || first.AllowUDP || second.Transit != "" {
		t.Fatal("provider override did not apply only to its own members")
	}
	if want := []string{entry.ID, second.ID, first.ID}; !slices.Equal(g.Pools[1].Members, want) {
		t.Fatalf("wrong group order: %v", g.Pools[1].Members)
	}
	if members, err := g.Validated.EligibleFor(first.ID, "tcp", 443, nil); err != nil || len(members) != 1 {
		t.Fatalf("provider introduced an unusable TCP path: %v, %v", members, err)
	}
}

func TestConnectionGraphInlineProvidersRejectUnresolvedAndUnrepresentableInput(t *testing.T) {
	base := []byte(inlineProviderFixture)
	for _, test := range []struct{ from, to, code string }{
		{"use: [second, first]", "use: [missing]", "unresolved-group-dependency"},
		{"type: inline", "type: http", "nested-provider-resolution-required"},
		{"type: inline", "type: file", "nested-provider-resolution-required"},
		{"type: inline", "type: inline\n    filter: PRIVATE", "unrepresented-provider-option"},
		{"dialer-proxy: Transit, udp: false", "dialer-proxy: Transit, interface-name: PRIVATE", "unrepresented-provider-override"},
		{"dialer-proxy: Transit, udp: false", "dialer-proxy: Transit, udp: PRIVATE", "invalid-provider-override"},
		{"dialer-proxy: Transit, udp: false", "dialer-proxy: Destinations, udp: false", "cycle"},
		{"proxies: [Entry], use: [second, first]", "proxies: [Exit], use: [second, first]", "missing-reference"},
		{"server: second.example.test, port: 1080", "server: second.example.test, port: 1080, dialer-proxy: [PRIVATE]", "invalid-transit-reference"},
	} {
		t.Run(test.code+test.from, func(t *testing.T) {
			body := strings.Replace(string(base), test.from, test.to, 1)
			g, err := ParseConnectionGraph(t.Context(), "inline", []byte(body), nil)
			if err == nil || !strings.Contains(err.Error(), test.code) || strings.Contains(err.Error(), "PRIVATE") || g.Validated != nil {
				t.Fatalf("expected safe denial %s, got %v", test.code, err)
			}
		})
	}
}

func TestConnectionImportsDoNotApplyTheDocumentsTrafficRules(t *testing.T) {
	const singBox = `{"outbounds":[{"tag":"Entry","type":"socks","server":"entry.example.test","server_port":1080},{"tag":"Exit","type":"socks","server":"exit.example.test","server_port":1080,"detour":"Entry"},{"tag":"Pool","type":"selector","outbounds":["Exit"]}]}`
	for _, item := range []struct{ name, plain, withRules string }{
		{"Clash", inlineProviderFixture, inlineProviderFixture + "\nrules:\n  - DOMAIN,example.test,REJECT\n  - MATCH,DIRECT\n"},
		{"sing-box", singBox, strings.TrimSuffix(singBox, "}") + `,"route":{"final":"direct","rules":[{"domain":"example.test","action":"reject"}]}}`},
	} {
		t.Run(item.name, func(t *testing.T) {
			baseline, err := ParseConnectionGraph(t.Context(), "fixture", []byte(item.plain), nil)
			if err != nil || len(baseline.Connections) < 2 || len(baseline.Pools) == 0 {
				t.Fatal("fixture must have connections and a pool", err)
			}
			actual, err := ParseConnectionGraph(t.Context(), "fixture", []byte(item.withRules), nil)
			if err != nil || !reflect.DeepEqual(actual.Connections, baseline.Connections) || !reflect.DeepEqual(actual.Pools, baseline.Pools) {
				t.Fatal("the foreign routing section changed imported connections or pool membership", err)
			}
		})
	}
}

func TestConnectionGraphBoundsExpandedInlineMembership(t *testing.T) {
	const nodes, groups = 257, 128
	var source strings.Builder
	source.WriteString("proxy-providers:\n  regional:\n    type: inline\n    payload:\n")
	for i := range nodes {
		fmt.Fprintf(&source, "      - {name: node-%d, type: socks5, server: fixture.example.test, port: 1080}\n", i)
	}
	source.WriteString("proxy-groups:\n")
	source.WriteString("  - {name: selected, type: select, use: [regional]}\n")
	valid, err := ParseConnectionGraph(t.Context(), "inline", []byte(source.String()), nil)
	if err != nil || len(valid.Connections) != nodes || len(valid.Pools) != 1 || len(valid.Pools[0].Members) != nodes {
		t.Fatalf("a normal inline list lost members: %v", err)
	}
	for i := range groups {
		fmt.Fprintf(&source, "  - {name: pool-%d, type: select, use: [regional]}\n", i)
	}
	if g, err := ParseConnectionGraph(t.Context(), "inline", []byte(source.String()), nil); err == nil || !strings.Contains(err.Error(), "provider-member-limit") || g.Validated != nil {
		t.Fatalf("unsafe total provider group expansion was admitted: %v", err)
	}
}
