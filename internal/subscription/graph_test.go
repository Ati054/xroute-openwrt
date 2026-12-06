package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestConnectionGraphAcceptsURIPlainAndBase64WithoutCollidingLabels(t *testing.T) {
	a := "vless://11111111-1111-1111-1111-111111111111@a.example.test:443?type=tcp#Same"
	b := "vless://11111111-1111-1111-1111-111111111111@b.example.test:443?type=tcp#Same"
	raw := "# Provider information at https://profile.example.test\n" + a + "\n" + b
	first, err := ParseConnectionGraph(t.Context(), "feed", []byte(raw), nil)
	if err != nil || len(first.Connections) != 2 || first.Connections[0].ID == first.Connections[1].ID {
		t.Fatal("independent links sharing a display label did not survive import", err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(b + "\n" + a))
	second, err := ParseConnectionGraph(t.Context(), "feed", []byte(encoded), nil)
	if err != nil || len(second.Connections) != 2 ||
		first.Connections[0].ID != second.Connections[1].ID ||
		first.Connections[1].ID != second.Connections[0].ID {
		t.Fatal("base64 feed or reordered links changed identities", err)
	}
	if bad, err := ParseConnectionGraph(t.Context(), "feed", []byte(raw+"\ntuic://unhandled.example.test"), nil); err == nil || len(bad.Connections) != 0 {
		t.Fatal("a mixed URI feed silently discarded a connection")
	}
	if bad, err := ParseConnectionGraph(t.Context(), "feed", []byte(raw+"\nproxy-groups: []"), nil); err == nil || len(bad.Connections) != 0 {
		t.Fatal("non-link provider routing data was silently skipped")
	}
}

func TestConnectionGraphAcceptsSingleStructuredConnectionWithoutFlattening(t *testing.T) {
	native := `{"tag":"Solo","protocol":"socks","settings":{"address":"proxy.example.test","port":1080}}`
	clash := "name: Solo\ntype: socks5\nserver: proxy.example.test\nport: 1080\n"
	for _, body := range []string{native, clash, base64.StdEncoding.EncodeToString([]byte(native))} {
		graph, err := ParseConnectionGraph(t.Context(), "feed", []byte(body), nil)
		if err != nil || len(graph.Connections) != 1 || graph.Connections[0].Name != "Solo" {
			t.Fatal("single connection was not imported into the graph", err)
		}
	}
	nodes, stats, err := ParseValidated("feed", []byte(native), 4, nil)
	if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
		t.Fatal("normal structured subscription refresh did not accept one native outbound", err)
	}
	withMissingTransit := strings.Replace(clash, "port: 1080", "port: 1080\ndialer-proxy: Missing", 1)
	if graph, err := ParseConnectionGraph(t.Context(), "feed", []byte(withMissingTransit), nil); err == nil || len(graph.Connections) != 0 {
		t.Fatal("standalone proxy escaped its unresolved transit dependency")
	}
}

func TestConnectionGraphsResolveAllThreeDialerSpellings(t *testing.T) {
	fixtures := []string{
		`proxies:
 - {name: Exit, type: vless, server: exit.example.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, dialer-proxy: Transit}
 - {name: Transit, type: socks5, server: transit.example.test, port: 1080, username: user, password: GRAPH-PRIVATE}
proxy-groups:
 - {name: Routes, type: select, proxies: [Exit, DIRECT]}
`,
		`{"outbounds":[{"type":"vless","tag":"Exit","server":"exit.example.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","detour":"Transit"},{"type":"socks","tag":"Transit","server":"transit.example.test","server_port":1080,"username":"user","password":"GRAPH-PRIVATE"},{"type":"selector","tag":"Routes","outbounds":["Exit","DIRECT"]}]}`,
		`{"outbounds":[{"protocol":"vless","tag":"Exit","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111"},"streamSettings":{"sockopt":{"dialerProxy":"Transit"}}},{"protocol":"socks","tag":"Transit","settings":{"address":"transit.example.test","port":1080,"user":"user","pass":"GRAPH-PRIVATE"}}]}`,
	}
	for i, body := range fixtures {
		graph, err := ParseConnectionGraph(t.Context(), "source", []byte(body), nil)
		if err != nil {
			t.Fatalf("fixture %d: %v", i, err)
		}
		if len(graph.Connections) != 2 || graph.Connections[0].Transit != graph.Connections[1].ID {
			t.Fatalf("fixture %d lost chain", i)
		}
		public, err := json.Marshal(graph)
		if err != nil || strings.Contains(string(public), "GRAPH-PRIVATE") || strings.Contains(string(public), "11111111-1111") {
			t.Fatal("graph public metadata leaks credentials")
		}
	}
}

func TestConnectionGraphMissingCyclesAndAmbiguousNamesAreAtomic(t *testing.T) {
	base := `{"type":"socks","tag":"A","server":"proxy.example.test","server_port":1080`
	for _, body := range []string{
		`{"outbounds":[` + base + `,"detour":"missing"}]}`,
		`{"outbounds":[` + base + `,"detour":"A"}]}`,
		`{"outbounds":[` + base + `},` + base + `}]}`,
		`{"outbounds":[` + base + `,"detour":"A","dialer-proxy":"B"}]}`,
		`{"outbounds":[` + base + `}]} {}`,
		`{"outbounds":[` + base + `,"proxySettings":{"tag":"A"}}]}`,
	} {
		graph, err := ParseConnectionGraph(t.Context(), "source", []byte(body), nil)
		if err == nil {
			t.Fatal("invalid graph accepted")
		}
		if graph.Validated != nil {
			t.Fatal("invalid graph published a validated snapshot")
		}
	}
}

func TestConnectionGraphIdentityDoesNotDependOnDocumentOrder(t *testing.T) {
	a := `{"type":"socks","tag":"A","server":"a.example.test","server_port":1080}`
	b := `{"type":"socks","tag":"B","server":"b.example.test","server_port":1080,"detour":"A"}`
	first, err := ParseConnectionGraph(t.Context(), "source", []byte(`{"outbounds":[`+a+`,`+b+`]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ParseConnectionGraph(t.Context(), "source", []byte(`{"outbounds":[`+b+`,`+a+`]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, connection := range first.Connections {
		x, _ := first.Validated.Fingerprint(connection.ID)
		y, ok := second.Validated.Fingerprint(connection.ID)
		if !ok || x != y {
			t.Fatal("reorder changed the connection path")
		}
	}
}

func TestConnectionGraphTransportCapabilitiesRejectIncompatibleParents(t *testing.T) {
	parent := `{"tag":"Transit","protocol":"http","settings":{"address":"transit.example.test","port":8080}}`
	for _, test := range []struct {
		name, protocol, network, alpn string
		accepted                      bool
	}{
		{"masque-h2", "masque", "masque", `["h2"]`, true},
		{"masque-h3", "masque", "masque", `["h3"]`, false},
		{"masque-h2-h3-is-h3", "masque", "masque", `["h2","h3"]`, false},
		{"masque-h2-substring-is-not-h2", "masque", "masque", `["not-h2"]`, false},
		{"vless-mkcp", "vless", "mkcp", `[]`, false},
		{"vless-tcp", "vless", "tcp", `[]`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := `{"address":"exit.example.test","port":443}`
			if test.protocol == "vless" {
				settings = `{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}`
			}
			body := `{"outbounds":[` + parent + `,{"tag":"Exit","protocol":"` + test.protocol + `","settings":` + settings + `,"streamSettings":{"network":"` + test.network + `","security":"tls","tlsSettings":{"serverName":"exit.example.test","alpn":` + test.alpn + `},"sockopt":{"dialerProxy":"Transit"}}}]}`
			graph, err := ParseConnectionGraph(t.Context(), "source", []byte(body), nil)
			if test.accepted {
				if err != nil || graph.Validated == nil {
					t.Fatal("compatible transport rejected", err)
				}
			} else {
				if err == nil || graph.Validated != nil {
					t.Fatal("UDP outer transport admitted through TCP-only HTTP parent")
				}
				if !strings.Contains(err.Error(), "transit-capability-mismatch") {
					t.Fatal("fixture failed before capability validation", err)
				}
			}
		})
	}
}
