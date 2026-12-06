package subscription

import (
	"encoding/base64"
	"testing"
)

func TestXrayProfileArrayRetainsCountriesAndRepeatedLocalTags(t *testing.T) {
	feed := `[
 {"remarks":"DE Germany","dns":{"servers":["1.1.1.1"]},"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"de.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111"},"streamSettings":{"method":"ws","security":"tls","wsSettings":{"path":"/de"}}},{"tag":"direct","protocol":"freedom"}]},
 {"remarks":"US USA","outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"address":"us.example.test","port":443,"password":"PROFILE-PRIVATE"},"streamSettings":{"security":"tls"}},{"tag":"block","protocol":"blackhole"}]}
]`
	for _, body := range [][]byte{[]byte(feed), []byte(base64.StdEncoding.EncodeToString([]byte(feed)))} {
		nodes, _, err := ParseWithStats("source", body, 10)
		if err != nil || len(nodes) != 2 {
			t.Fatal("Xray profile array failed", err, len(nodes))
		}
		if nodes[0].Label != "DE Germany" || nodes[1].Label != "US USA" || nodes[0].Transport != "ws" || nodes[1].Credentials["password"] != "PROFILE-PRIVATE" {
			t.Fatal("profile name, transport or credential was lost")
		}
	}
}

func TestXrayProfileGraphKeepsLocalTransitScopes(t *testing.T) {
	profile := func(name, host string) string {
		return `{"remarks":"` + name + `","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"` + host + `","port":"443","id":"11111111-1111-1111-1111-111111111111"},"streamSettings":{"security":"tls","sockopt":{"dialerProxy":"bridge"}}},{"tag":"bridge","protocol":"socks","settings":{"address":"transit.example.test","port":1080}},{"tag":"direct","protocol":"freedom"}]}`
	}
	for _, feed := range []string{"[" + profile("DE Germany", "de.example.test") + "," + profile("US USA", "us.example.test") + "]", "[" + profile("US USA", "us.example.test") + "," + profile("DE Germany", "de.example.test") + "]"} {
		graph, err := ParseConnectionGraph(t.Context(), "source", []byte(feed), nil)
		if err != nil || len(graph.Connections) != 4 {
			t.Fatal("scoped profile import failed", err)
		}
		if graph.Connections[0].Transit != graph.Connections[1].ID || graph.Connections[2].Transit != graph.Connections[3].ID || graph.Connections[0].Transit == graph.Connections[2].Transit {
			t.Fatal("profile-local transit escaped into another profile")
		}
	}
}

func TestSingleXrayProfileReadsRemarksAfterOutbounds(t *testing.T) {
	feed := `{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"address":"proxy.example.test","port":"1080"}}],"remarks":"DE Germany"}`
	nodes, _, err := ParseWithStats("source", []byte(feed), 10)
	if err != nil || len(nodes) != 1 || nodes[0].Label != "DE Germany" {
		t.Fatal("single profile label was lost", err)
	}
}

func TestNativeXrayMalformedTransportCannotSilentlyBecomePlainTCP(t *testing.T) {
	for _, fields := range []string{
		`,"streamSettings":"ws"`,
		`,"streamSettings":[]`,
		`,"mux":true`,
		`,"mux":[]`,
		`,"proxySettings":{"transportLayer":true}`,
	} {
		feed := `{"outbounds":[{"tag":"Proxy","protocol":"socks","settings":{"address":"proxy.example.test","port":1080}` + fields + `}]}`
		if nodes, _, err := ParseWithStats("source", []byte(feed), 10); err == nil || len(nodes) != 0 {
			t.Fatal("malformed native transport settings were discarded", fields, err)
		}
	}
}
