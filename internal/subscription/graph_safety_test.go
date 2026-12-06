package subscription

import (
	"fmt"
	"strings"
	"testing"
)

func TestConnectionGraphNativeXHTTPUniformTransit(t *testing.T) {
	for _, test := range []struct {
		name     string
		main     string
		download string
		allowed  bool
	}{
		{"implicit download transit", `"sockopt":{"dialerProxy":"Transit"},`, "", true},
		{"explicit same transit", `"sockopt":{"dialerProxy":"Transit"},`, `,"sockopt":{"dialerProxy":"Transit"}`, true},
		{"different transit", `"sockopt":{"dialerProxy":"Transit"},`, `,"sockopt":{"dialerProxy":"other-provider"}`, false},
		{"explicit direct download", `"sockopt":{"dialerProxy":"Transit"},`, `,"sockopt":{"dialerProxy":""}`, false},
		{"download-only transit", "", `,"sockopt":{"dialerProxy":"Transit"}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"outbounds":[{"tag":"Transit","protocol":"socks","settings":{"address":"entry.example.test","port":1080}},{"tag":"Exit","protocol":"vless","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{%s"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"network":"xhttp","address":"down.example.test","port":443%s}}}}}]}`, test.main, test.download)
			graph, err := ParseConnectionGraph(t.Context(), "xhttp-source", []byte(body), nil)
			if !test.allowed {
				if err == nil || !strings.Contains(err.Error(), "conflicting-transit") || graph.Validated != nil {
					t.Fatal("incompatible stream transit was accepted", err)
				}
				return
			}
			if err != nil || len(graph.Connections) != 2 || graph.Connections[1].Transit != graph.Connections[0].ID {
				t.Fatal("common XHTTP transit was not preserved", err)
			}
		})
	}
}

func TestConnectionGraphDecoratedProfileBuiltinCannotBecomeWAN(t *testing.T) {
	for _, extra := range []string{
		`,"detour":"Parent"`,
		`,"dialer-proxy":"Parent"`,
		`,"proxySettings":{"tag":"Parent"}`,
		`,"sendThrough":"192.0.2.1"`,
		`,"targetStrategy":"UseIPv4"`,
		`,"settings":"not-an-object"`,
	} {
		body := fmt.Sprintf(`[{"outbounds":[{"tag":"Parent","protocol":"socks","settings":{"address":"127.0.0.1","port":1080}},{"tag":"Direct","protocol":"freedom"%s},{"tag":"Exit","protocol":"vless","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111"},"streamSettings":{"sockopt":{"dialerProxy":"Direct"}}}]}]`, extra)
		if graph, err := ParseConnectionGraph(t.Context(), "source", []byte(body), nil); err == nil || graph.Validated != nil {
			t.Fatal("decorated builtin silently collapsed to WAN", extra)
		}
	}
}

func TestConnectionGraphVisionUDP443MatchesCorePolicy(t *testing.T) {
	for _, test := range []struct {
		flow, mux string
		port      int
		allowed   bool
	}{
		{"xtls-rprx-vision", "", 443, false},
		{"xtls-rprx-vision", "", 51820, true},
		{"xtls-rprx-vision-udp443", "", 443, true},
		{"xtls-rprx-vision-udp443", `,"mux":{"enabled":true}`, 443, false},
		{"xtls-rprx-vision-udp443", `,"mux":{"enabled":true,"xudpProxyUDP443":"skip"}`, 443, true},
		{"xtls-rprx-vision", `,"mux":{"enabled":true,"xudpProxyUDP443":"skip"}`, 443, false},
		{"xtls-rprx-vision", `,"mux":{"enabled":true,"xudpProxyUDP443":"allow","xudpConcurrency":-2}`, 443, false},
		{"xtls-rprx-vision", `,"mux":{"enabled":true,"xudpProxyUDP443":"allow"}`, 443, true},
	} {
		t.Run(fmt.Sprintf("%s-%d-%s", test.flow, test.port, test.mux), func(t *testing.T) {
			body := fmt.Sprintf(`{"outbounds":[{"tag":"Transit","protocol":"vless","settings":{"address":"transit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111","flow":%q}%s},{"tag":"Exit","protocol":"masque","settings":{"address":"exit.example.test","port":%d},"streamSettings":{"network":"masque","security":"tls","tlsSettings":{"alpn":["h3"]},"sockopt":{"dialerProxy":"Transit"}}}]}`, test.flow, test.mux, test.port)
			graph, err := ParseConnectionGraph(t.Context(), "source", []byte(body), nil)
			if (err == nil) != test.allowed {
				t.Fatal("graph and pinned core disagree on UDP/443", err)
			}
			if err == nil {
				members, err := graph.Validated.EligibleFor(graph.Connections[1].ID, "tcp", 80, nil)
				if err != nil || len(members) != 1 {
					t.Fatal("compatible tunnel became unusable", err)
				}
			}
		})
	}
}

func TestConnectionGraphPreservesDisabledUDPAndRejectsUnrepresentedFraming(t *testing.T) {
	base := `{"proxies":[{"name":"Transit","type":"socks5","server":"transit.example.test","port":1080,"udp":false},{"name":"Exit","type":"hysteria2","server":"exit.example.test","port":443,"password":"fixture","dialer-proxy":"Transit"}]}`
	if _, err := ParseConnectionGraph(t.Context(), "source", []byte(base), nil); err == nil {
		t.Fatal("disabled UDP admitted a UDP tunnel child")
	}
	for _, option := range []string{`"udp_over_tcp":true`, `"udp_over_tcp":{"enabled":true,"version":2}`} {
		body := fmt.Sprintf(`{"outbounds":[{"type":"socks","tag":"Proxy","server":"proxy.example.test","server_port":1080,%s}]}`, option)
		if _, err := ParseConnectionGraph(t.Context(), "source", []byte(body), nil); err == nil {
			t.Fatal("unrepresented UDP framing was discarded")
		}
	}
}
