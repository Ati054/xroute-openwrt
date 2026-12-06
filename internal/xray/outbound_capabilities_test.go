package xray

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestAdmitOwnOutboundUsesCompiledPortAndTransport(t *testing.T) {
	for _, test := range []struct {
		name, body                    string
		udp, outerUDP, outerTCP, deny bool
		port                          uint16
	}{
		{"http", `{"protocol":"http","settings":{"address":"192.0.2.1","port":1080}}`, false, false, false, false, 1080},
		{"socks", `{"protocol":"socks","settings":{"address":"192.0.2.1","port":1080}}`, true, false, false, false, 1080},
		{"vision", `{"protocol":"vless","settings":{"address":"192.0.2.1","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"peer.example.test"}}}`, true, false, false, true, 443},
		{"port-override", `{"protocol":"socks","settings":{"address":"192.0.2.1","port":1080},"streamSettings":{"address":"192.0.2.2","port":8443}}`, true, false, false, false, 8443},
		{"xhttp-h3", `{"protocol":"vless","settings":{"address":"192.0.2.1","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"peer.example.test","alpn":["h3"]}}}`, true, true, false, false, 443},
		{"xhttp-mixed", `{"protocol":"vless","settings":{"address":"192.0.2.1","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"peer.example.test","alpn":["h3"]},"xhttpSettings":{"extra":{"downloadSettings":{"network":"xhttp","address":"192.0.2.2","port":8443,"security":"tls","tlsSettings":{"serverName":"peer.example.test","alpn":["h2"]}}}}}}`, true, true, true, false, 443},
		{"masque-h2", `{"protocol":"masque","settings":{"address":"192.0.2.1","port":443},"streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"peer.example.test","alpn":["h2"]},"masqueSettings":{"user":"fixture","pass":"fixture"}}}`, true, false, false, false, 443},
		{"masque-mixed-alpn", `{"protocol":"masque","settings":{"address":"192.0.2.1","port":443},"streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"peer.example.test","alpn":["h2","h3"]},"masqueSettings":{"user":"fixture","pass":"fixture"}}}`, true, true, false, false, 443},
	} {
		t.Run(test.name, func(t *testing.T) {
			caps, err := AdmitOwnOutbound(t.Context(), json.RawMessage(test.body))
			if err != nil {
				t.Fatal(err)
			}
			if !caps.TCP || caps.UDP != test.udp || caps.OuterUDP != test.outerUDP || caps.OuterTCP != test.outerTCP || caps.DenyUDP443 != test.deny || caps.OuterPort != test.port {
				t.Fatalf("compiled summary mismatch: %+v", caps)
			}
		})
	}
}

func TestCatalogAdmissionCannotClaimUDPThroughHTTP(t *testing.T) {
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	definition := json.RawMessage(`{"protocol":"http","settings":{"address":"192.0.2.1","port":1080}}`)
	draft := connectioncatalog.Draft{Bases: []connectioncatalog.Base{{ID: "base", Source: "feed", Definition: definition}}, Targets: []connectioncatalog.Target{{Source: "feed", Base: "base", Graph: connectiongraph.Target{ID: "node", Kind: connectiongraph.Node, TCP: true, UDP: true, OuterPort: 1080}}}}
	if _, err := store.Build(t.Context(), draft); err == nil {
		t.Fatal("HTTP claimed to support UDP")
	}
	draft.Targets[0].Graph.UDP = false
	ref, err := store.Build(t.Context(), draft)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Plan(context.Background(), "node"); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogDraftInternsOwnConnectionWithoutFlatteningItsPaths(t *testing.T) {
	body := []byte(`{"outbounds":[{"tag":"Parent","protocol":"socks","settings":{"address":"192.0.2.1","port":1080}},{"tag":"ExitA","protocol":"socks","settings":{"address":"192.0.2.2","port":1080},"streamSettings":{"sockopt":{}}},{"tag":"ExitB","protocol":"socks","settings":{"address":"192.0.2.2","port":1080},"streamSettings":{"sockopt":{"dialerProxy":"Parent"}}}],"proxy-groups":[{"name":"Choice","type":"select","proxies":["ExitA","ExitB"],"default-selected":"ExitB"}]}`)
	g, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "feed", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	d, err := g.CatalogDraft(t.Context(), "feed", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Bases) != 2 {
		t.Fatalf("same own connection duplicated: %d", len(d.Bases))
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	plan, err := s.Plan(t.Context(), g.Pools[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Bases) != 2 || len(plan.Targets) != 4 {
		t.Fatalf("expanded paths or lost transit: %d %d", len(plan.Bases), len(plan.Targets))
	}
	var a, b *connectioncatalog.Target
	for i := range plan.Targets {
		n := &plan.Targets[i]
		if n.Graph.ID == g.Connections[1].ID {
			a = n
		}
		if n.Graph.ID == g.Connections[2].ID {
			b = n
		}
	}
	if a == nil || b == nil || a.Base != b.Base || a.Graph.Transit != "" || b.Graph.Transit != g.Connections[0].ID {
		t.Fatal("base/path identities collapsed")
	}
	last := plan.Targets[len(plan.Targets)-1]
	if last.Pool == nil || last.Pool.Preferred != b.Graph.ID {
		t.Fatal("preferred pool member was lost")
	}
}

func TestAdmitOwnOutboundKeepsNativeAndMuxUDPRequirementsDistinct(t *testing.T) {
	for _, test := range []struct {
		name, mux string
		want      []connectiongraph.Requirement
		want443   []connectiongraph.Requirement
		deny      bool
	}{
		{"native", "", []connectiongraph.Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}}, nil, false},
		{"mux", `,"mux":{"enabled":true,"xudpProxyUDP443":"allow"}`, []connectiongraph.Requirement{{Network: "tcp", Port: 1080}}, nil, false},
		{"skip", `,"mux":{"enabled":true,"xudpProxyUDP443":"skip"}`, []connectiongraph.Requirement{{Network: "tcp", Port: 1080}}, []connectiongraph.Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}}, false},
		{"negative-xudp", `,"mux":{"enabled":true,"xudpConcurrency":-2,"xudpProxyUDP443":"allow"}`, []connectiongraph.Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}}, nil, false},
		{"positive-xudp-negative-main", `,"mux":{"enabled":true,"concurrency":-1,"xudpConcurrency":8,"xudpProxyUDP443":"allow"}`, []connectiongraph.Requirement{{Network: "tcp", Port: 1080}}, nil, false},
		{"reject-before-negative", `,"mux":{"enabled":true,"xudpConcurrency":-2,"xudpProxyUDP443":"reject"}`, []connectiongraph.Requirement{{Network: "tcp", Port: 1080}, {Network: "udp", Port: 0}}, nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := json.RawMessage(`{"protocol":"socks","settings":{"address":"192.0.2.1","port":1080}}`)
			if test.mux != "" {
				body = json.RawMessage(string(body[:len(body)-1]) + test.mux + `}`)
			}
			caps, err := AdmitOwnOutbound(t.Context(), body)
			if err != nil {
				t.Fatal(err)
			}
			if caps.Requirements == nil || !reflect.DeepEqual(caps.Requirements.UDP, test.want) || !reflect.DeepEqual(caps.Requirements.UDP443, test.want443) || caps.DenyUDP443 != test.deny {
				t.Fatalf("dispatch matrix changed: %+v", caps)
			}
		})
	}
	ss := json.RawMessage(`{"protocol":"shadowsocks","settings":{"address":"192.0.2.1","port":1080,"method":"chacha20-ietf-poly1305","password":"fixture"},"streamSettings":{"address":"192.0.2.2","port":8443}}`)
	caps, err := AdmitOwnOutbound(t.Context(), ss)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(caps.Requirements.TCP, []connectiongraph.Requirement{{Network: "tcp", Port: 8443}}) || !reflect.DeepEqual(caps.Requirements.UDP, []connectiongraph.Requirement{{Network: "udp", Port: 1080}}) {
		t.Fatal("TCP fronting port changed native SS UDP", caps.Requirements)
	}
}

func TestCatalogAdmissionNarrowsSOCKSUDPBeforeAndAfterPersistence(t *testing.T) {
	body := []byte(`{"outbounds":[{"tag":"Parent","protocol":"http","settings":{"address":"192.0.2.1","port":1080}},{"tag":"Exit","protocol":"socks","settings":{"address":"192.0.2.2","port":1080},"streamSettings":{"sockopt":{"dialerProxy":"Parent"}}}]}`)
	g, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "feed", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := g.Validated.Target(g.Connections[1].ID)
	if !target.TCP || target.UDP {
		t.Fatal("parser accepted unavailable SOCKS UDP")
	}
	d, err := g.CatalogDraft(t.Context(), "feed", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	plan, err := s.Plan(t.Context(), g.Connections[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	target = plan.Targets[len(plan.Targets)-1].Graph
	if !target.TCP || target.UDP {
		t.Fatal("storage restored an unsupported UDP claim")
	}
}
