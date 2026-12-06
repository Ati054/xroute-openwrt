package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/xtls/xray-core/infra/conf"
)

func TestSingBoxHysteriaPortHoppingImportsAndBuilds(t *testing.T) {
	for _, tc := range []struct {
		name, fields, ports, interval string
		port                          int
	}{
		{"ranges-only", `"server_ports":["24000:24010","24443"],"hop_interval":"10s","hop_interval_max":"20s"`, "24000-24010,24443", "10-20", 24000},
		{"open-upper-bound", `"server_ports":["65530:","24443"]`, "65530-65535,24443", "30", 65530},
		{"missing-lower-bound", `"server_ports":[":3"]`, "", "", 0},
		{"range-overrides-static", `"server_port":444,"server_ports":"24000:24010","hop_interval":"15000ms"`, "24000-24010", "15", 24000},
		{"maximum-with-default-minimum", `"server_ports":["24000:24010"],"hop_interval_max":"45s"`, "24000-24010", "30-45", 24000},
		{"one-port-in-list", `"server_ports":["24443"]`, "", "", 24443},
		{"empty-list-uses-static", `"server_port":444,"server_ports":[]`, "", "", 444},
		{"plain-static", `"server_port":444`, "", "", 444},
		{"clash-format", `"ports":"24000-24010,24443","hop-interval":"10-20"`, "24000-24010,24443", "10-20", 24000},
		{"invalid-range", `"server_port":444,"server_ports":["24010:24000"]`, "", "", 0},
		{"invalid-interval-order", `"server_ports":["24000:24010"],"hop_interval":"20s","hop_interval_max":"10s"`, "", "", 0},
		{"fractional-interval", `"server_ports":["24000:24010"],"hop_interval":"5.5s"`, "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feed := `{"outbounds":[{"type":"hysteria2","tag":"hy","server":"hy.example.test","password":"fixture","tls":{"enabled":true},` + tc.fields + `}]}`
			graph, err := subscription.ParseConnectionGraph(t.Context(), "local", []byte(feed), nil)
			if tc.port == 0 {
				if err == nil {
					t.Fatal("invalid hopping configuration accepted")
				}
				return
			}
			if err != nil || len(graph.Connections) != 1 {
				t.Fatalf("import: %v, got %d connections", err, len(graph.Connections))
			}
			node := graph.Connections[0].Base
			if node.Port != tc.port {
				t.Fatalf("port = %d, want %d", node.Port, tc.port)
			}
			body, err := RenderOutbound(node)
			if err != nil {
				t.Fatal(err)
			}
			var outbound conf.OutboundDetourConfig
			if err := json.Unmarshal(body, &outbound); err != nil {
				t.Fatal(err)
			}
			if _, err := outbound.Build(); err != nil {
				t.Fatal(err)
			}
			if tc.ports == "" {
				if strings.Contains(string(body), `"type":"udphop"`) {
					t.Fatal("static endpoint unexpectedly gained port hopping")
				}
			} else if !strings.Contains(string(body), `"remotePorts":"`+tc.ports+`"`) ||
				!strings.Contains(string(body), `"interval":"`+tc.interval+`"`) {
				t.Fatalf("rendered hopping did not preserve the provider settings: %s", body)
			}
		})
	}
}

func TestHysteriaBandwidthSurvivesImportCatalogAndXrayBuild(t *testing.T) {
	for _, tc := range []struct {
		name, params string
		up, down     uint64
		obfs         bool
	}{
		{"both", "&upmbps=25&downmbps=100", 25_000_000 / 8, 100_000_000 / 8, false},
		{"upload-only", "&upmbps=17", 17_000_000 / 8, 0, false},
		{"download-with-obfs", "&downmbps=333&obfs=salamander&obfs-password=local-mask", 0, 333_000_000 / 8, true},
		{"automatic", "", 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feed := "hysteria2://local-control@hy.example.test:443?sni=hy.example.test" + tc.params
			nodes, err := subscription.Parse("local", []byte(feed), 1)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("import: %v", err)
			}
			stored, err := json.Marshal(nodes[0])
			if err != nil {
				t.Fatal(err)
			}
			var node catalog.Node
			if err := json.Unmarshal(stored, &node); err != nil {
				t.Fatal(err)
			}
			node.Credentials = nodes[0].Credentials
			outbound, err := RenderOutbound(node)
			if err != nil {
				t.Fatal(err)
			}
			var rendered struct {
				Stream json.RawMessage `json:"streamSettings"`
			}
			if err := json.Unmarshal(outbound, &rendered); err != nil {
				t.Fatal(err)
			}
			var stream conf.StreamConfig
			if err := json.Unmarshal(rendered.Stream, &stream); err != nil {
				t.Fatal(err)
			}
			built, err := stream.Build()
			if err != nil {
				t.Fatal(err)
			}
			if tc.up == 0 && tc.down == 0 {
				if built.QuicParams != nil {
					t.Fatal("automatic mode gained forced bandwidth settings")
				}
			} else if built.QuicParams == nil || built.QuicParams.BrutalUp != tc.up || built.QuicParams.BrutalDown != tc.down {
				t.Fatalf("lost bandwidth or wrong Mbps conversion: got %+v, want up=%d down=%d bytes/s", built.QuicParams, tc.up, tc.down)
			}
			if tc.obfs && len(built.Udpmasks) != 1 {
				t.Fatal("QUIC parameters replaced the provisioned obfuscation")
			}
			if built.QuicParams != nil && (built.QuicParams.InitStreamReceiveWindow != 0 || built.QuicParams.MaxStreamReceiveWindow != 0 || built.QuicParams.Congestion != "") {
				t.Fatal("bandwidth import changed flow-control windows or forced a congestion mode")
			}
		})
	}
}

func TestHysteriaBandwidthBoundsAndExplicitZero(t *testing.T) {
	for _, settings := range []map[string]any{
		{"up_mbps": -1}, {"down_mbps": 1.5}, {"up_mbps": 9_007_199_255.0},
	} {
		node := catalog.Node{Protocol: "hysteria2", Server: "hy.example.test", Port: 443, Settings: settings, Credentials: map[string]string{"password": "PRIVATE-CANARY"}}
		if _, err := RenderOutbound(node); err == nil || strings.Contains(err.Error(), "PRIVATE-CANARY") {
			t.Fatal("invalid bandwidth accepted or exposed credentials")
		}
	}
	node := catalog.Node{Protocol: "hysteria2", Server: "hy.example.test", Port: 443, Settings: map[string]any{"up_mbps": 0, "down_mbps": 0}, Credentials: map[string]string{"password": "local-control"}}
	body, err := RenderOutbound(node)
	if err != nil || strings.Contains(string(body), "quicParams") {
		t.Fatal("explicit zero must retain automatic bandwidth")
	}
}
