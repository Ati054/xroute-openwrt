package xray

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/xtls/xray-core/core"
)

func TestXrayProfileVariantsKeepNativeSettingsAndLocalTransit(t *testing.T) {
	profile := func(sni string, routing json.RawMessage) string {
		return fmt.Sprintf(`{"remarks":"Same exit","routing":%s,"outbounds":[
			{"tag":"proxy","protocol":"vless","settings":{"address":"proxy.example.test","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"},
			 "streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":%q},"sockopt":{"dialerProxy":"bridge"}}},
			{"tag":"bridge","protocol":"socks","settings":{"address":"bridge.example.test","port":1080}},
			{"tag":"direct","protocol":"freedom"}]}`, routing, sni)
	}
	first := profile("one.example.test", json.RawMessage(`{}`))
	second := profile("two.example.test", json.RawMessage(`{}`))
	duplicate := profile("one.example.test", json.RawMessage(`{"domainStrategy":"IPIfNonMatch"}`))
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: AdmitOwnOutbound}
	var previous *connectioncatalog.Snapshot
	var bindings connectioncatalog.Bindings
	var bridgeTarget, bridgeLocation string
	variantIDs := func(profiles ...string) map[string]string {
		t.Helper()
		body := []byte("[" + strings.Join(profiles, ",") + "]")
		ctx := t.Context()
		graph, err := subscription.ParseSubscriptionGraph(ctx, "example", body, ValidateOutbound, AdmitNodeOutbound)
		if err != nil || graph.Stats.Skipped() != 0 {
			t.Fatalf("graph admission: %d skipped, %v", graph.Stats.Skipped(), err)
		}
		counts, err := subscription.ValidateManualFileGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
		if err != nil || counts.Nodes != len(graph.Connections) || counts.Skipped != 0 {
			t.Fatalf("manual admission: %+v, %v", counts, err)
		}
		draft, err := graph.CatalogDraft(ctx, "example", RenderOutbound, AdmitOwnOutbound)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := store.ReplaceSource(ctx, previous, "example", draft)
		if err != nil {
			t.Fatal(err)
		}
		next, err := store.Open(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { next.Close() })
		bindings, _, err = connectioncatalog.Reconcile(ctx, previous, next, bindings)
		if err != nil {
			t.Fatal(err)
		}
		previous = next
		nodes, err := next.SelectionNodes(bindings, []string{"example"})
		if err != nil {
			t.Fatal(err)
		}
		var bridgeAlias string
		for _, node := range nodes {
			if node.Protocol != "socks" {
				continue
			}
			if bridgeAlias != "" {
				t.Fatal("identical bridge appears twice in the public inventory")
			}
			if bridgeTarget != "" && (bridgeTarget != node.ID || bridgeLocation != node.SelectionIdentity) {
				t.Fatal("refresh changed the independently selectable bridge")
			}
			bridgeTarget, bridgeLocation = node.ID, node.SelectionIdentity
			bridgeAlias = bindings[node.ID]
		}
		if bridgeAlias == "" {
			t.Fatal("shared bridge cannot be selected")
		}
		ids := make(map[string]string)
		for _, conn := range graph.Connections {
			if conn.Transit == "" {
				continue
			}
			if conn.Transit != bridgeAlias {
				t.Fatal("connection did not resolve its transit to the shared bridge")
			}
			rendered, err := RenderOutbound(conn.Base)
			if err != nil {
				t.Fatal(err)
			}
			var outbound struct {
				Stream struct {
					TLS struct {
						Name string `json:"serverName"`
					} `json:"tlsSettings"`
				} `json:"streamSettings"`
			}
			if err := json.Unmarshal(rendered, &outbound); err != nil || outbound.Stream.TLS.Name == "" {
				t.Fatal("missing native TLS configuration", err)
			}
			ids[outbound.Stream.TLS.Name] = conn.ID + "/" + conn.Transit
		}
		if len(graph.Connections) != len(ids)+1 {
			t.Fatal("repeated imported connections")
		}
		return ids
	}
	single := variantIDs(first)
	variants := variantIDs(first, second, duplicate)
	reordered := variantIDs(second, duplicate, first)
	if len(variants) != 2 || variants["one.example.test"] == variants["two.example.test"] ||
		variants["one.example.test"] != reordered["one.example.test"] || variants["two.example.test"] != reordered["two.example.test"] {
		t.Fatal("variant IDs collided or changed when reordered")
	}
	if repeated := variantIDs(duplicate, first); len(single) != 1 || len(repeated) != 1 ||
		single["one.example.test"] != repeated["one.example.test"] {
		t.Fatal("a repeated profile changed the existing ID")
	}
}

func incyProfile(t *testing.T, native bool, mutate func([]any)) []any {
	t.Helper()
	items := make([]any, 0, 11)
	for i := 1; i <= 10; i++ {
		fixture := legacyFragmentProfile("", fmt.Sprintf("proxy-%d.example.test", i), 443,
			map[string]any{"serverName": "test.example.test", "fingerprint": "chrome"})
		proxy := fixture["outbounds"].([]any)[0].(map[string]any)
		proxy["tag"] = fmt.Sprintf("proxy-%d", i)
		if i%2 == 0 {
			delete(proxy, "proxySettings")
			proxy["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"dialerProxy": "fragment", "tcpFastOpen": false}
		}
		items = append(items, proxy)
	}
	helper := map[string]any{"tag": "fragment", "protocol": "freedom", "targetStrategy": "UseIPv4v6"}
	stream := map[string]any{"method": "raw", "security": "none", "sockopt": map[string]any{"tcpNoDelay": false, "tcpFastOpen": 256, "domainStrategy": "UseIPv6"}}
	helper["streamSettings"] = stream
	settings := map[string]any{"targetStrategy": "UseIP", "domainStrategy": "UseIPv4"}
	helper["settings"] = settings
	if native {
		stream["finalmask"] = map[string]any{
			"tcp": []any{map[string]any{"type": "fragment", "settings": map[string]any{"packets": "tlshello", "length": "16-48", "delay": "2-4"}}},
			"udp": []any{map[string]any{"type": "noise", "settings": map[string]any{"noise": []any{map[string]any{"rand": "10-20", "delay": 1}}}}},
		}
	} else {
		settings["fragment"] = map[string]any{"packets": "tlshello", "length": "16-48", "interval": "2-4"}
		settings["noises"] = []any{
			map[string]any{"type": "rand", "packet": "10-20", "delay": 1, "applyTo": "ip"},
			map[string]any{"type": "base64", "packet": " _w ", "applyTo": "all"},
		}
	}
	items = append(items, helper)
	if mutate != nil {
		mutate(items)
	}
	return items
}

func TestINCYSharedFreedomMaskImport(t *testing.T) {
	for _, variant := range []struct {
		name   string
		native bool
	}{{"legacy", false}, {"native", true}} {
		t.Run(variant.name, func(t *testing.T) {
			items := incyProfile(t, variant.native, nil)
			for _, shape := range []struct {
				name     string
				document any
			}{{"outbounds", items}, {"profile", map[string]any{"outbounds": items}},
				{"profile-array", []any{map[string]any{"outbounds": items, "remarks": "profile"}}},
				{"base64-profile", map[string]any{"outbounds": items}}} {
				t.Run(shape.name, func(t *testing.T) {
					body, err := json.Marshal(shape.document)
					if err != nil {
						t.Fatal(err)
					}
					body = append([]byte("\xef\xbb\xbf\n  "), body...)
					if shape.name == "base64-profile" {
						body = []byte(base64.RawURLEncoding.EncodeToString(body))
					}
					flat, stats, err := subscription.ParseValidated("incy", body, 10, ValidateOutbound)
					if err != nil || len(flat) != 10 || stats.Skipped() != 0 {
						t.Fatalf("flat bootstrap: got %d nodes, skipped %d, error %v", len(flat), stats.Skipped(), err)
					}
					graph, err := subscription.ParseSubscriptionGraph(t.Context(), "incy", body, ValidateOutbound, AdmitNodeOutbound)
					if err != nil || len(graph.Connections) != 10 || graph.Stats.Skipped() != 0 || graph.Validated == nil {
						t.Fatalf("graph: got %d nodes, skipped %d, error %v", len(graph.Connections), graph.Stats.Skipped(), err)
					}
					for i, connection := range graph.Connections {
						rendered, err := RenderOutbound(connection.Base)
						text := string(rendered)
						if err != nil || connection.Transit != "" || strings.Contains(text, `"dialerProxy"`) || strings.Contains(text, `"proxySettings"`) {
							t.Fatalf("node %d retained the helper dependency: %v", i, err)
						}
						for _, field := range []string{`"delay":"2-4"`, `"length":"16-48"`, `"rand":"10-20"`, `"domainStrategy":"UseIPv4v6"`, `"tcpFastOpen":256`} {
							if !strings.Contains(text, field) {
								t.Errorf("node %d lost %s", i, field)
							}
						}
						if !variant.native && !strings.Contains(text, `"packet":"/w=="`) {
							t.Errorf("node %d did not normalize legacy Base64 noise", i)
						}
						if strings.Contains(text, `"fingerprint":"chrome"`) != (i%2 == 1) {
							t.Errorf("node %d changed the effective TLS mode", i)
						}
					}
					if _, err := graph.CatalogDraft(t.Context(), "incy", RenderOutbound, AdmitOwnOutbound); err != nil {
						t.Fatal("could not prepare an executable catalog", err)
					}
					if shape.name == "profile" {
						_, n, err := subscription.PrepareManualInput(t.Context(), body, ValidateOutbound, func(ctx context.Context, body []byte) (int, error) {
							return subscription.ValidateManualGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
						})
						if err != nil || n != 10 {
							t.Fatalf("manual import: got %d nodes, error %v", n, err)
						}
					}
				})
			}
		})
	}
}

func TestINCYRejectsUnrepresentableSharedFreedom(t *testing.T) {
	for _, defect := range []string{"family-specific noise", "private redirect", "conflicting strategy", "competing masks", "nested helper chain"} {
		t.Run(defect, func(t *testing.T) {
			items := incyProfile(t, false, func(items []any) {
				helper := items[10].(map[string]any)
				settings := helper["settings"].(map[string]any)
				stream := helper["streamSettings"].(map[string]any)
				proxyStream := items[1].(map[string]any)["streamSettings"].(map[string]any)
				switch defect {
				case "family-specific noise":
					settings["noises"].([]any)[0].(map[string]any)["applyTo"] = "ipv4"
				case "private redirect":
					settings["redirect"] = "private.example.test:443"
				case "conflicting strategy":
					proxyStream["sockopt"].(map[string]any)["domainStrategy"] = "ForceIPv6"
				case "competing masks":
					proxyStream["finalmask"] = map[string]any{"tcp": []any{}}
				case "nested helper chain":
					stream["sockopt"].(map[string]any)["dialerProxy"] = "proxy-1"
				}
			})
			body, _ := json.Marshal(items)
			graph, err := subscription.ParseSubscriptionGraph(t.Context(), "incy", body, ValidateOutbound, AdmitNodeOutbound)
			if err == nil || graph.Validated != nil || strings.Contains(err.Error(), "private.example.test") {
				t.Fatal("unrepresentable input was accepted or error exposed private content", err)
			}
			if nodes, _, err := subscription.ParseValidated("incy", body, 10, ValidateOutbound); err == nil || len(nodes) > 0 {
				t.Fatal("flat import published only part of an invalid shared configuration", err)
			}
		})
	}
}

func TestINCYImportedUDPNoiseReachesWireGuardSocket(t *testing.T) {
	for _, variant := range []string{"legacy", "native"} {
		t.Run(variant, func(t *testing.T) {
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			const marker = "qa-legacy-noise"
			helper := map[string]any{"tag": "fragment", "protocol": "freedom"}
			if variant == "legacy" {
				helper["settings"] = map[string]any{"noises": []any{map[string]any{"type": "str", "packet": marker, "applyTo": "ip"}}}
			} else {
				helper["streamSettings"] = map[string]any{"finalmask": map[string]any{"udp": []any{map[string]any{
					"type": "noise", "settings": map[string]any{"noise": []any{map[string]any{"type": "str", "packet": marker}}},
				}}}}
			}
			body, err := json.Marshal([]any{map[string]any{
				"tag": "wg", "protocol": "wireguard", "streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "fragment"}},
				"settings": map[string]any{"secretKey": "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "address": []any{"10.0.0.2/32"}, "noKernelTun": true,
					"peers": []any{map[string]any{"publicKey": "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint": socket.LocalAddr().String(), "allowedIPs": []any{"192.0.2.0/24"}}}},
			}, helper})
			if err != nil {
				t.Fatal(err)
			}
			graph, err := subscription.ParseSubscriptionGraph(t.Context(), "incy", body, ValidateOutbound, AdmitNodeOutbound)
			if err != nil || len(graph.Connections) != 1 || graph.Stats.Skipped() != 0 {
				t.Fatal("WireGuard import did not produce one usable masked connection", err)
			}
			outbound, err := RenderOutbound(graph.Connections[0].Base)
			if err != nil {
				t.Fatal(err)
			}
			local := freePort(t)
			instance, err := core.StartInstance("json", fmt.Appendf(nil,
				`{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"http"}],"outbounds":[%s]}`,
				local, outbound))
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", local)})}
			defer transport.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://192.0.2.1:80/", nil)
			go func() {
				if response, err := (&http.Client{Transport: transport}).Do(request); err == nil {
					defer response.Body.Close()
					_, _ = io.Copy(io.Discard, response.Body)
				}
			}()
			_ = socket.SetReadDeadline(time.Now().Add(6 * time.Second))
			packet := make([]byte, 2048)
			if n, _, err := socket.ReadFrom(packet); err != nil || string(packet[:n]) != marker {
				t.Fatal("did not receive configured UDP noise before opening WireGuard", err)
			}
			if n, _, err := socket.ReadFrom(packet); err != nil || n != 148 || packet[0] != 1 {
				t.Fatalf("expected a WireGuard handshake after the noise packet, received %d bytes: %v", n, err)
			}
		})
	}
}
