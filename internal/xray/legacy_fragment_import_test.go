package xray

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/xtls/xray-core/core"
)

func legacyFragmentProfile(name, address string, port int, tls map[string]any) map[string]any {
	return map[string]any{
		"remarks": name,
		"outbounds": []any{
			map[string]any{
				"tag": "proxy", "protocol": "vless",
				"settings": map[string]any{"address": address, "port": port, "id": "11111111-1111-4111-8111-111111111111", "encryption": "none"},
				"streamSettings": map[string]any{
					"network": "tcp", "security": "tls", "tlsSettings": tls,
					"tcpSettings": map[string]any{"header": map[string]any{"type": "none"}},
				},
				"proxySettings": map[string]any{"tag": "fragment"},
			},
			map[string]any{
				"tag": "fragment", "protocol": "freedom",
				"settings": map[string]any{
					"domainStrategy": "UseIP",
					"fragment":       map[string]any{"packets": "tlshello", "length": "20", "interval": 0, "maxSplit": "3"},
				},
			},
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
	}
}

func TestLegacyFragmentImportScopesLocalHelpers(t *testing.T) {
	makeProfile := func(name string) map[string]any {
		return legacyFragmentProfile(name, name+".example.test", 443, map[string]any{"serverName": "fixture.example.test", "fingerprint": "chrome"})
	}
	profiles := []any{makeProfile("one"), makeProfile("two")}
	primary := profiles[0].(map[string]any)["outbounds"].([]any)[0].(map[string]any)
	primary["proxySettings"].(map[string]any)["transportLayer"] = true
	body, err := json.Marshal(profiles)
	if err != nil {
		t.Fatal(err)
	}
	flat, stats, err := subscription.ParseValidated("fixture", body, 16, ValidateOutbound)
	if err != nil || len(flat) != 2 || stats.Skipped() != 0 || flat[0].Label != "one" || flat[1].Label != "two" {
		t.Fatal("the flat importer did not admit the two local profiles", err)
	}
	parse := func(body []byte) subscription.ImportedGraph {
		t.Helper()
		graph, err := subscription.ParseSubscriptionGraph(t.Context(), "fixture", body, ValidateOutbound, AdmitNodeOutbound)
		if err != nil || len(graph.Connections) != 2 || len(graph.Pools) != 0 || graph.Stats.Skipped() != 0 {
			t.Fatal("legacy profiles failed to import as two usable nodes", err)
		}
		return graph
	}
	graph := parse(body)
	for i, connection := range graph.Connections {
		if connection.Transit != "" || connection.Name != []string{"one", "two"}[i] {
			t.Fatal("local fragment helper became part of the public route")
		}
		rendered, err := RenderOutbound(connection.Base)
		if err != nil {
			t.Fatal(err)
		}
		text := string(rendered)
		if !strings.Contains(text, `"settings":{"delay":"0","length":"20","maxSplit":"3","packets":"tlshello"}`) ||
			!strings.Contains(text, `"domainStrategy":"UseIP"`) || strings.Contains(text, "proxySettings") ||
			strings.Contains(text, "dialerProxy") || strings.Contains(text, `"fingerprint":"chrome"`) != (i == 0) {
			t.Fatal("native conversion did not preserve the effective TLS transport")
		}
	}
	reversed, _ := json.Marshal([]any{profiles[1], profiles[0]})
	if other := parse(reversed); graph.Connections[0].ID != other.Connections[1].ID || graph.Connections[1].ID != other.Connections[0].ID {
		t.Fatal("reordering profiles changed stable identities")
	}
}

func TestLegacyFragmentImportRejectsUnrepresentableHelpers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(map[string]any, map[string]any, map[string]any)
	}{
		{"missing local tag", func(_, proxy, _ map[string]any) {
			proxy["proxySettings"] = map[string]any{"tag": "elsewhere"}
		}},
		{"redirect", func(_, _, helper map[string]any) {
			helper["settings"].(map[string]any)["redirect"] = "private.example.test:443"
		}},
		{"socket mark", func(_, _, helper map[string]any) {
			helper["streamSettings"] = map[string]any{"sockopt": map[string]any{"mark": 255}}
		}},
		{"zero split", func(_, _, helper map[string]any) {
			helper["settings"].(map[string]any)["fragment"].(map[string]any)["length"] = "0-1"
		}},
		{"ambiguous mode", func(_, proxy, _ map[string]any) {
			proxy["proxySettings"].(map[string]any)["transportLayer"] = "true"
		}},
		{"application-level WebSocket", func(_, proxy, _ map[string]any) {
			proxy["streamSettings"].(map[string]any)["network"] = "ws"
		}},
		{"existing TCP mask", func(_, proxy, _ map[string]any) {
			proxy["streamSettings"].(map[string]any)["finalmask"] = map[string]any{"tcp": []any{}}
		}},
		{"helper again selected as an exit", func(profile, _, helper map[string]any) {
			profile["proxy-groups"] = []any{map[string]any{"name": "pool", "type": "select", "proxies": []any{helper["tag"]}}}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			profile := legacyFragmentProfile("legacy", "fixture.example.test", 443, nil)
			outbounds := profile["outbounds"].([]any)
			tt.change(profile, outbounds[0].(map[string]any), outbounds[1].(map[string]any))
			// Make a valid TLS object before testing admission.
			stream := outbounds[0].(map[string]any)["streamSettings"].(map[string]any)
			stream["tlsSettings"] = map[string]any{"serverName": "fixture.example.test"}
			body, _ := json.Marshal(profile)
			_, err := subscription.ParseSubscriptionGraph(t.Context(), "fixture", body, ValidateOutbound, AdmitNodeOutbound)
			if err == nil || strings.Contains(err.Error(), "private.example.test") {
				t.Fatal("invalid helper was accepted or leaked its destination")
			}
			array, _ := json.Marshal([]any{profile})
			if _, err := subscription.ParseSubscriptionGraph(t.Context(), "fixture", array, ValidateOutbound, AdmitNodeOutbound); err == nil {
				t.Fatal("invalid helper was accepted in a full profile array")
			}
			if _, _, err := subscription.ParseValidated("fixture", array, 16, ValidateOutbound); err == nil {
				t.Fatal("invalid helper was accepted by the offline importer")
			}
		})
	}
}

func TestLegacyXrayDetourRemainsScopedAndCannotFallBackToDirect(t *testing.T) {
	const entry = `{"tag":"entry","protocol":"socks","settings":{"address":"entry.example.test","port":1080}}`
	const exit = `{"tag":"exit","protocol":"vless","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}`
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reality := fmt.Sprintf(`,"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"fixture.example.test","fingerprint":"chrome","publicKey":%q,"shortId":"0011223344556677"}}`,
		base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
	for _, check := range []struct {
		name, link, stream string
		valid              bool
	}{
		{"implicit raw", `,"proxySettings":{"tag":"entry"}`, "", true},
		{"implicit raw REALITY", `,"proxySettings":{"tag":"entry"}`, reality, true},
		{"explicit application-layer TCP REALITY", `,"proxySettings":{"tag":"entry","transportLayer":false}`, strings.Replace(reality, `"raw"`, `"tcp"`, 1), true},
		{"application-layer WebSocket REALITY", `,"proxySettings":{"tag":"entry"}`, strings.Replace(reality, `"raw"`, `"ws"`, 1), false},
		{"escaped and raw", `,"proxy\u0053ettings":{"tag":"entry"}`, "", true},
		{"socket WebSocket", `,"proxySettings":{"tag":"entry","transportLayer":true}`, `,"streamSettings":{"network":"ws","wsSettings":{"path":"/ws"}}`, true},
		{"legacy WebSocket", `,"proxySettings":{"tag":"entry"}`, `,"streamSettings":{"network":"ws"}`, false},
		{"wrong scope", `,"proxySettings":{"tag":"missing"}`, "", false},
		{"competing transit", `,"proxySettings":{"tag":"entry"}`, `,"streamSettings":{"sockopt":{"dialerProxy":"another"}}`, false},
	} {
		t.Run(check.name, func(t *testing.T) {
			body := []byte(`[{"outbounds":[` + entry + "," + exit + check.link + check.stream + `}]}]`)
			graph, err := subscription.ParseSubscriptionGraph(t.Context(), "fixture", body, ValidateOutbound, AdmitNodeOutbound)
			if !check.valid {
				if err == nil || graph.Validated != nil {
					t.Fatal("invalid transit was admitted", err)
				}
				return
			}
			if err != nil || len(graph.Connections) != 2 || graph.Connections[1].Transit != graph.Connections[0].ID {
				t.Fatal("scoped transit was lost", err)
			}
			if strings.Contains(check.name, "REALITY") {
				out, err := RenderOutbound(graph.Connections[1].Base)
				if err != nil || !strings.Contains(string(out), `"security":"reality"`) ||
					!strings.Contains(string(out), `"fingerprint":"chrome"`) || strings.Contains(string(out), "proxySettings") {
					t.Fatal("converted detour lost REALITY or retained the legacy dispatcher", err)
				}
			}
			if _, _, err := subscription.ParseValidated("fixture", body, 16, ValidateOutbound); !subscription.RequiresConnectionGraph(err) {
				t.Fatal("flat import must never publish dependent nodes", err)
			}
			_, count, err := subscription.PrepareManualInput(t.Context(), body, ValidateOutbound, func(ctx context.Context, body []byte) (int, error) {
				return subscription.ValidateManualGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
			})
			if err != nil || count != 2 {
				t.Fatal("manual import did not retain both hops", err)
			}
		})
	}
}

func TestImportedLegacyFragmentTLSRecordsAndTraffic(t *testing.T) {
	for _, security := range []string{"tls", "reality"} {
		for _, native := range []bool{false, true} {
			label := security + "/legacy"
			if native {
				label = security + "/native-dialer"
			}
			t.Run(label, func(t *testing.T) { checkImportedLegacyFragment(t, security, native) })
		}
	}
}

func checkImportedLegacyFragment(t *testing.T, security string, native bool) {
	t.Helper()
	const payload = "local VLESS fixture"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, payload) }))
	defer origin.Close()
	tls, pin := ownedTunnelTLS(t)
	serverStream := map[string]any{"network": "raw", "security": "tls", "tlsSettings": tls}
	clientSettings := map[string]any{"serverName": "localhost", "pinnedPeerCertSha256": pin}
	if security == "reality" {
		fallback := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
		fallback.EnableHTTP2 = true
		fallback.StartTLS()
		defer fallback.Close()
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serverStream = map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
			"target": fallback.Listener.Addr().String(), "privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()),
			"serverNames": []string{"localhost"}, "shortIds": []string{"0011223344556677"},
		}}
		clientSettings = map[string]any{"serverName": "localhost", "fingerprint": "chrome",
			"publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), "shortId": "0011223344556677"}
	}
	serverPort := freePort(t)
	serverJSON, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": serverPort, "protocol": "vless",
			"settings":       map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": "11111111-1111-4111-8111-111111111111"}}},
			"streamSettings": serverStream,
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{
			map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": origin.Listener.Addr().(*net.TCPAddr).Port},
		}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.StartInstance("json", serverJSON)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	wire, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	type observation struct {
		lengths []int
		err     error
	}
	records := make(chan observation, 1)
	go func() {
		conn, err := wire.Accept()
		if err != nil {
			records <- observation{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
		upstream, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", serverPort), 3*time.Second)
		if err != nil {
			records <- observation{err: err}
			return
		}
		defer upstream.Close()
		reader := bufio.NewReader(conn)
		lengths := make([]int, 0, 3)
		for len(lengths) < 3 {
			header, err := reader.Peek(5)
			if err != nil || header[0] != 22 {
				records <- observation{err: fmt.Errorf("expected three TLS handshake records: %v", err)}
				return
			}
			length := int(binary.BigEndian.Uint16(header[3:5]))
			if _, err := io.CopyN(upstream, reader, int64(5+length)); err != nil {
				records <- observation{err: err}
				return
			}
			lengths = append(lengths, length)
		}
		records <- observation{lengths: lengths}
		downstream := make(chan struct{})
		go func() {
			_, _ = io.Copy(conn, upstream)
			_ = conn.(*net.TCPConn).CloseWrite()
			close(downstream)
		}()
		_, _ = io.Copy(upstream, reader)
		_ = upstream.(*net.TCPConn).CloseWrite()
		<-downstream
	}()

	profile := legacyFragmentProfile("legacy", "127.0.0.1", wire.Addr().(*net.TCPAddr).Port, clientSettings)
	items := profile["outbounds"].([]any)
	primary := items[0].(map[string]any)
	stream := primary["streamSettings"].(map[string]any)
	if security == "reality" {
		stream["security"], stream["realitySettings"] = "reality", clientSettings
		delete(stream, "tlsSettings")
	}
	if native {
		delete(primary, "proxySettings")
		stream["sockopt"] = map[string]any{"dialerProxy": "fragment"}
		helper := items[1].(map[string]any)
		delete(helper["settings"].(map[string]any), "fragment")
		helper["streamSettings"] = map[string]any{"network": "raw", "security": "none", "finalmask": map[string]any{
			"tcp": []any{map[string]any{"type": "fragment", "settings": map[string]any{
				"packets": "tlshello", "length": "20", "delay": "0", "maxSplit": "3",
			}}},
		}}
	}
	data, err := json.Marshal([]any{profile})
	if err != nil {
		t.Fatal(err)
	}
	ref, count, err := subscription.PrepareManualInput(t.Context(), data, ValidateOutbound, func(ctx context.Context, body []byte) (int, error) {
		return subscription.ValidateManualGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
	})
	if err != nil || count != 1 {
		t.Fatal("legacy profile did not pass the manual input path", err)
	}
	graph, err := subscription.ParseSubscriptionGraph(t.Context(), "fixture", ref, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 1 {
		t.Fatal("stored profile did not load", err)
	}
	outbound, err := RenderOutbound(graph.Connections[0].Base)
	if err != nil {
		t.Fatal(err)
	}
	if security == "reality" && !strings.Contains(string(outbound), `"fingerprint":"chrome"`) {
		t.Fatal("the imported REALITY outbound dropped its fingerprint")
	}
	clientPort := freePort(t)
	clientJSON, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []map[string]any{{"listen": "127.0.0.1", "port": clientPort, "protocol": "http"}},
		"outbounds": []json.RawMessage{outbound},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := core.StartInstance("json", clientJSON)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", clientPort)}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil)
	response, err := (&http.Client{Transport: transport}).Do(req)
	select {
	case seen := <-records:
		if seen.err != nil || len(seen.lengths) != 3 || seen.lengths[0] != 20 || seen.lengths[1] != 20 || seen.lengths[2] <= 20 {
			t.Fatal("unexpected TLS record boundaries", seen.lengths, seen.err)
		}
	case <-ctx.Done():
		t.Fatal("no TLS handshake records observed", err)
	}
	if err != nil {
		t.Fatal("VLESS request failed", err)
	}
	defer response.Body.Close()
	actual, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(actual) != payload {
		t.Fatal("fixture did not return the local origin response", response.StatusCode, err)
	}
}
