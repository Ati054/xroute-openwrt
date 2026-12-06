package xray

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestAdvancedVLESSShareCompilesWithoutLosingOptions(t *testing.T) {
	const uuid = "11111111-1111-1111-1111-111111111111"
	const mask = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"80-120","interval":"1-2"}}]}`
	const extra = `{"headers":{"X-Purpose":"PRIVATE-HTTP-HEADER"},"xPaddingBytes":"200-500","noGRPCHeader":true,"xmux":{"maxConnections":"1-3"},"downloadSettings":{"address":"down.example.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"down.example.test"},"xhttpSettings":{"path":"/downloads"}}}`
	ech := shareTestECH()
	pq := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	for _, tc := range []struct {
		name, network string
		query         url.Values
		want          []string
	}{
		{"post-quantum", "tcp", url.Values{"encryption": {pq}}, []string{pq}},
		{"extended-XHTTP", "xhttp", url.Values{"type": {"xhttp"}, "extra": {extra}, "mode": {"stream-up"}, "host": {"up.example.test"}, "path": {"/upload"}, "fm": {mask}, "ech": {ech}}, []string{ech, "up.example.test", "/upload", "headers", "PRIVATE-HTTP-HEADER", "noGRPCHeader", "maxConnections", "downloadSettings", "/downloads", "finalmask", "fragment"}},
		{"mKCP", "mkcp", url.Values{"type": {"kcp"}, "mtu": {"1350"}, "tti": {"20"}}, []string{`"mtu":1350`, `"tti":20`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.query.Set("security", "tls")
			link := url.URL{Scheme: "vless", User: url.User(uuid), Host: "server.example.test:443", RawQuery: tc.query.Encode(), Fragment: tc.name}
			verify := func(t *testing.T, body []byte) {
				t.Helper()
				nodes, stats, err := subscription.ParseValidated("share", body, 1, ValidateOutbound)
				if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
					t.Fatalf("import failed: %v %+v", err, stats)
				}
				if nodes[0].Transport != tc.network {
					t.Fatalf("catalog transport %q, want %q", nodes[0].Transport, tc.network)
				}
				body, err = RenderOutbound(nodes[0])
				if err != nil {
					t.Fatal(err)
				}
				for _, want := range tc.want {
					if !strings.Contains(string(body), want) {
						t.Fatalf("compiled definition lost %q", want)
					}
				}
				serialized, err := json.Marshal(nodes[0])
				if err != nil || strings.Contains(string(serialized), "PRIVATE-HTTP-HEADER") || strings.Contains(string(serialized), pq) {
					t.Fatal("advanced parameters leaked to public node JSON", err)
				}
			}
			verify(t, []byte(link.String()))
			if _, count, err := subscription.PrepareManualInput(t.Context(), []byte(link.String()), ValidateOutbound); err != nil || count != 1 {
				t.Fatalf("manual input rejected share link: %v, count %d", err, count)
			}
		})
	}
}

func TestAdvancedVLESSShareRejectsAmbiguousOrUnsupportedData(t *testing.T) {
	const prefix = "vless://11111111-1111-1111-1111-111111111111@example.test:443?"
	valid := prefix + "security=tls#valid"
	for _, test := range []struct {
		name, query string
	}{
		{"invalid PQ", "encryption=mlkem768x25519plus.native.0rtt.bad-key&security=tls"},
		{"duplicate extra", "type=xhttp&extra=%7B%7D&extra=%7B%7D"},
		{"invalid legacy header", "type=kcp&headerType=unknown"},
		{"invalid mKCP interval", "type=kcp&tti=0"},
		{"wrong security for ECH", "security=none&ech=" + url.QueryEscape(shareTestECH())},
		{"invalid ECH list", "security=tls&ech=not-a-list"},
		{"unknown XHTTP option", "type=xhttp&extra=" + url.QueryEscape(`{"notSupported":true}`)},
		{"duplicate XHTTP key", "type=xhttp&extra=" + url.QueryEscape(`{"xPaddingBytes":"10-30","xPaddingBytes":"40-50"}`)},
		{"nested local identity", "type=xhttp&extra=" + url.QueryEscape(`{"downloadSettings":{"tlsSettings":{"certificates":[{"certificateFile":"/etc/xray/local.crt"}]}}}`)},
		{"unknown transit", "type=xhttp&extra=" + url.QueryEscape(`{"downloadSettings":{"sockopt":{"dialerProxy":"unknown"}}}`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes, stats, err := subscription.ParseValidated("share", []byte(prefix+test.query+"\n"+valid), 2, ValidateOutbound)
			if err != nil || len(nodes) != 1 || nodes[0].Label != "valid" || stats.Invalid != 1 {
				t.Fatalf("invalid node affected its valid sibling: nodes=%d stats=%+v err=%v", len(nodes), stats, err)
			}
		})
	}
}

func TestXDriveWebDAVNeedsNativeTemplateAndVLESSEncryption(t *testing.T) {
	const uuid = "11111111-1111-1111-1111-111111111111"
	pq := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	valid := `{"protocol":"vless","settings":{"address":"dav.example.test","port":443,"id":"` + uuid + `","encryption":"` + pq + `"},
		"mux":{"enabled":true},"streamSettings":{"network":"xdrive","security":"tls","xdriveSettings":{
		"service":"template","remoteFolder":"fixture","template":{"flatten":true,
		"put":{"method":"PUT","url":"https://dav.example.test/{folder}/{name}"},
		"get":{"method":"GET","url":"https://dav.example.test/{folder}/{name}"},
		"list":{"method":"PROPFIND","url":"https://dav.example.test/{folder}/","headers":{"Depth":"1"},"namesRegex":"<href>([^<]+)</href>"},
		"delete":{"method":"DELETE","url":"https://dav.example.test/{folder}/{name}"}}}}}`
	if _, count, err := subscription.PrepareManualInput(t.Context(), []byte(valid), ValidateOutbound); err != nil || count != 1 {
		t.Fatal("native XDRIVE WebDAV template was not admitted", count, err)
	}
	bad := []string{
		strings.Replace(valid, `"service":"template"`, `"service":"webdav"`, 1),
		strings.Replace(valid, pq, "none", 1),
		"vless://" + uuid + "@dav.example.test:443?type=xdrive&encryption=" + pq + "&extra=" + url.QueryEscape(`{"service":"template"}`),
		"warp://example.test/",
	}
	for _, body := range bad {
		if _, count, err := subscription.PrepareManualInput(t.Context(), []byte(body), ValidateOutbound); err == nil || count != 0 {
			t.Fatal("unsupported or incomplete XDRIVE/WARP input was accepted")
		}
	}
}

func TestStructuredECHTranslatesBothExplicitListFormats(t *testing.T) {
	const uuid = "11111111-1111-1111-1111-111111111111"
	data, err := base64.StdEncoding.DecodeString(shareTestECH())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: data}))), "\n")
	pemJSON, err := json.Marshal(lines)
	if err != nil {
		t.Fatal(err)
	}
	bodies := []string{
		fmt.Sprintf("proxies:\n  - {name: ECH, type: vless, server: example.test, port: 443, uuid: %s, tls: true, ech-opts: {enable: true, config: %q}}", uuid, shareTestECH()),
		fmt.Sprintf(`{"outbounds":[{"tag":"ECH","type":"vless","server":"example.test","server_port":443,"uuid":"%s","tls":{"enabled":true,"ech":{"enabled":true,"config":%s}}}]}`, uuid, pemJSON),
	}
	for i, body := range bodies {
		nodes, stats, err := subscription.ParseValidated("structured", []byte(body), 1, ValidateOutbound)
		if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
			t.Fatalf("fixture %d: import failed: %v %+v", i, err, stats)
		}
		rendered, err := RenderOutbound(nodes[0])
		if err != nil || !strings.Contains(string(rendered), `"echConfigList":"`+shareTestECH()+`"`) {
			t.Fatalf("fixture %d did not preserve the ECH list: %v", i, err)
		}
	}
}

func TestHysteriaSharePortHoppingCompiles(t *testing.T) {
	tests := []struct {
		name, body, ports, interval string
		basePort                    int
		obfs                        bool
	}{
		{"legacy mport", "hy2://secret@example.test:443?mport=20000-30000&hop-interval=12&obfs=salamander&obfs-password=fixture", "20000-30000", "12", 20000, true},
		{"IPv6 multi-port authority", "hysteria2://secret@[2001:db8::1]:21000,22000-22010/?sni=example.test", "21000,22000-22010", "30", 21000, false},
		{"IPv6 colon range in authority", "hy2://fixture@[2001:db8::1]:24000:24010,24443", "24000-24010,24443", "30", 24000, false},
		{"DNS colon range in authority", "hy2://fixture@example.test:24000:24010", "24000-24010", "30", 24000, false},
		{"Mihomo range", "proxies:\n  - {name: HY2, type: hysteria2, server: example.test, port: 443, ports: '31000:31003,443', hop-interval: '5-11', password: fixture}", "31000-31003,443", "5-11", 31000, false},
		{"single legacy port", "hy2://secret@example.test:443?mport=8443", "", "", 8443, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodes, stats, err := subscription.ParseValidated("share", []byte(tt.body), 1, ValidateOutbound)
			if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
				t.Fatalf("import failed: %v %+v", err, stats)
			}
			rendered, err := RenderOutbound(nodes[0])
			if err != nil || nodes[0].Port != tt.basePort {
				t.Fatalf("expected original first target port %d, got %d (%v)", tt.basePort, nodes[0].Port, err)
			}
			data := string(rendered)
			hopAt := strings.Index(data, `"type":"udphop"`)
			if tt.ports != "" && (hopAt < 0 || !strings.Contains(data, `"remotePorts":"`+tt.ports+`"`) || !strings.Contains(data, `"interval":"`+tt.interval+`"`)) {
				t.Fatal("compiled hop configuration differs from the source")
			}
			if tt.ports == "" && hopAt >= 0 {
				t.Fatal("a single port must not hop")
			}
			obfsAt := strings.Index(data, `"type":"salamander"`)
			if tt.obfs && (obfsAt < 0 || obfsAt >= hopAt) {
				t.Fatal("hopping must wrap Salamander")
			}
		})
	}
	for _, query := range []string{"mport=30000-20000", "ports=0-100", "mport=65536", "mport=20000-30000&hop-interval=4", "mport=20000-30000&ports=20001-30000"} {
		if _, _, err := subscription.ParseValidated("share", []byte("hy2://secret@example.test:443?"+query), 1, ValidateOutbound); err == nil {
			t.Errorf("accepted invalid hopping parameters %q", query)
		}
	}
}

func shareTestECH() string {
	// An ECHConfigList with a synthetic X25519 public key and example SNI.
	payload := []byte{0, 71, 0xfe, 0x0d, 0, 67, 1, 0, 0x20, 0, 32}
	payload = append(payload, bytes.Repeat([]byte{1}, 32)...)
	payload = append(payload, 0, 4, 0, 1, 0, 1, 0, 16)
	payload = append(payload, []byte("pub.example.test")...)
	payload = append(payload, 0, 0)
	payload[1] = byte(len(payload) - 2)
	payload[5] = byte(len(payload) - 6)
	return base64.StdEncoding.EncodeToString(payload)
}
