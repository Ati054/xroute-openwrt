package xray

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestNativeGraphManualImportSupportsVLESSVnext(t *testing.T) {
	const profile = `{
  "outbounds": [
    {"tag":"Graph Exit B","protocol":"vless","settings":{"vnext":[{"address":"10.231.76.12","port":1080,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none","sockopt":{"dialerProxy":"Graph Transit A"}}},
    {"tag":"Graph Transit A","protocol":"vless","settings":{"vnext":[{"address":"10.0.2.2","port":31724,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}}
  ]
}`
	ctx := t.Context()
	graph, err := subscription.ParseConnectionGraphAdmitted(ctx, "native-test", []byte(profile), ValidateOutbound, AdmitNodeOutbound)
	if err != nil {
		t.Fatal("Xray VLESS graph was not admitted", err)
	}
	if len(graph.Connections) != 2 || graph.Connections[0].Transit != graph.Connections[1].ID {
		t.Fatal("graph lost the VLESS transit reference")
	}
	admit := func(ctx context.Context, body []byte) (int, error) {
		return subscription.ValidateManualGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
	}
	_, count, err := subscription.PrepareManualInput(ctx, []byte(profile), ValidateOutbound, admit)
	if err != nil || count != 2 {
		t.Fatal("ordinary input import could not save the admitted VLESS graph", err)
	}
	t.Run("configuration upload", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("private input storage requires Unix modes")
		}
		const token = "76767676767676767676767676767676"
		uploadRoot := t.TempDir()
		inputRoot := filepath.Join(t.TempDir(), "inputs")
		slot := filepath.Join(uploadRoot, "xroute-input-"+token)
		if err := os.WriteFile(slot, []byte(profile), 0600); err != nil {
			t.Fatal(err)
		}
		ref, counts, err := subscription.ImportConfigurationUpload(ctx, uploadRoot, inputRoot, token, ValidateOutbound, func(ctx context.Context, body []byte) (subscription.ManualInputCounts, error) {
			return subscription.ValidateManualFileGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
		})
		if err != nil || !ref.Valid() || counts.Nodes != 2 || counts.Skipped != 0 {
			t.Fatal("uploaded native two-hop profile was not stored intact", counts, err)
		}
		stored, err := subscription.ReadInput(ctx, inputRoot, ref)
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := subscription.ParseConnectionGraphAdmitted(ctx, "uploaded", stored, ValidateOutbound, AdmitNodeOutbound)
		if err != nil || len(resolved.Connections) != 2 || resolved.Connections[0].Transit != resolved.Connections[1].ID {
			t.Fatal("uploaded native two-hop profile lost its transit on reload", err)
		}
	})
}

func TestNativeImportRejectsRouterSocketControls(t *testing.T) {
	ctx := t.Context()
	for _, stream := range []string{
		`{"network":"tcp","sockopt":{"customSockopt":[]}}`,
		`{"network":"xhttp","xhttpSettings":{"downloadSettings":{"network":"xhttp","sockopt":{"CUSTOMSOCKOPT":[]}}}}`,
	} {
		definition := []byte(`{"protocol":"socks","settings":{"address":"proxy.example.test","port":1080},"streamSettings":` + stream + `}`)
		if _, _, err := subscription.PrepareManualInput(ctx, definition, ValidateOutbound); err == nil {
			t.Fatal("imported connection obtained router-owned socket controls")
		}
		if _, err := AdmitOwnOutbound(ctx, definition); err == nil {
			t.Fatal("catalog admitted router-owned socket controls")
		}
	}
}

func TestManualGraphUploadAdmitsCompleteDocumentWithPinnedCore(t *testing.T) {
	ctx := t.Context()
	const token = "abababababababababababababababab"
	uploadRoot := t.TempDir()
	inputRoot := filepath.Join(t.TempDir(), "inputs")
	slot := filepath.Join(uploadRoot, "xroute-input-"+token)
	admit := func(ctx context.Context, body []byte) (int, error) {
		return subscription.ValidateManualGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
	}
	writeSlot := func(body string) {
		t.Helper()
		if err := os.WriteFile(slot, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const profile = `proxies:
  - {name: Transit, type: socks5, server: transit.example.test, port: 1080}
  - {name: Exit, type: socks5, server: exit.example.test, port: 1080, dialer-proxy: Transit, username: user, password: GRAPH-PRIVATE}
proxy-groups:
  - {name: Choice, type: select, proxies: [Transit, Exit], default-selected: Exit}
`
	writeSlot(profile)
	ref, count, err := subscription.ImportUpload(ctx, uploadRoot, inputRoot, token, ValidateOutbound, admit)
	if err != nil || count != 2 || !ref.Valid() {
		t.Fatal("full graph upload was rejected", err, count)
	}
	if _, err := os.Lstat(slot); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful upload slot was not consumed", err)
	}
	stored, err := subscription.ReadInput(ctx, inputRoot, ref)
	if err != nil || string(stored) != profile {
		t.Fatal("private upload lost graph dependencies or group settings", err)
	}
	graph, err := subscription.ParseConnectionGraphAdmitted(ctx, "proof", stored, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 2 || len(graph.Pools) != 1 || graph.Connections[1].Transit != graph.Connections[0].ID ||
		graph.Pools[0].Options.Preferred != graph.Connections[1].ID {
		t.Fatal("stored input did not preserve executable connection graph", err)
	}
	writeSlot(strings.Replace(profile, "dialer-proxy: Transit", "dialer-proxy: GRAPH-PRIVATE", 1))
	badRef, count, err := subscription.ImportUpload(ctx, uploadRoot, inputRoot, token, ValidateOutbound, admit)
	if err == nil || badRef != "" || count != 0 || strings.Contains(err.Error(), "GRAPH-PRIVATE") {
		t.Fatal("invalid graph was saved or leaked its data")
	}
	if _, err := os.Lstat(slot); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed upload slot was not consumed", err)
	}
	entries, err := os.ReadDir(inputRoot)
	if err != nil || len(entries) != 1 || entries[0].Name() != string(ref) {
		t.Fatal("failed graph upload changed private input storage", err)
	}
}

func TestNativeAdvancedConnectionsPreserveSecretsAndCompile(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	fixtures := []string{
		`{"tag":"XDRIVE DE","protocol":"vless","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"network":"xdrive","security":"tls","tlsSettings":{"serverName":"www.googleapis.com"},"xdriveSettings":{"service":"google-drive","remoteFolder":"shared-folder","secrets":["client-id","client-secret","NATIVE-PRIVATE"]}}}`,
		`{"tag":"MASQUE H2","protocol":"masque","settings":{"address":"masque.example.test","port":443},"streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"masque.example.test","alpn":["h2"]},"masqueSettings":{"user":"user","pass":"NATIVE-PRIVATE"}}}`,
		`{"tag":"WG","protocol":"wireguard","settings":{"secretKey":"` + key + `","address":["172.16.0.2/32"],"peers":[{"endpoint":"wg.example.test:2408","publicKey":"` + key + `","allowedIPs":["0.0.0.0/0","::/0"]}]}}`,
		`{"tag":"mKCP","protocol":"vless","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"network":"mkcp","kcpSettings":{"mtu":1350,"tti":20,"uplinkCapacity":5,"downlinkCapacity":20,"congestion":false}}}`,
	}
	for i, fixture := range fixtures {
		if i == 0 {
			encryption := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
			fixture = strings.Replace(fixture, `"encryption":"none"`, `"encryption":"`+encryption+`"`, 1)
			fixture = strings.Replace(fixture, `"network":"xdrive"`, `"method":"XDRIVE","network":"tcp"`, 1)
			fixture = strings.TrimSuffix(fixture, "}") + `,"mux":{"enabled":true}}`
		}
		feed := []byte(`{"outbounds":[` + fixture + `]}`)
		if _, count, err := subscription.PrepareManualInput(t.Context(), []byte(fixture), ValidateOutbound); err != nil || count != 1 {
			t.Fatalf("native fixture %d cannot be imported independently: %v", i, err)
		}
		nodes, stats, err := subscription.ParseValidated("native", feed, 10, nil)
		if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
			t.Fatalf("fixture %d: %v %+v", i, err, stats)
		}
		node := nodes[0]
		if i == 0 && node.Transport != "xdrive" {
			t.Fatalf("catalog transport disagrees with core transport: %q", node.Transport)
		}
		if err := ValidateOutbound(node); err != nil {
			t.Fatalf("synthetic native fixture %d rejected by core: %v", i, err)
		}
		if node.Label == "" {
			t.Fatal("native label lost")
		}
		public, _ := json.Marshal(node)
		if strings.Contains(string(public), "NATIVE-PRIVATE") || strings.Contains(string(public), key) {
			t.Fatal("native credential in public catalog")
		}
		definition, err := RenderOutbound(node)
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 && !strings.Contains(string(definition), "NATIVE-PRIVATE") {
			t.Fatal("native settings lost")
		}
		reconciled, _, err := catalog.Reconcile("native", nil, nodes)
		if err != nil {
			t.Fatal(err)
		}
		store := generation.Store{Root: t.TempDir()}
		id, err := store.StageIndexed(t.Context(), reconciled, RenderOutbound)
		if err != nil {
			t.Fatal(err)
		}
		metadata, err := store.LoadMetadata(id)
		if err != nil || len(metadata) != 1 {
			t.Fatal("native catalog reload failed", err)
		}
		restored, err := RenderOutbound(metadata[0])
		if err != nil || !bytes.Equal(definition, restored) {
			t.Fatal("native profile changed after private storage", err)
		}
	}
}

func TestNativeMASQUEWARPImportPreservesSNIAndHTTPAuthority(t *testing.T) {
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, err := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCredential := base64.StdEncoding.EncodeToString(clientDER)
	serverPin := base64.StdEncoding.EncodeToString(serverDER)

	for _, alpn := range []string{"h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			profile := fmt.Sprintf(`{
				"protocol":"masque",
				"settings":{"address":"192.0.2.6","port":443},
				"streamSettings":{
					"network":"masque","security":"tls",
					"tlsSettings":{"serverName":"consumer-masque.cloudflareclient.com","alpn":[%q]},
					"masqueSettings":{"host":"cloudflareaccess.com","warp":{
						"privateKey":%q,"publicKey":%q,"address":["172.16.0.2/32"]
					}}
				}
			}`, alpn, clientCredential, serverPin)
			_, count, err := subscription.PrepareManualInput(t.Context(), []byte(profile), ValidateOutbound)
			if err != nil || count != 1 {
				t.Fatalf("could not import WARP profile: count=%d err=%v", count, err)
			}
			feed := []byte(`{"outbounds":[` + profile + `]}`)
			nodes, _, err := subscription.ParseValidated("warp", feed, 1, ValidateOutbound)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("could not parse WARP profile: %v", err)
			}
			public, err := json.Marshal(nodes[0])
			if err != nil || bytes.Contains(public, []byte(clientCredential)) {
				t.Fatal("WARP private key is present in the public catalog", err)
			}
			outbound, err := RenderOutbound(nodes[0])
			if err != nil {
				t.Fatal(err)
			}
			var expected, actual struct {
				StreamSettings map[string]json.RawMessage `json:"streamSettings"`
			}
			if err := json.Unmarshal([]byte(profile), &expected); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(outbound, &actual); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"tlsSettings", "masqueSettings"} {
				var want, got map[string]any
				if err := json.Unmarshal(expected.StreamSettings[field], &want); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(actual.StreamSettings[field], &got); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(want, got) {
					t.Fatalf("WARP %s changed during import", field)
				}
			}
		})
	}
}

func TestUsqueWARPImportsThroughManualAndGraphEntryPoints(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	profile := map[string]string{
		"private_key": base64.StdEncoding.EncodeToString(private), "endpoint_pub_key": base64.StdEncoding.EncodeToString(public),
		"endpoint_v4": "192.0.2.123", "endpoint_v6": "2001:db8::123", "ipv4": "172.16.0.2", "ipv6": "2001:db8::2",
		"access_token": "FIXTURE-ENROLLMENT-TOKEN", "license": "FIXTURE-LICENSE",
	}
	body, _ := json.Marshal(profile)
	prepared, count, err := subscription.PrepareManualInput(t.Context(), body, ValidateOutbound)
	if err != nil || count != 1 {
		t.Fatalf("manual usque import count=%d: %v", count, err)
	}
	if bytes.Contains(prepared, []byte("FIXTURE-ENROLLMENT-TOKEN")) || bytes.Contains(prepared, []byte("FIXTURE-LICENSE")) {
		t.Fatal("manual import retained enrollment credentials that Xray does not use")
	}
	graph, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "warp", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 1 {
		t.Fatalf("usque graph import failed: %v", err)
	}
	node := graph.Connections[0].Base
	if node.Protocol != "masque" || node.Port != 443 {
		t.Fatalf("wrong endpoint protocol or port: %s, %d", node.Protocol, node.Port)
	}
	rendered, err := RenderOutbound(node)
	if err != nil || !bytes.Contains(rendered, []byte("172.16.0.2/32")) || !bytes.Contains(rendered, []byte("2001:db8::2/128")) ||
		bytes.Contains(rendered, []byte("FIXTURE-ENROLLMENT-TOKEN")) || bytes.Contains(rendered, []byte("FIXTURE-LICENSE")) {
		t.Fatalf("incorrect compiled WARP profile: %v", err)
	}
	profile["endpoint_pub_key"] = "invalid"
	body, _ = json.Marshal(profile)
	if _, _, err := subscription.PrepareManualInput(t.Context(), body, ValidateOutbound); err == nil {
		t.Fatal("invalid endpoint key was accepted")
	}
}

func TestNativeWireGuardRejectsInvalidRemoteDNSBeforeActivation(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	profile := `{"protocol":"wireguard","settings":{"secretKey":"` + key + `","address":["172.16.0.2/32"],"peers":[{"endpoint":"wg.example.test:2408","publicKey":"` + key + `"}],"remoteDNS":["%RESOLVER%"]}}`
	bad := []byte(strings.Replace(profile, "%RESOLVER%", "PRIVATE-BAD-RESOLVER", 1))
	if _, _, err := subscription.PrepareManualInput(t.Context(), bad, ValidateOutbound); err == nil || strings.Contains(err.Error(), "PRIVATE-BAD-RESOLVER") {
		t.Fatal("malformed WireGuard DNS reached activation or exposed private profile data")
	}
	// Preserve the documented literal IPv4 and IPv6 configurations.
	for _, resolver := range []string{"192.0.2.53", "2001:db8::53"} {
		body := []byte(strings.Replace(profile, "%RESOLVER%", resolver, 1))
		if _, count, err := subscription.PrepareManualInput(t.Context(), body, ValidateOutbound); err != nil || count != 1 {
			t.Fatalf("valid WireGuard DNS rejected: %v", err)
		}
	}
}

func TestWireGuardAlternativesCompileEquivalentPrivateOutbound(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	clash := `proxies:
  - name: WARP
    type: wireguard
    private-key: ` + key + `
    server: wg.example.test
    port: 2408
    ip: 172.16.0.2/32
    ipv6: 2001:db8::2/128
    public-key: ` + key + `
    reserved: [1, 2, 3]
    allowed-ips: [0.0.0.0/0, '::/0']
    persistent-keepalive: 25
    udp: true
`
	sing := `{"endpoints":[{"tag":"WARP","type":"wireguard","address":["172.16.0.2/32","2001:db8::2/128"],"private_key":"` + key + `","peers":[{"address":"wg.example.test","port":2408,"public_key":"` + key + `","allowed_ips":["0.0.0.0/0","::/0"],"reserved":[1,2,3],"persistent_keepalive_interval":25}]}]}`
	var equivalent json.RawMessage
	for _, fixture := range []string{clash, sing} {
		input, count, err := subscription.PrepareManualInput(t.Context(), []byte(fixture), ValidateOutbound)
		if err != nil || count != 1 {
			t.Fatalf("independent WireGuard client import failed: %v", err)
		}
		nodes, stats, err := subscription.ParseValidated("wg", input, 2, ValidateOutbound)
		if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
			t.Fatal("WireGuard client was not retained", err, stats)
		}
		definition, err := RenderOutbound(nodes[0])
		if err != nil || !strings.Contains(string(definition), `"reserved":[1,2,3]`) || !strings.Contains(string(definition), `"keepAlive":25`) ||
			!strings.Contains(string(definition), `"mtu":1408`) || !strings.Contains(string(definition), `"noKernelTun":true`) {
			t.Fatal("Native translation lost WireGuard parameters", err)
		}
		if equivalent != nil && !bytes.Equal(equivalent, definition) {
			t.Fatal("equivalent one-peer profiles produced distinct private definitions")
		}
		equivalent = definition
		graph, err := subscription.ParseConnectionGraph(t.Context(), "wg", []byte(fixture), ValidateOutbound)
		if err != nil || len(graph.Connections) != 1 || !graph.Connections[0].AllowUDP {
			t.Fatal("WireGuard graph import lost the connection", err)
		}
	}
	for _, denied := range []string{
		strings.Replace(clash, "udp: true", "udp: false", 1),
		clash + "    amnezia-wg-option: {jc: 3}\n",
		clash + "    dialer-proxy: transit\n",
		strings.Replace(sing, `"type":"wireguard"`, `"type":"wireguard","system":true`, 1),
	} {
		if _, _, err := subscription.PrepareManualInput(t.Context(), []byte(denied), ValidateOutbound); err == nil {
			t.Fatal("an unrepresentable WireGuard profile was silently flattened")
		}
	}
}

func TestWireGuardQuickProfileImportsAsPrivateUserspaceConnection(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	profile := "# Client profile\r\n[Interface]\r\n" +
		"PrivateKey = " + key + "\r\nAddress = 192.0.2.2/32\r\nAddress = 2001:db8::2/128\r\n" +
		"DNS = 192.0.2.53, 2001:db8::53\r\nMTU = 1280\r\n" +
		"[Peer]\r\nPublicKey = " + key + "\r\nPresharedKey = " + key + "\r\n" +
		"Endpoint = [2001:db8::1]:2408\r\nAllowedIPs = 0.0.0.0/0, ::/0 # both families\r\nPersistentKeepalive = off\r\n"
	body, count, err := subscription.PrepareManualInput(t.Context(), []byte(profile), ValidateOutbound)
	if err != nil || count != 1 {
		t.Fatal("single WireGuard profile rejected", err)
	}
	nodes, _, err := subscription.ParseValidated("wg", body, 1, ValidateOutbound)
	if err != nil || len(nodes) != 1 || nodes[0].Protocol != "wireguard" {
		t.Fatal("stored profile did not import", err)
	}
	encoded, err := RenderOutbound(nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`"noKernelTun":true`, `"mtu":1280`, `"keepAlive":0`, `"192.0.2.53"`, `"2001:db8::53"`, `"2001:db8::2/128"`, `"[2001:db8::1]:2408"`, `"::/0"`} {
		if !bytes.Contains(encoded, []byte(value)) {
			t.Errorf("profile conversion lost %s", value)
		}
	}
	public, err := json.Marshal(nodes[0])
	if err != nil || bytes.Contains(public, []byte(key)) {
		t.Fatal("profile key leaked in public node data")
	}
	graph, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "wg", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 1 {
		t.Fatal("graph importer rejected the same profile", err)
	}
	for _, invalid := range []string{
		strings.Replace(profile, "MTU = 1280", "PostUp = PRIVATE-TEST-COMMAND", 1),
		strings.Replace(profile, "MTU = 1280", "Jc = 4", 1),
		strings.Replace(profile, "MTU = 1280", "ListenPort = 51900", 1),
		strings.Replace(profile, "192.0.2.53", "internal.test", 1),
		profile + "[Peer]\r\nPublicKey = " + key,
	} {
		_, _, err := subscription.PrepareManualInput(t.Context(), []byte(invalid), ValidateOutbound)
		if err == nil || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "PRIVATE-TEST-COMMAND") {
			t.Fatal("invalid configuration accepted or its contents leaked")
		}
	}
}

func TestNativeFeedCannotReadRouterFilesOrExecuteScripts(t *testing.T) {
	for _, settings := range []string{
		`"tlsSettings":{"certificateFile":"/etc/shadow"}`,
		`"tlsSettings":{"masterKeyLog":"/tmp/TLS-PRIVATE"}`,
		`"tlsSettings":{"allowInsecure":true}`,
		`"finalmask":{"udp":[{"type":"noise","settings":{"script":"PRIVATE-SCRIPT"}}]}`,
		`"xdriveSettings":{"service":"local","remoteFolder":"/etc"}`,
	} {
		feed := `{"outbounds":[{"protocol":"vless","settings":{"address":"exit.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111"},"streamSettings":{"network":"xdrive","security":"tls",` + settings + `}}]}`
		_, _, err := subscription.ParseValidated("native", []byte(feed), 10, ValidateOutbound)
		if err == nil || strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), "shadow") {
			t.Fatal("unsafe native settings accepted or leaked")
		}
	}
}

func TestNativeStoredProfileChecksLocalStorageBeforeActivation(t *testing.T) {
	const definition = `{"protocol":"vless","streamSettings":{"xdriveSettings":{"service":"local"}}}`
	fingerprint := sha256.Sum256([]byte(definition))
	node := catalog.Node{
		Protocol:    "vless",
		Settings:    map[string]any{"native_outbound_sha256": hex.EncodeToString(fingerprint[:])},
		Credentials: map[string]string{"native_outbound": definition},
	}
	if _, err := RenderOutbound(node); err == nil {
		t.Fatal("stored profile admitted a local XDRIVE resource")
	}
}

func TestNativeLegacyPinnedTLSRetainsVerification(t *testing.T) {
	pin := hex.EncodeToString(bytes.Repeat([]byte{3}, 32))
	input := `{"protocol":"http","settings":{"address":"proxy.example.test","port":443},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"proxy.example.test","allowInsecure":true,"pinnedPeerCertSha256":"` + pin + `"}}}`
	body, count, err := subscription.PrepareManualInput(t.Context(), []byte(input), ValidateOutbound)
	if err != nil || count != 1 {
		t.Fatal("legacy pinned TLS cannot be imported", err)
	}
	nodes, _, err := subscription.ParseValidated("native", body, 1, ValidateOutbound)
	if err != nil || len(nodes) != 1 {
		t.Fatal("pinned input cannot be loaded", err)
	}
	definition, err := RenderOutbound(nodes[0])
	if err != nil || bytes.Contains(definition, []byte(`"allowInsecure":true`)) || !bytes.Contains(definition, []byte(pin)) {
		t.Fatal("certificate pin lost or insecure TLS retained", err)
	}
	bad := strings.Replace(input, pin, "PRIVATE-INVALID-PIN", 1)
	if _, _, err := subscription.PrepareManualInput(t.Context(), []byte(bad), ValidateOutbound); err == nil || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("bad pin accepted or leaked")
	}
}

func TestNativeTargetStrategySurvivesIndependentImport(t *testing.T) {
	input := `{"protocol":"socks","settings":{"address":"proxy.example.test","port":1080},"targetStrategy":"UseIPv4"}`
	body, count, err := subscription.PrepareManualInput(t.Context(), []byte(input), ValidateOutbound)
	if err != nil || count != 1 {
		t.Fatal(err)
	}
	nodes, _, err := subscription.ParseValidated("native", body, 1, ValidateOutbound)
	if err != nil || len(nodes) != 1 {
		t.Fatal(err)
	}
	definition, err := RenderOutbound(nodes[0])
	if err != nil || !bytes.Contains(definition, []byte(`"targetStrategy":"UseIPv4"`)) {
		t.Fatal("native resolution strategy lost", err)
	}
}

func TestNativeLegacyMultiEndpointAccountsKeepAdvancedSettings(t *testing.T) {
	input := `{"outbounds":[{"tag":"Countries","protocol":"vless","targetStrategy":"UseIPv4","settings":{"vnext":[{"address":"de.example.test","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},{"id":"22222222-2222-2222-2222-222222222222","encryption":"none"}]},{"address":"us.example.test","port":443,"users":[{"id":"33333333-3333-3333-3333-333333333333","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"edge.example.test"},"xhttpSettings":{"path":"/advanced","mode":"auto","extra":{"xPaddingBytes":"100-200"}}},"mux":{"enabled":true}}]}`
	nodes, stats, err := subscription.ParseValidated("native", []byte(input), 10, ValidateOutbound)
	if err != nil || len(nodes) != 3 || stats.Skipped() != 0 {
		t.Fatal("native arrays were dropped", err, len(nodes), stats)
	}
	accounts := map[string]bool{}
	for _, node := range nodes {
		accounts[node.Credentials["uuid"]] = true
		body, err := RenderOutbound(node)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			TargetStrategy string
			Mux            struct{ Enabled bool }
			StreamSettings struct {
				XHTTPSettings struct {
					Path  string
					Extra map[string]any
				}
			}
		}
		if json.Unmarshal(body, &out) != nil || out.TargetStrategy != "UseIPv4" || !out.Mux.Enabled || out.StreamSettings.XHTTPSettings.Path != "/advanced" || out.StreamSettings.XHTTPSettings.Extra["xPaddingBytes"] != "100-200" {
			t.Fatal("native splitting lost connection settings")
		}
	}
	if len(accounts) != 3 {
		t.Fatal("native accounts collapsed")
	}
}
