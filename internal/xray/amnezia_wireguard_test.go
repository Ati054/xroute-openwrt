package xray

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestAmneziaWireGuardShareCompilesAndImports(t *testing.T) {
	for _, test := range []struct {
		name, address string
		cascade       bool
		templateDNS   bool
	}{
		{name: "ipv4-share-template", address: "192.0.2.1", templateDNS: true},
		{name: "ipv6", address: "2001:db8::1"},
		{name: "configured-cascade", address: "relay.example.test", cascade: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			address := test.address
			client := amneziaWGFixture(net.JoinHostPort(address, "51820"))
			var rootEdit func(map[string]any)
			if test.templateDNS {
				client["config"] = strings.Replace(client["config"].(string), "192.0.2.53, 2001:db8::53", "$PRIMARY_DNS, $SECONDARY_DNS", 1)
				rootEdit = func(root map[string]any) {
					root["dns1"] = "192.0.2.53"
					root["dns2"] = "2001:db8::53"
				}
			}
			var serverEdit func(map[string]any)
			if test.cascade {
				client["hostName"] = "original.example.test"
				client["port"] = 1234
				client["cascade_endpoint"] = "RELAY.example.test."
				client["cascade_port"] = "51820"
				serverEdit = func(server map[string]any) {
					server["cascade_endpoint"] = address
					server["cascade_port"] = "51820"
				}
			}
			share := amneziaWGShare(t, client, serverEdit, rootEdit)
			body, count, err := subscription.PrepareManualInput(t.Context(), share, ValidateOutbound)
			if err != nil || count != 1 {
				t.Fatal("manual share was rejected", err)
			}

			t.Run("upload", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("private uploads use Unix file permissions")
				}
				uploadRoot, privateRoot := t.TempDir(), filepath.Join(t.TempDir(), "inputs")
				token := strings.Repeat("ab", 16)
				path := filepath.Join(uploadRoot, "xroute-input-"+token)
				if err := os.WriteFile(path, share, 0600); err != nil {
					t.Fatal(err)
				}
				ref, counts, err := subscription.ImportConfigurationUpload(t.Context(), uploadRoot, privateRoot, token, ValidateOutbound, func(ctx context.Context, data []byte) (subscription.ManualInputCounts, error) {
					return subscription.ValidateManualFileGraph(ctx, data, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
				})
				if err != nil || counts.Nodes != 1 || counts.Skipped != 0 || !ref.Valid() {
					t.Fatal("profile file import failed", err)
				}
				stored, err := subscription.ReadInput(t.Context(), privateRoot, ref)
				if err != nil || !bytes.Equal(stored, share) {
					t.Fatal("file import did not preserve the original share", err)
				}
			})
			graph, err := subscription.ParseSubscriptionGraph(t.Context(), "wg", body, ValidateOutbound, AdmitNodeOutbound)
			if err != nil || len(graph.Connections) != 1 || graph.Connections[0].Name != "Amnezia WireGuard" {
				t.Fatal("connection graph failed to import the same profile", err)
			}
			nodes, _, err := subscription.ParseValidated("wg", body, 1, ValidateOutbound)
			if err != nil || len(nodes) != 1 || nodes[0].Protocol != "wireguard" || nodes[0].Label != "Amnezia WireGuard" || nodes[0].Server != address || nodes[0].Port != 51820 {
				t.Fatal("flat subscription import lost the profile endpoint or name", err)
			}
			encoded, err := RenderOutbound(nodes[0])
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range []string{`"noKernelTun":true`, `"mtu":1280`, `"keepAlive":25`, `"192.0.2.53"`, `"2001:db8::53"`, `"192.0.2.2/32"`, `"2001:db8::2/128"`, `"::/0"`, client["psk_key"].(string)} {
				if !bytes.Contains(encoded, []byte(part)) {
					t.Fatal("profile conversion lost a WireGuard setting")
				}
			}
			public, err := json.Marshal(nodes[0])
			if err != nil || bytes.Contains(public, []byte(client["client_priv_key"].(string))) || bytes.Contains(public, []byte(client["psk_key"].(string))) {
				t.Fatal("public catalog contained WireGuard credentials")
			}
		})
	}
}

func TestAmneziaWireGuardRejectsAmbiguousAndAmneziaWGConfigs(t *testing.T) {
	tests := []struct {
		name     string
		client   func(map[string]any)
		server   func(map[string]any)
		envelope func(map[string]any)
		corrupt  bool
	}{
		{name: "duplicate-container", envelope: func(root map[string]any) {
			containers := root["containers"].([]any)
			root["containers"] = append(containers, containers[0])
		}},
		{name: "genuine-awg", envelope: func(root map[string]any) { root["defaultContainer"] = "amnezia-awg" }},
		{name: "legacy-disguised-awg", client: func(client map[string]any) { client["Jc"] = "5" }},
		{name: "new-awg", client: func(client map[string]any) { client["I1"] = "PRIVATE-FIXTURE" }},
		{name: "mixed-awg-config", client: func(client map[string]any) {
			client["config"] = strings.Replace(client["config"].(string), "[Interface]", "[Interface]\nS4 = 1", 1)
		}},
		{name: "obfuscation-enabled", client: func(client map[string]any) { client["isObfuscationEnabled"] = true }},
		{name: "awg-server-fields", server: func(server map[string]any) { server["H3"] = "42" }},
		{name: "malformed-client-json", server: func(server map[string]any) { server["last_config"] = `{"config": "PRIVATE-FIXTURE"` }},
		{name: "missing-native-config", client: func(client map[string]any) { delete(client, "config") }},
		{name: "conflicting-key", client: func(client map[string]any) { client["client_priv_key"] = "PRIVATE-FIXTURE" }},
		{name: "conflicting-allowed-ips", client: func(client map[string]any) { client["allowed_ips"] = []string{"10.0.0.0/8"} }},
		{name: "conflicting-keepalive", client: func(client map[string]any) { client["persistent_keep_alive"] = "30" }},
		{name: "conflicting-endpoint", client: func(client map[string]any) { client["hostName"] = "wrong.example.test" }},
		{name: "conflicting-port", client: func(client map[string]any) { client["port"] = "4321" }},
		{name: "unrepresented-cascade-endpoint", server: func(server map[string]any) { server["cascade_endpoint"] = "relay.example.test" }},
		{name: "unrepresented-cascade-port", client: func(client map[string]any) { client["cascade_port"] = "4321" }},
		{name: "unsupported-transport", server: func(server map[string]any) { server["transport_proto"] = "tcp" }},
		{name: "invalid-dns-placeholder", client: func(client map[string]any) {
			client["config"] = strings.Replace(client["config"].(string), "192.0.2.53, 2001:db8::53", "$PRIMARY_DNS, $SECONDARY_DNS", 1)
		}, envelope: func(root map[string]any) {
			root["dns1"] = "PRIVATE-FIXTURE\nPostUp = injected"
		}},
		{name: "corrupted-link", corrupt: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := amneziaWGFixture("wg.example.test:51820")
			privateKey := client["client_priv_key"].(string)
			if test.client != nil {
				test.client(client)
			}
			share := amneziaWGShare(t, client, test.server, test.envelope)
			if test.corrupt {
				share = append(share, '$')
			}
			_, _, manualErr := subscription.PrepareManualInput(t.Context(), share, ValidateOutbound)
			_, _, flatErr := subscription.ParseValidated("wg", share, 1, ValidateOutbound)
			_, graphErr := subscription.ParseConnectionGraphAdmitted(t.Context(), "wg", share, ValidateOutbound, AdmitNodeOutbound)
			for _, err := range []error{manualErr, flatErr, graphErr} {
				if err == nil || strings.Contains(err.Error(), privateKey) || strings.Contains(err.Error(), "PRIVATE-FIXTURE") || strings.Contains(err.Error(), "vpn://") {
					t.Fatal("invalid profile was imported or exposed private input")
				}
			}
		})
	}
}

func amneziaWGFixture(endpoint string) map[string]any {
	privateKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	publicKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	sharedKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	host, _, _ := net.SplitHostPort(endpoint)
	return map[string]any{
		"hostName": host,
		"port":     51820,
		"config": "[Interface]\nPrivateKey = " + privateKey + "\nAddress = 192.0.2.2/32, 2001:db8::2/128\nDNS = 192.0.2.53, 2001:db8::53\n" +
			"[Peer]\nPublicKey = " + publicKey + "\nPresharedKey = " + sharedKey + "\nEndpoint = " + endpoint + "\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
		"client_priv_key":       privateKey,
		"server_pub_key":        publicKey,
		"psk_key":               sharedKey,
		"allowed_ips":           []string{"::/0", "0.0.0.0/0"},
		"persistent_keep_alive": "25",
		"mtu":                   "1280",
	}
}

func amneziaWGShare(t *testing.T, client map[string]any, serverEdit, rootEdit func(map[string]any)) []byte {
	t.Helper()
	lastConfig, err := json.Marshal(client)
	if err != nil {
		t.Fatal(err)
	}
	server := map[string]any{"last_config": string(lastConfig), "port": "51820", "transport_proto": "udp"}
	if serverEdit != nil {
		serverEdit(server)
	}
	root := map[string]any{
		"defaultContainer": "amnezia-wireguard",
		"description":      "Amnezia WireGuard",
		"containers":       []any{map[string]any{"container": "amnezia-wireguard", "wireguard": server}},
	}
	if rootEdit != nil {
		rootEdit(root)
	}
	plain, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(plain)))
	body.Write(size[:])
	compressor := zlib.NewWriter(&body)
	if _, err := compressor.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	return []byte("vpn://" + base64.RawURLEncoding.EncodeToString(body.Bytes()))
}
