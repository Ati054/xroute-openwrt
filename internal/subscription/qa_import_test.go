package subscription

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestAmneziaXrayShareUsesNativeValidation(t *testing.T) {
	const config = `{"outbounds":[{"protocol":"vless","tag":"Amnezia","settings":{"vnext":[{"address":"vpn.example.test","port":443,"users":[{"id":"12345678-1234-1234-1234-123456789012","encryption":"none"}]}]}}]}`
	for _, name := range []string{"amnezia-xray", "amnezia-awg"} {
		t.Run(name, func(t *testing.T) {
			plain, err := json.Marshal(map[string]any{
				"defaultContainer": name,
				"containers":       []map[string]any{{"container": name, "xray": map[string]string{"last_config": config}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			var body bytes.Buffer
			var size [4]byte
			binary.BigEndian.PutUint32(size[:], uint32(len(plain)))
			body.Write(size[:])
			zip := zlib.NewWriter(&body)
			if _, err := zip.Write(plain); err != nil {
				t.Fatal(err)
			}
			if err := zip.Close(); err != nil {
				t.Fatal(err)
			}
			share := func() []byte { return []byte("vpn://" + base64.RawURLEncoding.EncodeToString(body.Bytes())) }
			_, count, manualErr := PrepareManualInput(t.Context(), share(), nil)
			graph, graphErr := ParseConnectionGraph(t.Context(), "feed", share(), nil)
			if name == "amnezia-awg" {
				if manualErr == nil || graphErr == nil {
					t.Fatal("imported a system AmneziaWG profile into Xray")
				}
				return
			}
			if manualErr != nil || count != 1 || graphErr != nil || len(graph.Connections) != 1 || graph.Connections[0].Name != "Amnezia" {
				t.Fatalf("Xray profile unavailable: %v, %v", manualErr, graphErr)
			}
			binary.BigEndian.PutUint32(body.Bytes()[:4], uint32(len(plain)-1))
			if _, _, err := PrepareManualInput(t.Context(), share(), nil); err == nil {
				t.Fatal("accepted incorrect compressed length")
			}
		})
	}
}

func TestWireGuardShareInMixedSubscription(t *testing.T) {
	privateKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	publicKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	query := url.Values{"publickey": {publicKey}, "address": {"192.0.2.2/32,2001:db8::2/128"}, "reserved": {"1,2,3"}}
	link := url.URL{Scheme: "wireguard", Host: "wg.example.test:51820", User: url.User(privateKey), RawQuery: query.Encode(), Fragment: "Route name?serverDescription=Zml4dHVyZQ=="}
	body := []byte("socks5://proxy.example.test:1080#Proxy\n" + link.String())
	graph, err := ParseConnectionGraph(t.Context(), "feed", body, nil)
	if err != nil || len(graph.Connections) != 2 || graph.Connections[1].Name != "Route name" {
		t.Fatalf("WireGuard missing from the mixed subscription: %v", err)
	}
	_, count, err := PrepareManualInput(t.Context(), body, nil)
	if err != nil || count != 2 {
		t.Fatalf("manual import rejected the mixed file: %v", err)
	}
	query.Set("reserved", "1,2,256")
	link.RawQuery = query.Encode()
	if _, _, err := PrepareManualInput(t.Context(), []byte(link.String()), nil); err == nil {
		t.Fatal("accepted an out-of-range WireGuard reserved byte")
	}
}

func TestConnectionGraphPreservesSingBoxBuiltins(t *testing.T) {
	body := []byte(`{"outbounds":[
		{"type":"direct","tag":"plain-wan"},
		{"type":"block","tag":"deny"},
		{"type":"socks","tag":"Proxy","server":"proxy.example.test","server_port":1080},
		{"type":"selector","tag":"Choice","outbounds":["Proxy","plain-wan","deny"],"default":"deny"}
	]}`)
	got, err := ParseConnectionGraph(t.Context(), "feed", body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Connections) != 1 || len(got.Pools) != 1 {
		t.Fatalf("unexpected connections and groups: %d, %d", len(got.Connections), len(got.Pools))
	}
	want := []string{got.Connections[0].ID, graphID("feed", "builtin:wan"), graphID("feed", "builtin:block")}
	if !slices.Equal(got.Pools[0].Members, want) || got.Pools[0].Options.Preferred != want[2] {
		t.Fatal("selector member order or block default changed")
	}
}

func TestConnectionInputAcceptsXrayJSONC(t *testing.T) {
	body := []byte(`// Xray example
	{
		/* Comments inside the document */
		"outbounds": [
			{"tag":"SOCKS // /* literal */","protocol":"socks","settings":{
				"servers":[{"address":"proxy.example.test","port":1080,}],
			},},
		],
	}`)
	nodes, err := parseProxySubscription(body, 10)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("failed to read JSONC: %d nodes, %v", len(nodes), err)
	}
	got, err := ParseConnectionGraph(t.Context(), "feed", body, nil)
	if err != nil || len(got.Connections) != 1 || got.Connections[0].Name != "SOCKS // /* literal */" {
		t.Fatalf("failed to read the JSONC connection graph: %v", err)
	}
	for _, invalid := range []string{`{"n":1/* note */2}`, `{"outbounds":[]} /* unfinished`, `{"outbounds":[,]}`} {
		if _, err := parseProxySubscription([]byte(invalid), 10); err == nil {
			t.Fatal("accepted malformed JSONC")
		}
	}
}

func TestConnectionGraphPreservesMihomoMixedPool(t *testing.T) {
	privateKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	publicKeyBytes := make([]byte, 32)
	publicKeyBytes[0] = 1
	publicKey := base64.StdEncoding.EncodeToString(publicKeyBytes)
	body := []byte(fmt.Sprintf(`proxies:
  - {name: VMess, type: vmess, server: vm.example.test, port: 443, uuid: 12345678-1234-1234-1234-123456789012, cipher: auto, alterId: 0, tls: true}
  - {name: HY2, type: hysteria2, server: hy.example.test, port: 443, password: fixture}
  - {name: WG, type: wireguard, server: wg.example.test, port: 51820, ip: 192.0.2.2/32, private-key: %q, public-key: %q}
proxy-groups:
  - {name: Choice, type: select, proxies: [VMess, HY2, WG]}
`, privateKey, publicKey))
	for _, line := range strings.Split(string(body), "\n")[1:4] {
		name := strings.Fields(line)[2]
		t.Run(name, func(t *testing.T) {
			if _, err := ParseConnectionGraph(t.Context(), "feed", []byte("proxies:\n"+line), nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	got, err := ParseConnectionGraph(t.Context(), "feed", body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Connections) != 3 || len(got.Pools) != 1 || len(got.Pools[0].Members) != 3 {
		t.Fatal("mixed group lost connections")
	}
	if !got.Connections[1].AllowUDP || !got.Connections[2].AllowUDP {
		t.Fatal("Hysteria 2 and WireGuard must have UDP by default")
	}
	withoutUDP := strings.Replace(string(body), fmt.Sprintf("public-key: %q}", publicKey), fmt.Sprintf("public-key: %q, udp: false}", publicKey), 1)
	got, err = ParseConnectionGraph(t.Context(), "feed", []byte(withoutUDP), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Connections[2].Name != "WG" || got.Connections[2].AllowUDP {
		t.Fatal("WireGuard payload UDP was enabled despite an explicit restriction")
	}
}
