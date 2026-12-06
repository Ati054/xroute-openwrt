package subscription

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

func TestForwardProxyImportsKeepAuthenticationPrivate(t *testing.T) {
	fixtures := []string{
		"https://user:FORWARD-PRIVATE@proxy.example.test#DE",
		"socks5://user:FORWARD-PRIVATE@proxy.example.test:1080#DE",
		`proxies:
 - name: DE
   type: http
   server: proxy.example.test
   port: 443
   tls: true
   username: user
   password: FORWARD-PRIVATE
`,
		`{"outbounds":[{"type":"socks","tag":"DE","version":"5","server":"proxy.example.test","server_port":1080,"username":"user","password":"FORWARD-PRIVATE"}]}`,
		`{"outbounds":[{"protocol":"http","tag":"DE","settings":{"address":"proxy.example.test","port":443,"user":"user","pass":"FORWARD-PRIVATE"},"streamSettings":{"security":"tls"}}]}`,
		`{"outbounds":[{"protocol":"socks","tag":"DE","settings":{"servers":[{"address":"proxy.example.test","port":1080,"users":[{"user":"user","pass":"FORWARD-PRIVATE"}]}]}}]}`,
	}
	for i, body := range fixtures {
		nodes, _, err := ParseWithStats("source", []byte(body), 10)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("fixture %d: %v", i, err)
		}
		if nodes[0].Credentials["username"] != "user" || nodes[0].Credentials["password"] != "FORWARD-PRIVATE" {
			t.Fatalf("fixture %d: authentication lost", i)
		}
		public, err := json.Marshal(nodes)
		if err != nil || strings.Contains(string(public), "FORWARD-PRIVATE") {
			t.Fatalf("fixture %d: public credential leak", i)
		}
	}
}

func TestForwardProxyRejectsUnsafeOrUnrepresentableSettings(t *testing.T) {
	for _, body := range []string{
		"https://user:FORWARD-PRIVATE@proxy.example.test?security=none",
		"socks5://user:FORWARD-PRIVATE@proxy.example.test:0",
		"http://user:FORWARD-PRIVATE@proxy.example.test/path",
		"socks5://user:FORWARD-PRIVATE@proxy.example.test?allowInsecure=1&security=tls",
		`{"outbounds":[{"type":"socks","version":"4","server":"proxy.example.test","server_port":1080}]}`,
	} {
		_, _, err := ParseWithStats("source", []byte(body), 10)
		if err == nil || strings.Contains(err.Error(), "FORWARD-PRIVATE") {
			t.Fatal("invalid proxy accepted or credential in error")
		}
	}
}

func TestFlatImportNeverDropsCascadeReferences(t *testing.T) {
	fixtures := []string{
		`{"outbounds":[{"protocol":"vless","tag":"exit","settings":{"address":"proxy.example.test","port":443,"id":"11111111-1111-1111-1111-111111111111"},"streamSettings":{"sockopt":{"dialerProxy":"transit"}}}]}`,
		`{"outbounds":[{"type":"vless","tag":"exit","server":"proxy.example.test","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","detour":"transit"}]}`,
		"proxies:\n - {name: exit, type: vless, server: proxy.example.test, port: 443, uuid: 11111111-1111-1111-1111-111111111111, dialer-proxy: transit}\n",
	}
	for _, body := range fixtures {
		if _, _, err := ParseWithStats("source", []byte(body), 10); err == nil {
			t.Fatal("flat import silently stripped a cascade")
		}
		count := 0
		_, err := StreamValidated(t.Context(), "source", []byte(body), 0, nil, func(_ catalog.Node) error { count++; return nil })
		if err == nil || count != 0 {
			t.Fatal("streaming import emitted a direct replacement for a cascade")
		}
	}
}
