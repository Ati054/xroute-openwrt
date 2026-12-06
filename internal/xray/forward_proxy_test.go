package xray

import (
	"encoding/json"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestForwardProxyDefinitionsCompileInBundledCore(t *testing.T) {
	for _, link := range []string{
		"https://user:FORWARD-PRIVATE@proxy.example.test:443?sni=front.example.test",
		"http://proxy.example.test:3128",
		"socks5://user:FORWARD-PRIVATE@proxy.example.test:1080",
		"socks://proxy.example.test:1080",
	} {
		nodes, err := subscription.Parse("source", []byte(link), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateOutbound(nodes[0]); err != nil {
			t.Fatal("bundled core rejected forward proxy")
		}
		body, err := RenderOutbound(nodes[0])
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Protocol string                      `json:"protocol"`
			Settings struct{ User, Pass string } `json:"settings"`
			Stream   struct{ Security string }   `json:"streamSettings"`
		}
		if json.Unmarshal(body, &out) != nil || out.Protocol != nodes[0].Protocol {
			t.Fatal("wrong protocol")
		}
		if nodes[0].Credentials["username"] != "" && (out.Settings.User != "user" || out.Settings.Pass != "FORWARD-PRIVATE") {
			t.Fatal("authentication lost during rendering")
		}
		if nodes[0].Port == 443 && out.Stream.Security != "tls" {
			t.Fatal("HTTPS proxy lost TLS")
		}
	}
}
