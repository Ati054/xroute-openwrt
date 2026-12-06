package subscription

import "testing"

func TestProviderVLESSShortIDUsesXrayIdentity(t *testing.T) {
	const link = "vless://Lab-Case@server.example.test:443?type=ws&security=tls"
	const yaml = `proxies:
  - {name: Test, type: vless, server: server.example.test, port: 443, uuid: Lab-Case, tls: true, network: ws}`
	for _, body := range []string{link, yaml} {
		nodes, stats, err := ParseWithStats("test", []byte(body), 1)
		if err != nil || stats.Skipped() != 0 || len(nodes) != 1 {
			t.Fatalf("short Xray ID was rejected: %d nodes, %+v, %v", len(nodes), stats, err)
		}
		if nodes[0].Credentials["uuid"] != "7c4aa576-6352-5dd4-86cc-8cb81d17ba3b" {
			t.Fatal("short ID did not use Xray's case-sensitive UUID mapping")
		}
	}
	if _, _, err := parseVLESSLink(link, "reserve", false); err == nil {
		t.Fatal("short ID was accepted by the independent reserve parser")
	}
}
