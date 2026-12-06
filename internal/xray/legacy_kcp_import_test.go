package xray

import (
	"context"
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

const legacyKCPUUID = "11111111-1111-1111-1111-111111111111"

func TestLegacyKCPImportPreservesMaskOrderAndLimits(t *testing.T) {
	const legacy = `{"protocol":"vless","settings":{"address":"127.0.0.1","port":5001,"id":"` + legacyKCPUUID + `","encryption":"none"},"streamSettings":{"network":"kcp","kcpSettings":{"seed":"fixture-seed","header":{"type":"wechat-video"},"mtu":1190,"tti":25}}}`
	const xorDNS = `{"protocol":"vless","settings":{"address":"127.0.0.1","port":5001,"id":"` + legacyKCPUUID + `","encryption":"none"},"streamSettings":{"network":"kcp","kcpSettings":{"header":{"type":"dns","domain":"wire.example.test"}}}}`
	for _, tt := range []struct {
		body, mask, remaining string
	}{
		{legacy, `"udp":[{"settings":{"value":"fixture-seed"},"type":"mkcp-legacy"},{"settings":{"header":"wechat"},"type":"mkcp-legacy"}]`, `"kcpSettings":{"mtu":1190,"tti":25}`},
		{xorDNS, `"udp":[{"settings":{},"type":"mkcp-legacy"},{"settings":{"header":"dns","value":"wire.example.test"},"type":"mkcp-legacy"}]`, `"kcpSettings":{}`},
	} {
		prepared, count, err := subscription.PrepareManualInput(t.Context(), []byte(tt.body), ValidateOutbound)
		if err != nil || count != 1 {
			t.Fatal("legacy native configuration did not import", count, err)
		}
		nodes, err := subscription.Parse("legacy", prepared, 1)
		if err != nil || len(nodes) != 1 || nodes[0].Transport != "mkcp" {
			t.Fatal("legacy configuration catalog entry is invalid", err)
		}
		rendered, err := RenderOutbound(nodes[0])
		if err != nil || !strings.Contains(string(rendered), tt.mask) || !strings.Contains(string(rendered), tt.remaining) {
			t.Fatal("legacy import lost the packet mask, its order, or tuning", string(rendered), err)
		}
	}
	for _, bad := range []string{
		strings.Replace(legacy, `"fixture-seed"`, `""`, 1),
		strings.Replace(legacy, `"wechat-video"`, `"unknown"`, 1),
		strings.Replace(legacy, `"kcpSettings":`, `"finalmask":{"udp":[{"type":"mkcp-legacy","settings":{}}]},"kcpSettings":`, 1),
		strings.Replace(legacy, `"kcpSettings":`, `"kcpSettings":null,"KCPSettings":`, 1),
		strings.Replace(legacy, `"seed":"fixture-seed",`, `"Seed":"different","seed":"fixture-seed",`, 1),
	} {
		if _, count, err := subscription.PrepareManualInput(t.Context(), []byte(bad), ValidateOutbound); err == nil || count != 0 {
			t.Fatal("ambiguous or unrepresentable legacy settings were accepted")
		}
	}
}

func TestLegacyKCPShareTransfersThroughNativeXrayPeer(t *testing.T) {
	const payload = "legacy mKCP control payload"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, payload) }))
	defer origin.Close()
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverEndpoint := udp.LocalAddr().String()
	serverPort := udp.LocalAddr().(*net.UDPAddr).Port
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	serverJSON := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
			"settings":{"clients":[{"id":"%s"}],"decryption":"none"},
			"streamSettings":{"network":"kcp","finalmask":{"udp":[
				{"type":"mkcp-legacy","settings":{"value":"fixture-seed"}},
				{"type":"mkcp-legacy","settings":{"header":"srtp"}}
			]}}
		}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":%d}]}}]
	}`, serverPort, legacyKCPUUID, originPort)
	server, err := core.StartInstance("json", []byte(serverJSON))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	link := "vless://" + legacyKCPUUID + "@" + serverEndpoint + "?type=kcp&seed=fixture-seed&headerType=srtp"
	nodes, stats, err := subscription.ParseValidated("legacy", []byte(link), 1, ValidateOutbound)
	if err != nil || len(nodes) != 1 || stats.Skipped() != 0 {
		t.Fatal("mKCP share failed to compile", err, stats)
	}
	outbound, err := RenderOutbound(nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	clientPort := freePort(t)
	clientJSON, err := json.Marshal(map[string]any{
		"log":       map[string]string{"loglevel": "warning"},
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

	proxyURL := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", clientPort)}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != payload {
		t.Fatalf("imported mKCP did not pass the local response: HTTP %d, %q, %v", response.StatusCode, body, err)
	}
}
