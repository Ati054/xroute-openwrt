package xray

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/sip003"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

const privatePluginOutbound = `{"protocol":"shadowsocks","settings":{"address":"192.0.2.1","port":8388,"method":"chacha20-ietf-poly1305","password":"private-plugin-password"},"_resproxy_plugin":{"name":"v2ray-plugin","options":"mode=quic"}}`

func TestSIP003AdmitsOnlyCheckedPrivateWrapper(t *testing.T) {
	ctx := t.Context()
	caps, err := AdmitOwnOutbound(ctx, json.RawMessage(privatePluginOutbound))
	if err != nil || !caps.TCP || caps.UDP || !caps.OuterUDP || !caps.UnresolvedDetour || caps.Endpoint == "" ||
		caps.Requirements == nil || len(caps.Requirements.TCP) != 1 || caps.Requirements.TCP[0].Network != "udp" {
		t.Fatal("plugin capabilities failed to describe a TCP service carried over QUIC", caps, err)
	}
	for _, candidate := range []string{
		strings.Replace(privatePluginOutbound, "mode=quic", "cert=/etc/shadow", 1),
		strings.Replace(privatePluginOutbound, "v2ray-plugin", "./untrusted-helper", 1),
		strings.Replace(privatePluginOutbound, "v2ray-plugin", "v2ray-plugin;tls", 1),
		strings.Replace(privatePluginOutbound, `"options":`, `"executable":"helper","options":`, 1),
		strings.Replace(privatePluginOutbound, `"settings":{`, `"settings":{"server":"unvalidated",`, 1),
		strings.Replace(privatePluginOutbound, `"_resproxy_plugin":`, `"_RESPROXY_PLUGIN":`, 1),
		strings.Replace(privatePluginOutbound, `"_resproxy_plugin":`, `"streamSettings":{"network":"ws"},"_resproxy_plugin":`, 1),
		strings.Replace(privatePluginOutbound, `"_resproxy_plugin":`, `"streamSettings":{"network":"tcp","sockopt":{"dialerProxy":"other"}},"_resproxy_plugin":`, 1),
	} {
		if _, err := AdmitOwnOutbound(ctx, json.RawMessage(candidate)); err == nil || strings.Contains(err.Error(), "private-plugin-password") {
			t.Fatal("unsafe helper envelope admitted or exposed private diagnostics", err)
		}
	}
	raw := []byte(`{"outbounds":[` + privatePluginOutbound + `]}`)
	if graph, err := subscription.ParseSubscriptionGraph(ctx, "fixture", raw, ValidateOutbound, AdmitNodeOutbound); err == nil || graph.Validated != nil {
		t.Fatal("native JSON unexpectedly acquired a private marker", err)
	}
	feed := []byte(`{"proxies":[{"name":"Parent","type":"socks","server":"192.0.2.3","port":1080},{"name":"Bad","type":"ss","server":"192.0.2.4","port":8388,"cipher":"chacha20-ietf-poly1305","password":"fixture","plugin":"v2ray-plugin","dialer-proxy":"Parent"}]}`)
	if graph, err := subscription.ParseConnectionGraphAdmitted(ctx, "fixture", feed, ValidateOutbound, AdmitNodeOutbound); err == nil || !strings.Contains(err.Error(), "unrepresented-detour-transport") || graph.Validated != nil {
		t.Fatal("plugin would silently dial a remote endpoint outside its declared transit", err)
	}
}

func TestOwnedSIP003RejectsMissingOrUnsafeHelperRewrite(t *testing.T) {
	for _, mode := range []string{"missing lease", "unchanged remote", "modified password"} {
		t.Run(mode, func(t *testing.T) {
			var released atomic.Int32
			paths, _, _ := resourceRuntimeFixture(t, func(_ context.Context, out map[string]any) (func(), error) {
				delete(out, sip003.Metadata)
				settings := out["settings"].(map[string]any)
				if mode != "unchanged remote" {
					settings["address"], settings["port"] = "127.0.0.1", 40000
				}
				if mode == "modified password" {
					settings["password"] = "incorrect"
				}
				if mode == "missing lease" {
					return nil, nil
				}
				return func() { released.Add(1) }, nil
			})
			if lease, err := paths.Acquire(t.Context(), json.RawMessage(privatePluginOutbound)); err == nil || lease != nil {
				t.Fatal("unsafe helper rewrite was installed")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if err := paths.WaitIdle(ctx); err != nil {
				t.Fatal(err)
			}
			if mode != "missing lease" && released.Load() != 1 {
				t.Fatal("rejected helper lease failed to unwind")
			}
		})
	}
}
