package daemon

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestRecoveryPlanSurvivesBrokenConfigurationAndKeepsSourcePrecedence(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	config := captureInputFixture()
	config.Subscriptions[0].URL = "https://private.test/subscription-secret"
	config.Base.Policies = []xray.BasePolicy{
		{ID: "strict", SourceCIDRs: []string{"192.0.2.8/32"}, Rules: []xray.RouteRule{{Action: "proxy", ProxyOutageAction: "block"}}},
		{ID: "wan", SourceCIDRs: []string{"192.0.2.0/24"}, Rules: []xray.RouteRule{{Action: "proxy", ProxyOutageAction: "wan"}}},
		{ID: "all", Rules: []xray.RouteRule{{Action: "proxy", ProxyOutageAction: "wan"}}},
	}
	config.Base.DefaultPolicy = "all"
	if err := saveCaptureRecovery(paths, config); err != nil {
		t.Fatal(err)
	}
	path := captureRecoveryPath(paths)
	body, _ := os.ReadFile(path)
	if bytes.Contains(body, []byte("subscription-secret")) {
		t.Fatal("recovery plan contains subscription credentials")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("recovery policy is not private")
	}
	// Corrupting a separately saved future configuration does not affect this
	// plan. An unacknowledged rule edit must never be read by its renderer.
	if err := os.WriteFile(filepath.Join(paths.DataRoot, "invalid-uci"), []byte("dns_port=invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	input, err := ReadCaptureRecovery(paths)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := recoveryRules(input)
	if err != nil {
		t.Fatal(err)
	}
	strict := strings.Index(rules, "ip saddr { 192.0.2.8/32 } meta l4proto { tcp, udp } counter drop")
	wan := strings.Index(rules, "ip saddr { 192.0.2.0/24 } meta l4proto { tcp, udp } return")
	if strict < 0 || wan <= strict || strings.Contains(rules, "hook output") || strings.Contains(rules, "tproxy") {
		t.Fatal("strict/WAN precedence or router OUTPUT changed", rules)
	}
	if !strings.Contains(rules, "fib daddr type local return") || !strings.Contains(rules, "ip daddr { 203.0.113.1/32 } return") {
		t.Fatal("management or explicit direct-IP exception lost")
	}
}

func TestRecoveryPlanRejectsCorruptionWithoutAuthorizingGlobalWAN(t *testing.T) {
	for _, body := range []string{`{}`, `{"enabled":true,"route_enabled":true}`, `{"unknown":true}`, strings.Repeat(" ", (1<<20)+1)} {
		paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
		if err := os.WriteFile(captureRecoveryPath(paths), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadCaptureRecovery(paths); err == nil {
			t.Fatal("broken plan accepted")
		}
		if err := applyCaptureRecovery(t.Context(), paths); err == nil {
			t.Fatal("broken plan treated as permission for unrestricted WAN")
		}
	}
}

func TestUnconfiguredRouterRecoveryLeavesOrdinaryWANAlone(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	if err := applyCaptureRecovery(t.Context(), paths); err != nil {
		t.Fatal("unconfigured installation tried to invoke firewall", err)
	}
	if err := os.WriteFile(filepath.Join(paths.RunRoot, "firewall.nft"), []byte("active old policy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyCaptureRecovery(t.Context(), paths); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing active policy silently authorized WAN", err)
	}
}

func TestBootstrapDoesNotCaptureAnUnconfiguredRouter(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	config := settings.Config{Enabled: true, RouteEnabled: true, Base: xray.DefaultBaseConfig()}
	if err := BootstrapCapture(t.Context(), config, paths); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(captureRecoveryPath(paths)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unfinished setup created a blocking guard", err)
	}
}

func TestFirstCaptureAdmissionFailureLeavesWANAndDNSAlone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("controller locking and capture admission require Linux")
	}
	t.Setenv("PATH", t.TempDir()) // Fail the installed helper's UCI inspection, if present.
	for _, entry := range []string{"bootstrap", "run", "crash-fallback"} {
		t.Run(entry, func(t *testing.T) {
			paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
			config := captureInputFixture()
			// A real router may have initialized an empty include on installation.
			if err := os.WriteFile(filepath.Join(paths.RunRoot, "firewall.nft"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch entry {
			case "bootstrap":
				err = BootstrapCapture(t.Context(), config, paths)
			case "run":
				err = Run(t.Context(), config, paths)
			case "crash-fallback":
				err = applyCrashFallback(config, paths)
			}
			if err == nil || !strings.Contains(err.Error(), "flow offloading check") {
				t.Fatalf("capture did not report the failed admission: %v", err)
			}
			if _, err := os.Stat(captureRecoveryPath(paths)); !errors.Is(err, os.ErrNotExist) || startupNetworkOwned(paths) {
				t.Fatal("first refusal published a recovery contract, touched routing, or claimed DNS")
			}
		})
	}
}

func TestRemovingLastSubscriptionIsNotUnconfiguredFirstSetup(t *testing.T) {
	paths := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	previous := captureInputFixture()
	if err := saveAppliedNetwork(paths, previous); err != nil {
		t.Fatal(err)
	}
	next := previous
	next.Subscriptions = nil
	for i := range next.Policies {
		next.Policies[i].SelectionOrder = nil
	}
	intent, err := captureIntentWithHistory(next, paths)
	if err != nil || !intent {
		t.Fatal("last subscription deletion lost acknowledged route protection", intent, err)
	}
	fresh := Paths{DataRoot: t.TempDir(), RunRoot: t.TempDir()}
	intent, err = captureIntentWithHistory(next, fresh)
	if err != nil || intent {
		t.Fatal("first incomplete setup captured an unconfigured router", intent, err)
	}
	if err := os.WriteFile(captureRecoveryPath(fresh), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := captureIntentWithHistory(next, fresh); err == nil {
		t.Fatal("corrupt acknowledged state silently granted WAN")
	}
}

func TestBootstrapRendererKeepsWANAndStrictScopesWithoutNetifd(t *testing.T) {
	config := captureInputFixture()
	config.Base.Policies = []xray.BasePolicy{
		{ID: "strict", SourceCIDRs: []string{"192.0.2.8/32"}, Rules: []xray.RouteRule{{Action: "proxy", ProxyOutageAction: "block"}}},
		{ID: "main", Rules: []xray.RouteRule{{Action: "proxy", ProxyOutageAction: "wan"}}},
	}
	body, err := EncodeCaptureRestore(config)
	if err != nil {
		t.Fatal(err)
	}
	input, err := DecodeCaptureRestore(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := RenderBootstrapCapture(input)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rules, "# resproxy-restore guard br-lan") || !strings.Contains(rules, "ip saddr { 192.0.2.8/32 } meta l4proto { tcp, udp } counter drop") || !strings.Contains(rules, `iifname "br-lan" meta l4proto { tcp, udp } return`) || strings.Contains(rules, "hook output") || strings.Contains(rules, "tproxy") {
		t.Fatal("boot guard changed routing authorization or needs the core", rules)
	}
	transition, err := RenderTransitionCapture(t.Context(), input, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(transition, "# resproxy-restore transition br-lan") ||
		strings.Contains(transition, `iifname "br-lan" meta l4proto { tcp, udp } return`) ||
		!strings.Contains(transition, `iifname "br-lan" meta l4proto { tcp, udp } counter drop`) ||
		!strings.Contains(transition, `iifname "br-lan" meta l4proto { tcp, udp } th dport 53 counter drop`) ||
		strings.Contains(transition, "hook output") || strings.Contains(transition, "tproxy") {
		t.Fatal("planned guard exposed proxied data/DNS or touched router traffic", transition)
	}
	if !input.Scopes[len(input.Scopes)-1].AllowWAN {
		t.Fatal("planned guard changed the policy used for actual failure recovery")
	}
}
