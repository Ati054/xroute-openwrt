package capture

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestVPNEndpointDiscoverySkipsRouteTables(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(bin, "ip.log")
	t.Setenv("PATH", bin)
	t.Setenv("XROUTE_TEST_IP_LOG", log)
	for name, body := range map[string]string{
		"ip": `printf '%s\n' "$*" >> "$XROUTE_TEST_IP_LOG"
case "$1" in
-4) if [ -n "$XROUTE_TEST_VPN_ROUTES" ]; then
    printf '%s' "$XROUTE_TEST_VPN_ROUTES"
    else printf '[{"dst":"%s","dev":"wg-test"}]' "$XROUTE_TEST_VPN_ROUTE"; fi ;;
-6) printf '[{"dst":"2001:db8:600::/48","dev":"awg-test"}]' ;;
*) exit 1 ;;
esac`,
		"wg": `[ "$XROUTE_TEST_WG_FAILURE" != yes ] || exit 1
if [ -n "$XROUTE_TEST_WG_ENDPOINTS" ]; then
    printf '%s' "$XROUTE_TEST_WG_ENDPOINTS"
else printf 'wg-test key %s:51820\n' "$XROUTE_TEST_WG_ENDPOINT"; fi`,
		"awg": `[ "$XROUTE_TEST_AWG_FAILURE" != yes ] || exit 1
printf 'awg-test key [2001:db8:700::1]:51820\n'`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XROUTE_TEST_WG_FAILURE", "")
	t.Setenv("XROUTE_TEST_AWG_FAILURE", "")
	t.Setenv("XROUTE_TEST_VPN_ROUTES", "")
	t.Setenv("XROUTE_TEST_WG_ENDPOINTS", "")
	t.Setenv("XROUTE_TEST_VPN_ROUTE", "203.0.113.0/24")
	t.Setenv("XROUTE_TEST_WG_ENDPOINT", "192.0.2.20")
	kinds := map[string]string{"wg-test": "WireGuard", "awg-test": "AmneziaWG"}
	ctx := t.Context()
	v4 := AutomaticIP{"203.0.113.0/24", "WireGuard · wg-test", "route"}
	v6 := AutomaticIP{"2001:db8:600::/48", "AmneziaWG · awg-test", "route"}
	wg := AutomaticIP{"192.0.2.20", "WireGuard · wg-test", "endpoint"}
	awg := AutomaticIP{"2001:db8:700::1", "AmneziaWG · awg-test", "endpoint"}
	full := discover(ctx, kinds, true)
	if !full.Complete || !slices.Contains(full.Addresses, v4) || !slices.Contains(full.Addresses, v6) ||
		!slices.Contains(full.Addresses, wg) || !slices.Contains(full.Addresses, awg) {
		t.Fatalf("full discovery lost a route or peer: %+v", full)
	}
	t.Setenv("XROUTE_TEST_VPN_ROUTE", "198.51.100.0/24")
	peers := discover(ctx, kinds, false)
	if !peers.Complete || !slices.Equal(peers.Interfaces, []string{"awg-test", "wg-test"}) ||
		!slices.Contains(peers.Addresses, wg) || !slices.Contains(peers.Addresses, awg) ||
		slices.ContainsFunc(peers.Addresses, func(ip AutomaticIP) bool { return ip.Kind != "endpoint" }) {
		t.Fatalf("endpoint discovery lost a device or peer, or included a route: %+v", peers)
	}
	calls, err := os.ReadFile(log)
	if err != nil || string(calls) != "-4 -j route show table all\n-6 -j route show table all\n" {
		t.Fatalf("endpoint discovery ran extra routing table commands: %q (%v)", calls, err)
	}
	t.Setenv("XROUTE_TEST_WG_ENDPOINT", "192.0.2.21")
	peers = discover(ctx, kinds, false)
	newPeer := AutomaticIP{"192.0.2.21", "WireGuard · wg-test", "endpoint"}
	if !peers.Complete || !slices.Contains(peers.Addresses, newPeer) || slices.Contains(peers.Addresses, wg) {
		t.Fatalf("endpoint discovery missed a new peer: %+v", peers)
	}
	peers = discover(ctx, map[string]string{"wg-test": "WireGuard"}, false)
	if !peers.Complete || !slices.Equal(peers.Interfaces, []string{"wg-test"}) || slices.Contains(peers.Addresses, awg) {
		t.Fatalf("endpoint discovery retained a removed device: %+v", peers)
	}
	for _, key := range []string{"XROUTE_TEST_WG_FAILURE", "XROUTE_TEST_AWG_FAILURE"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "yes")
			if discover(t.Context(), kinds, false).Complete {
				t.Fatal("an unreadable peer inventory was marked as complete")
			}
		})
	}
	if discover(ctx, nil, false).Complete {
		t.Fatal("an unreadable link inventory was marked as complete")
	}
	t.Run("peers take precedence over diagnostic prefixes", func(t *testing.T) {
		var routes, endpoints []string
		for i := range 300 {
			routes = append(routes, fmt.Sprintf(`{"dst":"10.0.%d.%d/32","dev":"wg-test"}`, i/256, i%256))
		}
		for i := range 255 {
			endpoints = append(endpoints, fmt.Sprintf("wg-test key 192.0.2.%d:51820\n", i))
		}
		t.Setenv("XROUTE_TEST_VPN_ROUTES", "["+strings.Join(routes, ",")+"]")
		t.Setenv("XROUTE_TEST_WG_ENDPOINTS", strings.Join(endpoints, ""))
		full := discover(t.Context(), kinds, true)
		last := AutomaticIP{"192.0.2.254", "WireGuard · wg-test", "endpoint"}
		if !full.Complete || len(full.Addresses) != 256 || !slices.Contains(full.Addresses, last) || !slices.Contains(full.Addresses, awg) ||
			slices.ContainsFunc(full.Addresses, func(ip AutomaticIP) bool { return ip.Kind != "endpoint" }) {
			t.Fatalf("diagnostic routes displaced peer exclusions: complete=%v inventory=%d", full.Complete, len(full.Addresses))
		}
	})
}
