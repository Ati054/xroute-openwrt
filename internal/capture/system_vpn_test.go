package capture

import (
	"errors"
	"slices"
	"testing"
)

func TestSystemVPNDNSIsTakenOnlyFromTheSelectedTunnel(t *testing.T) {
	kinds := map[string]string{"awg0": "AmneziaWG", "wg0": "WireGuard"}
	const tunnel = `{"up":true,"l3_device":"awg0","dns-server":["10.0.3.53","fe80::53","127.0.0.1","10.0.3.53"]}`
	device, servers, err := parseSystemVPN([]byte(tunnel), kinds, nil)
	if err != nil || device != "awg0" || servers != nil {
		t.Fatal(device, servers, err)
	}
	_, servers, err = parseSystemVPN([]byte(tunnel), kinds, []string{"192.0.2.53", "fe80::53", "192.0.2.53"})
	if err != nil || !slices.Equal(servers, []string{"192.0.2.53", "fe80::53%awg0"}) {
		t.Fatal(servers, err)
	}
	for _, invalid := range []string{"127.0.0.1", "0.0.0.0", "169.254.1.1", "::ffff:127.0.0.2", "1.1.1.1/24", "fe80::53%awg0",
		"255.255.255.255", "::ffff:255.255.255.255", "::ffff:ffff:ffff"} {
		if _, _, err := parseSystemVPN([]byte(tunnel), kinds, []string{"192.0.2.53", invalid}); !errors.Is(err, ErrSystemVPNUnavailable) {
			t.Fatalf("invalid explicit DNS %q was admitted: %v", invalid, err)
		}
	}
	if _, servers, err := parseSystemVPN([]byte(`{"up":true,"l3_device":"wg0"}`), kinds, nil); err != nil || servers != nil {
		t.Fatal("a tunnel without netifd DNS must be usable", servers, err)
	}
	for _, status := range []string{
		`{"up":false,"l3_device":"awg0","dns-server":["10.0.3.53"]}`,
		`{"up":true,"l3_device":"wan","dns-server":["192.0.2.53"]}`,
	} {
		if _, _, err := parseSystemVPN([]byte(status), kinds, nil); !errors.Is(err, ErrSystemVPNUnavailable) {
			t.Fatal("invalid binding was admitted", err)
		}
	}
}
