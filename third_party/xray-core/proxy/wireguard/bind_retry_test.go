package wireguard

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/device"
)

func TestRetryEndpointKeepsOneCookieRetryOnCurrentAddress(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.1:51820")
	second := netip.MustParseAddrPort("[2001:db8::1]:51820")
	ep := endpointFor(first, []netip.AddrPort{first, second}).(*retryEndpoint)
	packet := make([]byte, device.MessageInitiationSize)
	packet[0] = device.MessageInitiationType
	if got := ep.destination(packet); got != first {
		t.Fatalf("first handshake used %v", got)
	}
	packet[len(packet)-1] = 1 // an accepted cookie yields a nonzero MAC2
	if got := ep.destination(packet); got != first {
		t.Fatalf("cookie response used %v", got)
	}
	if got := ep.destination(packet); got != second {
		t.Fatalf("unanswered cookie retry did not advance: %v", got)
	}
	if got := ep.destination([]byte{device.MessageTransportType}); got != first {
		t.Fatalf("a pending handshake moved data to %v", got)
	}
	resolved := endpointFor(second, ep.candidates).(*retryEndpoint)
	if got := resolved.destination([]byte{device.MessageTransportType}); got != second {
		t.Fatalf("data did not follow the authenticated endpoint: %v", got)
	}
}
