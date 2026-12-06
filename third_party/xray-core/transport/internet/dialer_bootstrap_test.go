package internet

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type fixtureWANResolver struct {
	*net.Resolver
	calls         int
	missingFamily string
}

func (r *fixtureWANResolver) LookupIP(_ context.Context, family, _ string) ([]net.IP, error) {
	r.calls++
	if family == r.missingFamily {
		return nil, io.ErrUnexpectedEOF
	}
	if family == "ip6" {
		return []net.IP{net.ParseIP("2001:db8::53")}, nil
	}
	return []net.IP{net.ParseIP("192.0.2.53")}, nil
}

type bootstrapDemoDialer struct {
	target net.Destination
}

func TestWireGuardEndpointBootstrapPreservesExplicitUnderlays(t *testing.T) {
	oldResolver := transportBootstrapResolver
	resolver := new(fixtureWANResolver)
	SetTransportBootstrapResolver(resolver)
	t.Cleanup(func() { SetTransportBootstrapResolver(oldResolver) })
	if ips, direct, err := LookupDirectTransportIP(t.Context(), "direct.example.test", nil); !direct || err != nil || len(ips) != 1 {
		t.Fatal("unbound direct WireGuard did not use WAN bootstrap", err)
	}
	const host = "private.example.test"
	for _, socket := range []*SocketConfig{
		{DialerProxy: "explicit-transit"}, {Interface: "wg0"}, {AddressPortStrategy: AddressPortStrategy_SrvPortOnly},
	} {
		if ips, direct, err := LookupDirectTransportIP(t.Context(), host, socket); direct || err != nil || len(ips) != 0 {
			t.Fatal("an explicit underlay went to WAN DNS", err)
		}
	}
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Gateway: net.ParseAddress("192.0.2.27")}})
	if _, direct, _ := LookupDirectTransportIP(ctx, host, nil); direct || resolver.calls != 1 {
		t.Fatal("an explicit source address went to WAN DNS")
	}
	for _, name := range []string{"router", "router.lan.", "vpn.home.arpa", "gateway.internal"} {
		if _, direct, _ := LookupDirectTransportIP(t.Context(), name, nil); direct || resolver.calls != 1 {
			t.Fatal("a local endpoint went to ISP DNS")
		}
	}
}

func (d *bootstrapDemoDialer) DestIpAddress() net.IP { return nil }

func (d *bootstrapDemoDialer) Dial(_ context.Context, _ net.Address, dest net.Destination, _ *SocketConfig) (net.Conn, error) {
	d.target = dest
	return nil, io.EOF
}

func TestCloudTransportBootstrapNeverWaitsForXrayDNSOnDirectSocket(t *testing.T) {
	oldSystemDialer, oldDNSClient := effectiveSystemDialer, dnsClient
	dialer := new(bootstrapDemoDialer)
	UseAlternativeSystemDialer(dialer)
	dnsClient = nil
	t.Cleanup(func() {
		UseAlternativeSystemDialer(oldSystemDialer)
		dnsClient = oldDNSClient
	})

	destination := net.TCPDestination(net.DomainAddress("localhost"), 443)
	force := &SocketConfig{DomainStrategy: DomainStrategy_FORCE_IP4}
	ctx := WithTransportBootstrap(context.Background())
	if _, err := DialSystem(ctx, destination, force); err != io.EOF || dialer.target.Address == nil ||
		!dialer.target.Address.Family().IsIPv4() || !dialer.target.Address.IP().IsLoopback() {
		t.Fatalf("direct transport got destination %v and error %v", dialer.target, err)
	}
	// The same mark must not let an explicit detour resolve via the OS.
	dialer.target = net.Destination{}
	force.DialerProxy = "transport-detour"
	if _, err := DialSystem(ctx, destination, force); err == nil || !strings.Contains(err.Error(), "DNS client not initialized") ||
		dialer.target.Address != nil {
		t.Fatalf("the detour bypassed Xray DNS: target %v, error %v", dialer.target, err)
	}
}

func TestWANBootstrapAppliesOnlyToMarkedDirectSockets(t *testing.T) {
	oldSystemDialer, oldWANResolver := effectiveSystemDialer, transportBootstrapResolver
	dialer := new(bootstrapDemoDialer)
	resolver := new(fixtureWANResolver)
	UseAlternativeSystemDialer(dialer)
	SetTransportBootstrapResolver(resolver)
	t.Cleanup(func() {
		UseAlternativeSystemDialer(oldSystemDialer)
		SetTransportBootstrapResolver(oldWANResolver)
	})
	ctx := WithTransportBootstrap(t.Context())
	domain := net.TCPDestination(net.DomainAddress("carrier.invalid"), 443)
	if _, err := DialSystem(ctx, domain, nil); err != io.EOF || dialer.target.Address.String() != "192.0.2.53" {
		t.Fatalf("AsIs did not resolve through WAN bootstrap: %v, %v", dialer.target, err)
	}
	if _, err := DialSystem(ctx, domain, &SocketConfig{DomainStrategy: DomainStrategy_FORCE_IP6}); err != io.EOF ||
		!dialer.target.Address.IP().Equal(net.ParseIP("2001:db8::53")) {
		t.Fatalf("WAN bootstrap did not respect ForceIPv6: %v, %v", dialer.target, err)
	}
	if _, err := DialSystem(t.Context(), domain, nil); err != io.EOF || dialer.target.Address != domain.Address {
		t.Fatalf("ordinary unmarked dial did not retain system resolution: %v, %v", dialer.target, err)
	}
	literal := net.TCPDestination(net.IPAddress(net.ParseIP("198.51.100.53")), 443)
	if _, err := DialSystem(ctx, literal, nil); err != io.EOF || !dialer.target.Address.IP().Equal(literal.Address.IP()) {
		t.Fatalf("numeric transport was changed: %v, %v", dialer.target, err)
	}
	h3 := net.UDPDestination(domain.Address, domain.Port)
	if _, err := DialSystem(ctx, h3, nil); err != io.EOF || dialer.target.Network != net.Network_UDP ||
		!dialer.target.Address.IP().Equal(net.ParseIP("192.0.2.53")) {
		t.Fatalf("UDP cloud transport did not resolve through WAN: %v, %v", dialer.target, err)
	}
	dialer.target = net.Destination{}
	if _, err := DialSystem(ctx, domain, &SocketConfig{DialerProxy: "explicit-transit"}); err == nil ||
		!strings.Contains(err.Error(), "outbound manager") || dialer.target.Address != nil || resolver.calls != 3 {
		t.Fatalf("explicit transit was resolved or dialed locally: %v, %v, WAN calls=%d", dialer.target, err, resolver.calls)
	}
	resolver.missingFamily = "ip4"
	if _, err := DialSystem(ctx, domain, &SocketConfig{DomainStrategy: DomainStrategy_USE_IP4}); err != io.EOF ||
		!dialer.target.Address.IP().Equal(net.ParseIP("2001:db8::53")) || resolver.calls != 5 {
		t.Fatalf("soft WAN IPv4 preference did not fall back to IPv6 once: %v, %v, WAN calls=%d", dialer.target, err, resolver.calls)
	}
}
