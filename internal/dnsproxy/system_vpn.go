package dnsproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

const SystemVPNDNSFile = "RESPROXY_SYSTEM_VPN_DNS_FILE"

type systemVPNUpstreams struct {
	servers      []Endpoint
	preferred    atomic.Uint32
	tcpPreferred []dnsTransportPreference
}

func newSystemVPNUpstreams(settings dnsroute.InterfaceDNS) *systemVPNUpstreams {
	if !settings.Servers[0].IsValid() {
		return nil
	}
	upstreams := &systemVPNUpstreams{}
	if settings.Index <= 0 {
		// Keep the explicit selection. An unavailable binding must never
		// turn an explicit VPN resolver into an inherited one.
		return upstreams
	}
	for _, address := range settings.Servers {
		if address.IsValid() {
			upstreams.servers = append(upstreams.servers, Endpoint{Protocol: "dns",
				Address: netip.AddrPortFrom(address, 53).String(), InterfaceIndex: settings.Index,
				Interface: settings.Device, VPNNetwork: settings.Network})
		}
	}
	upstreams.tcpPreferred = make([]dnsTransportPreference, len(upstreams.servers))
	return upstreams
}

func (r *systemVPNUpstreams) exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(r.servers) == 0 {
		return nil, errors.New("VPN DNS interface unavailable")
	}
	return exchangeDNSUpstreams(ctx, r.servers, &r.preferred, r.tcpPreferred, query)
}

// SystemVPNResolver resolves outbound destinations with the applied XRoute
// proxy DNS. All sockets, including upstream hostname bootstrap, use the VPN.
type SystemVPNResolver struct {
	path       string
	mu         sync.Mutex
	transports map[systemVPNTransportKey]*http.Transport
}

type systemVPNTransportKey struct {
	device string
	index  int
	url    string
}

func NewSystemVPNResolver(path string) *SystemVPNResolver {
	return &SystemVPNResolver{path: path, transports: make(map[systemVPNTransportKey]*http.Transport)}
}

func (r *SystemVPNResolver) LookupIP(ctx context.Context, device, name string) (net.IP, error) {
	if device == "" {
		return nil, errors.New("missing VPN interface")
	}
	body, err := os.ReadFile(r.path)
	if err != nil {
		return nil, errors.New("XRoute VPN DNS settings unavailable")
	}
	endpoint, err := ParseEndpoint(string(body), false)
	if err != nil {
		return nil, errors.New("XRoute VPN DNS settings invalid")
	}
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, errors.New("XRoute VPN DNS interface unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	binding := Endpoint{Interface: iface.Name, InterfaceIndex: iface.Index}
	dial := (&net.Dialer{Timeout: 2 * time.Second, Control: bindDNSInterfaceIndex(context.Background(), binding)}).DialContext
	bound := func(ctx context.Context, network, address string) (net.Conn, error) {
		// net/http may continue a dial after the requesting lookup exits.
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return dial(ctx, network, address)
		}
		addresses, err := r.bootstrap(ctx, iface, host, dial)
		if err != nil {
			return nil, err
		}
		for _, ip := range addresses {
			attempt, stop := context.WithTimeout(ctx, 800*time.Millisecond)
			conn, err := dial(attempt, network, net.JoinHostPort(ip.String(), port))
			stop()
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, errors.New("VPN could not reach XRoute DNS")
	}

	var exchange func(context.Context, []byte) ([]byte, error)
	if endpoint.Protocol == "doh" {
		client := &http.Client{Transport: r.transport(iface, endpoint.URL, bound)}
		exchange = func(ctx context.Context, query []byte) ([]byte, error) {
			return exchangeDoH(ctx, client, endpoint.URL, query)
		}
	} else {
		exchange = func(ctx context.Context, query []byte) ([]byte, error) {
			response, err := exchangeWireWithDial(ctx, endpoint, query, true, 0, false, bound)
			if err == nil && !matchingQuestion(query, response) {
				return nil, errDNSResponseMismatch
			}
			return response, err
		}
	}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if assigned, err := iface.Addrs(); err == nil {
		var ipv4, ipv6 bool
		for _, address := range assigned {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.To4() != nil {
				ipv4 = true
			} else {
				ipv6 = true
			}
		}
		if ipv4 != ipv6 {
			if ipv4 {
				types = types[:1]
			} else {
				types = types[1:]
			}
		}
	}
	addresses, err := lookupSystemVPNIPs(ctx, name, types, exchange)
	if err != nil || len(addresses) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("XRoute VPN DNS resolution failed")
	}
	return addresses[0], nil
}

func (r *SystemVPNResolver) bootstrap(ctx context.Context, iface *net.Interface, host string,
	dial func(context.Context, string, string) (net.Conn, error),
) ([]net.IP, error) {
	// Only the configured DNS server's hostname is bootstrapped. Numeric
	// Cloudflare endpoints keep this independent of OpenWrt's resolver.
	endpoints := [...]string{"https://1.1.1.1/dns-query", "https://[2606:4700:4700::1111]/dns-query"}
	clients := [len(endpoints)]http.Client{}
	for i, endpoint := range endpoints {
		clients[i].Transport = r.transport(iface, endpoint, dial)
	}
	return lookupSystemVPNIPs(ctx, host, []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}, func(ctx context.Context, query []byte) ([]byte, error) {
		for i, endpoint := range endpoints {
			attempt, stop := context.WithTimeout(ctx, time.Second)
			result, err := exchangeDoH(attempt, &clients[i], endpoint, query)
			stop()
			if err == nil {
				return result, nil
			}
		}
		return nil, errors.New("XRoute DNS server hostname could not be resolved through VPN")
	})
}

func lookupSystemVPNIPs(ctx context.Context, name string, types []dnsmessage.Type, exchange func(context.Context, []byte) ([]byte, error)) ([]net.IP, error) {
	return lookupTransportIPs(ctx, types,
		func(ctx context.Context, typ dnsmessage.Type) ([]dnsmessage.Resource, error) {
			_, answers, err := lookupTransportRecords(ctx, name, typ, "XRoute VPN DNS", exchange)
			return answers, err
		})
}

func (r *SystemVPNResolver) transport(iface *net.Interface, endpoint string, dial func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	// An interface recreated by netifd keeps its name, while pooled sockets
	// remain bound to its old kernel index. Bootstrap uses the same fence.
	key := systemVPNTransportKey{device: iface.Name, index: iface.Index, url: endpoint}
	r.mu.Lock()
	defer r.mu.Unlock()
	if transport := r.transports[key]; transport != nil {
		return transport
	}
	if len(r.transports) >= 12 {
		for previous, transport := range r.transports {
			transport.CloseIdleConnections()
			delete(r.transports, previous)
			break
		}
	}
	transport := &http.Transport{
		DialContext: dial, ForceAttemptHTTP2: true, MaxConnsPerHost: 8, MaxIdleConnsPerHost: 2,
		TLSHandshakeTimeout: 2 * time.Second, IdleConnTimeout: 30 * time.Second,
	}
	r.transports[key] = transport
	return transport
}
