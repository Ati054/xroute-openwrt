package internet

import (
	"context"
	"fmt"
	stdnet "net"
	"strings"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/proto"
)

// Dialer is the interface for dialing outbound connections.
type Dialer interface {
	// Dial dials a system connection to the given destination.
	Dial(ctx context.Context, destination net.Destination) (stat.Connection, error)

	// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
	DestIpAddress() net.IP

	// SetOutboundGateway set outbound gateway
	SetOutboundGateway(ctx context.Context, ob *session.Outbound)
}

// dialFunc is an interface to dial network connection to a specific destination.
type dialFunc func(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error)

var transportDialerCache = make(map[string]dialFunc)

// RegisterTransportDialer registers a Dialer with given name.
func RegisterTransportDialer(protocol string, dialer dialFunc) error {
	if _, found := transportDialerCache[protocol]; found {
		return errors.New(protocol, " dialer already registered")
	}
	transportDialerCache[protocol] = dialer
	return nil
}

// Dial dials a internet connection towards the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error) {
	if dest.Network == net.Network_TCP {
		if streamSettings == nil {
			s, err := ToMemoryStreamConfig(nil)
			if err != nil {
				return nil, errors.New("failed to create default stream settings").Base(err)
			}
			streamSettings = s
		}

		protocol := streamSettings.ProtocolName
		dialer := transportDialerCache[protocol]
		if dialer == nil {
			return nil, errors.New(protocol, " dialer not registered")
		}
		return dialer(ctx, dest, streamSettings)
	}

	if dest.Network == net.Network_UDP {
		udpDialer := transportDialerCache["udp"]
		if udpDialer == nil {
			return nil, errors.New("UDP dialer not registered")
		}
		return udpDialer(ctx, dest, streamSettings)
	}

	return nil, errors.New("unknown network ", dest.Network)
}

// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
func DestIpAddress() net.IP {
	return effectiveSystemDialer.DestIpAddress()
}

var (
	dnsClient dns.Client
	obm       outbound.Manager
)

type transportBootstrapKey struct{}

// TransportBootstrapResolver resolves the direct sockets needed to bring up
// a transport independently of its application DNS routing.
type TransportBootstrapResolver interface {
	LookupIP(context.Context, string, string) ([]net.IP, error)
	LookupSRV(context.Context, string, string, string) (string, []*stdnet.SRV, error)
	LookupTXT(context.Context, string) ([]string, error)
}

var transportBootstrapResolver TransportBootstrapResolver

// SetTransportBootstrapResolver must run before the transport starts dialing.
func SetTransportBootstrapResolver(resolver TransportBootstrapResolver) {
	transportBootstrapResolver = resolver
}

// WithTransportBootstrap directs host lookups for a transport's own socket
// through its bootstrap resolver before its proxied DNS route is available.
// Outbounds selected explicitly through dialerProxy retain their DNS policy.
func WithTransportBootstrap(ctx context.Context) context.Context {
	return context.WithValue(ctx, transportBootstrapKey{}, true)
}

// LookupDirectTransportIP supplies endpoints to transports which resolve before
// opening their socket. Explicit underlays and local names keep their own DNS.
func LookupDirectTransportIP(ctx context.Context, domain string, socket *SocketConfig) ([]net.IP, bool, error) {
	if transportBootstrapResolver == nil || socket.GetDialerProxy() != "" || socket.GetInterface() != "" ||
		socket.GetAddressPortStrategy() != AddressPortStrategy_None {
		return nil, false, nil
	}
	name := strings.ToLower(strings.TrimSuffix(domain, "."))
	if !strings.Contains(name, ".") || strings.HasSuffix(name, ".lan") || strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".home.arpa") || strings.HasSuffix(name, ".internal") {
		return nil, false, nil
	}
	if chain := session.OutboundsFromContext(ctx); len(chain) > 0 {
		gateway := chain[len(chain)-1].Gateway
		if gateway != nil && gateway != net.AnyIP && gateway != net.AnyIPv6 {
			return nil, false, nil
		}
	}
	ips, err := transportBootstrapResolver.LookupIP(ctx, "ip", domain)
	return ips, true, err
}

func lookupTransportIP(ctx context.Context, resolver TransportBootstrapResolver, domain string, strategy DomainStrategy, src net.Address) ([]net.IP, error) {
	lookup := func(ipv4, ipv6 bool) ([]net.IP, error) {
		switch {
		case ipv4 && ipv6:
			return resolver.LookupIP(ctx, "ip", domain)
		case ipv4:
			return resolver.LookupIP(ctx, "ip4", domain)
		case ipv6:
			return resolver.LookupIP(ctx, "ip6", domain)
		default:
			return nil, dns.ErrEmptyResponse
		}
	}
	ipv4, ipv6 := strategy.PreferIP4(), strategy.PreferIP6()
	if src != nil {
		ipv4 = src.Family().IsIPv4() && (ipv4 || strategy.FallbackIP4())
		ipv6 = src.Family().IsIPv6() && (ipv6 || strategy.FallbackIP6())
	}
	ips, err := lookup(ipv4, ipv6)
	if (len(ips) == 0 || err != nil) && src == nil && strategy.HasFallback() {
		ips, err = lookup(strategy.FallbackIP4(), strategy.FallbackIP6())
	}
	if err == nil && len(ips) == 0 {
		err = dns.ErrEmptyResponse
	}
	return ips, err
}

func LookupForIP(domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	if dnsClient == nil {
		return nil, errors.New("DNS client not initialized")
	}

	ips, _, err := dnsClient.LookupIP(domain, dns.IPOption{
		IPv4Enable: (localAddr == nil && strategy.PreferIP4()) || (localAddr != nil && localAddr.Family().IsIPv4() && (strategy.PreferIP4() || strategy.FallbackIP4())),
		IPv6Enable: (localAddr == nil && strategy.PreferIP6()) || (localAddr != nil && localAddr.Family().IsIPv6() && (strategy.PreferIP6() || strategy.FallbackIP6())),
	})
	{ // Resolve fallback
		if (len(ips) == 0 || err != nil) && strategy.HasFallback() && localAddr == nil {
			ips, _, err = dnsClient.LookupIP(domain, dns.IPOption{
				IPv4Enable: strategy.FallbackIP4(),
				IPv6Enable: strategy.FallbackIP6(),
			})
		}
	}

	if err == nil && len(ips) == 0 {
		return nil, dns.ErrEmptyResponse
	}
	return ips, err
}

func redirect(ctx context.Context, dst net.Destination, obt string, h outbound.Handler, release func()) net.Conn {
	errors.LogInfo(ctx, "redirecting request "+dst.String()+" to "+obt)
	outbounds := session.OutboundsFromContext(ctx)
	ctx = session.ContextWithOutbounds(ctx, append(outbounds, &session.Outbound{
		Target:  dst,
		Gateway: nil,
		Tag:     obt,
	})) // add another outbound in session ctx

	ur, uw := pipe.New(pipe.OptionsFromContext(ctx)...)
	dr, dw := pipe.New(pipe.OptionsFromContext(ctx)...)

	go outbound.DispatchRetained(context.WithoutCancel(ctx), h, &transport.Link{Reader: ur, Writer: dw}, release)
	var readerOpt cnc.ConnectionOption
	var udpPayloadCeiling int
	if dst.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(dr)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(dr)
		if path, ok := h.(interface{ UDPPayloadCeiling(net.Destination) int }); ok {
			udpPayloadCeiling = path.UDPPayloadCeiling(dst)
		}
	}
	nc := cnc.NewConnection(
		cnc.ConnectionInputMulti(uw),
		readerOpt,
		cnc.ConnectionUDPPayloadCeiling(udpPayloadCeiling),
		cnc.ConnectionOnClose(common.ChainedClosable{uw, dw}),
	)
	return nc
}

func checkAddressPortStrategy(ctx context.Context, dest net.Destination, sockopt *SocketConfig, resolver TransportBootstrapResolver) (*net.Destination, error) {
	if sockopt.AddressPortStrategy == AddressPortStrategy_None {
		return nil, nil
	}
	newDest := dest
	var OverridePort, OverrideAddress bool
	var OverrideBy string
	switch sockopt.AddressPortStrategy {
	case AddressPortStrategy_SrvPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "srv"
	case AddressPortStrategy_SrvAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_SrvPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_TxtPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "txt"
	case AddressPortStrategy_TxtAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "txt"
	case AddressPortStrategy_TxtPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "txt"
	default:
		return nil, errors.New("unknown AddressPortStrategy")
	}

	if !dest.Address.Family().IsDomain() {
		return nil, nil
	}

	if OverrideBy == "srv" {
		errors.LogDebug(ctx, "query SRV record for "+dest.Address.String())
		parts := strings.SplitN(dest.Address.String(), ".", 3)
		if len(parts) != 3 || !strings.HasPrefix(parts[0], "_") || !strings.HasPrefix(parts[1], "_") {
			return nil, errors.New("invalid address format", dest.Address.String())
		}
		_, srvRecords, err := resolver.LookupSRV(ctx, parts[0][1:], parts[1][1:], parts[2])
		if err != nil {
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		if len(srvRecords) == 0 {
			return nil, dns.ErrEmptyResponse
		}
		errors.LogDebug(ctx, "SRV record: "+fmt.Sprintf("addr=%s, port=%d, priority=%d, weight=%d", srvRecords[0].Target, srvRecords[0].Port, srvRecords[0].Priority, srvRecords[0].Weight))
		if OverridePort {
			newDest.Port = net.Port(srvRecords[0].Port)
		}
		if OverrideAddress {
			newDest.Address = net.ParseAddress(srvRecords[0].Target)
		}
		return &newDest, nil
	}
	if OverrideBy == "txt" {
		errors.LogDebug(ctx, "query TXT record for "+dest.Address.String())
		txtRecords, err := resolver.LookupTXT(ctx, dest.Address.String())
		if err != nil {
			errors.LogError(ctx, "failed to lookup SRV record: "+err.Error())
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		for _, txtRecord := range txtRecords {
			errors.LogDebug(ctx, "TXT record: "+txtRecord)
			addr_s, port_s, _ := net.SplitHostPort(string(txtRecord))
			addr := net.ParseAddress(addr_s)
			port, err := net.PortFromString(port_s)
			if err != nil {
				continue
			}

			if OverridePort {
				newDest.Port = port
			}
			if OverrideAddress {
				newDest.Address = addr
			}
			return &newDest, nil
		}
	}
	return nil, nil
}

func dialTransportBootstrap(ctx context.Context, resolver TransportBootstrapResolver, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	if !dest.Address.Family().IsDomain() {
		return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
	}
	strategy := DomainStrategy_AS_IS
	if sockopt != nil {
		strategy = sockopt.DomainStrategy
	}
	domain := dest.Address.Domain()
	ips, err := lookupTransportIP(ctx, resolver, domain, strategy, src)
	if err != nil && src == nil {
		// A soft one-family preference can use the other WAN family. Do
		// not repeat the same failed query for UseIP or configured fallbacks.
		switch strategy {
		case DomainStrategy_USE_IP4:
			ips, err = lookupTransportIP(ctx, resolver, domain, DomainStrategy_FORCE_IP6, nil)
		case DomainStrategy_USE_IP6:
			ips, err = lookupTransportIP(ctx, resolver, domain, DomainStrategy_FORCE_IP4, nil)
		}
	}
	if err != nil {
		return nil, errors.New("direct transport DNS bootstrap failed").Base(err)
	}
	if dest.Network == net.Network_TCP && len(ips) > 1 {
		if sockopt != nil && sockopt.HappyEyeballs != nil && sockopt.HappyEyeballs.TryDelayMs > 0 && sockopt.HappyEyeballs.MaxConcurrentTry > 0 {
			return TcpRaceDial(ctx, src, ips, dest.Port, sockopt, domain)
		}
		if !strategy.HasStrategy() {
			race := &SocketConfig{}
			if sockopt != nil {
				race = proto.CloneOf(sockopt)
			}
			race.HappyEyeballs = &HappyEyeballsConfig{TryDelayMs: 300, MaxConcurrentTry: 2}
			return TcpRaceDial(ctx, src, ips, dest.Port, race, domain)
		}
	}
	dest.Address = net.IPAddress(ips[dice.Roll(len(ips))])
	return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
}

// DialSystem calls system dialer to create a network connection.
func DialSystem(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	var src net.Address
	outbounds := session.OutboundsFromContext(ctx)
	var outboundName string
	var origTargetAddr net.Address
	if len(outbounds) > 0 {
		ob := outbounds[len(outbounds)-1]
		if sockopt == nil || len(sockopt.DialerProxy) == 0 {
			src = ob.Gateway
		}
		outboundName = ob.Name
		origTargetAddr = ob.OriginalTarget.Address
		if origTargetAddr == nil {
			origTargetAddr = ob.Target.Address
		}
	}
	marked := ctx.Value(transportBootstrapKey{}) != nil && (sockopt == nil || sockopt.DialerProxy == "")
	resolver := TransportBootstrapResolver(net.DefaultResolver)
	bootstrap := marked && transportBootstrapResolver != nil
	if bootstrap {
		resolver = transportBootstrapResolver
	}
	if sockopt != nil {
		if newDest, err := checkAddressPortStrategy(ctx, dest, sockopt, resolver); err == nil && newDest != nil {
			errors.LogInfo(ctx, "replace destination with "+newDest.String())
			dest = *newDest
		}
	}
	if bootstrap {
		return dialTransportBootstrap(ctx, resolver, src, dest, sockopt)
	}
	if sockopt == nil {
		return effectiveSystemDialer.Dial(ctx, src, dest, nil)
	}

	if sockopt.DomainStrategy.HasStrategy() && dest.Address.Family().IsDomain() {
		finalStrategy := sockopt.DomainStrategy
		if outboundName == "freedom" && dest.Network == net.Network_UDP && origTargetAddr != nil && src == nil {
			finalStrategy = finalStrategy.GetDynamicStrategy(origTargetAddr.Family())
		}
		var ips []net.IP
		var err error
		if marked {
			ips, err = lookupTransportIP(ctx, resolver, dest.Address.Domain(), finalStrategy, src)
		} else {
			ips, err = LookupForIP(dest.Address.Domain(), finalStrategy, src)
		}
		if err != nil {
			errors.LogErrorInner(ctx, err, "failed to resolve ip")
			if sockopt.DomainStrategy.ForceIP() {
				return nil, err
			}
		} else if sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 || len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {
			dest.Address = net.IPAddress(ips[dice.Roll(len(ips))])
			errors.LogInfo(ctx, "replace destination with "+dest.String())
		} else {
			return TcpRaceDial(ctx, src, ips, dest.Port, sockopt, dest.Address.String())
		}
	}

	if len(sockopt.DialerProxy) > 0 {
		if obm == nil {
			return nil, errors.New("there is no outbound manager for dialerProxy")
		}
		h, release := outbound.Acquire(obm, sockopt.DialerProxy)
		if h == nil {
			return nil, errors.New("there is no outbound handler for dialerProxy")
		}
		return redirect(ctx, dest, sockopt.DialerProxy, h, release), nil
	}

	return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
}

func InitSystemDialer(dc dns.Client, om outbound.Manager) {
	dnsClient = dc
	obm = om
}
