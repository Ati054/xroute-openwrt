package dnsproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/xdrive"
	"golang.org/x/net/dns/dnsmessage"
)

func bootstrapDNSFixture(t *testing.T, answer func(dnsmessage.Question) []dnsmessage.Resource) (Endpoint, *atomic.Int32) {
	t.Helper()
	return bootstrapWANResponder(t, func(query *dnsmessage.Message) bool {
		query.Answers = answer(query.Questions[0])
		return true
	})
}

func bootstrapWANResponder(t *testing.T, respond func(*dnsmessage.Message) bool) (Endpoint, *atomic.Int32) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	var calls atomic.Int32
	go func() {
		var buffer [4096]byte
		for {
			n, peer, err := socket.ReadFrom(buffer[:])
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			calls.Add(1)
			query.Response = true
			query.RecursionAvailable = true
			if !respond(&query) {
				continue
			}
			if wire, err := query.Pack(); err == nil {
				_, _ = socket.WriteTo(wire, peer)
			}
		}
	}()
	return Endpoint{Protocol: "udp", Address: socket.LocalAddr().String()}, &calls
}

func bootstrapFixtureResolver(endpoint Endpoint) *WANTransportResolver {
	resolver := &WANTransportResolver{validUntil: time.Now().Add(time.Hour)}
	resolver.state.current.Store(&wanDNSSnapshot{servers: []Endpoint{endpoint}})
	return resolver
}

func bootstrapTestAnswer(name dnsmessage.Name, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 60}, Body: body}
}

func TestWireGuardWANResolverRestrictsOnlyConfirmedIPv4Uplink(t *testing.T) {
	var ipv4, ipv6 atomic.Int32
	dns, _ := bootstrapDNSFixture(t, func(q dnsmessage.Question) []dnsmessage.Resource {
		if q.Type == dnsmessage.TypeAAAA {
			ipv6.Add(1)
			return []dnsmessage.Resource{bootstrapTestAnswer(q.Name, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::10").As16()})}
		}
		ipv4.Add(1)
		return []dnsmessage.Resource{bootstrapTestAnswer(q.Name, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}})}
	})
	resolver := bootstrapFixtureResolver(dns)
	const v4 = `{"interface":"wan","up":true,"proto":"dhcp","l3_device":"eth0","dns-server":["192.0.2.53"],"route":[{"target":"0.0.0.0","mask":0}]}`
	const v6 = `{"interface":"wan6","up":true,"proto":"dhcpv6","l3_device":"eth1","route":[{"target":"::","mask":0}]}`
	lookup := func(extra string, vpnKinds map[string]string) {
		t.Helper()
		body := []byte(`{"interface":[` + v4 + `,` + extra + `]}`)
		if _, err := parseWANUplinks(body, nil, vpnKinds, Endpoint{}, &resolver.families); err != nil {
			t.Fatal(err)
		}
	}
	lookup(v6, map[string]string{"eth1": "wireguard"})
	const host = "local-wireguard.example.test"
	if addresses, err := resolver.LookupIP(t.Context(), "ip", host); err != nil || len(addresses) != 1 || addresses[0].To4() == nil || ipv4.Load() != 1 || ipv6.Load() != 0 {
		t.Fatal("IPv4-only WAN did not constrain DNS to A", err)
	}
	if addresses, err := resolver.LookupIP(t.Context(), "ip6", host); err == nil || len(addresses) != 0 || ipv6.Load() != 0 || strings.Contains(err.Error(), host) {
		t.Fatal("unroutable IPv6 was queried or private hostname leaked")
	}
	lookup(v6, nil)
	if addresses, err := resolver.LookupIP(t.Context(), "ip", host); err != nil || len(addresses) != 2 || ipv6.Load() != 1 {
		t.Fatal("a confirmed second WAN without peer DNS did not re-enable IPv6 answers", err)
	}
}

func TestXDriveColdStartUsesVerifiedWANWhenRouterDNSIsDown(t *testing.T) {
	var requests atomic.Int32
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=fixture-access/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodPut:
			requests.Add(1)
		case http.MethodGet:
			_, _ = io.WriteString(w, "<ListBucketResult></ListBucketResult>")
		}
	}))
	defer store.Close()
	isp, dnsCalls := bootstrapDNSFixture(t, func(question dnsmessage.Question) []dnsmessage.Resource {
		switch {
		case question.Name.String() == "cold-storage.invalid.":
			return []dnsmessage.Resource{bootstrapTestAnswer(question.Name, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("canonical-storage.invalid.")})}
		case question.Name.String() == "canonical-storage.invalid." && question.Type == dnsmessage.TypeA:
			return []dnsmessage.Resource{
				bootstrapTestAnswer(dnsmessage.MustNewName("unrelated.invalid."), &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}}),
				bootstrapTestAnswer(question.Name, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}),
			}
		}
		return nil
	})
	resolver := &WANTransportResolver{validUntil: time.Now().Add(time.Hour)}
	// The production bootstrap discovers and validates physical WAN
	// endpoints via netifd. Exercise the exchange against a local ISP DNS
	// double after that boundary, without opening external connections.
	resolver.state.current.Store(&wanDNSSnapshot{servers: []Endpoint{isp}, key: "fixture-isp"})
	oldSystem, oldXraySystem := net.DefaultResolver, xnet.DefaultResolver
	var routerCalls atomic.Int32
	routerResolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		routerCalls.Add(1)
		return nil, errors.New("router DNS is down at boot")
	}}
	net.DefaultResolver, xnet.DefaultResolver = routerResolver, routerResolver
	internet.SetTransportBootstrapResolver(resolver)
	t.Cleanup(func() {
		internet.SetTransportBootstrapResolver(nil)
		net.DefaultResolver, xnet.DefaultResolver = oldSystem, oldXraySystem
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	config := &internet.MemoryStreamConfig{ProtocolName: "xdrive", ProtocolSettings: &xdrive.Config{
		Service: "s3", RemoteFolder: "test-prefix", Secrets: []string{"fixture-access", "fixture-secret"},
		S3: &xdrive.S3Config{Endpoint: strings.Replace(store.URL, "127.0.0.1", "cold-storage.invalid", 1), Bucket: "fixture-bucket", PathStyle: true},
	}}
	client, err := xdrive.Dial(ctx, xnet.TCPDestination(xnet.DomainAddress("allowed.invalid"), 443), config)
	if err != nil {
		t.Fatalf("no XDRIVE session during cold boot: %v", err)
	}
	defer client.Close()
	if requests.Load() == 0 || dnsCalls.Load() < 2 || routerCalls.Load() != 0 {
		t.Fatalf("cold XDRIVE startup did not use WAN DNS only: store=%d WAN=%d router=%d", requests.Load(), dnsCalls.Load(), routerCalls.Load())
	}
	// A new cloud carrier must fail closed when the verified WAN goes down,
	// even when some other local resolver could return a result.
	resolver.state.current.Store(&wanDNSSnapshot{key: "unavailable"})
	dest := xnet.TCPDestination(xnet.DomainAddress("not-cached.invalid"), 443)
	_, err = internet.DialSystem(internet.WithTransportBootstrap(ctx), dest, &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_USE_IP4})
	if err == nil || routerCalls.Load() != 0 {
		t.Fatal("WAN loss fell through to a different DNS path")
	}
}

func TestWANTransportBootstrapRetriesColdNetifdAndDiscardsStaleState(t *testing.T) {
	var calls int
	resolver := &WANTransportResolver{state: wanDNSState{lookup: func(context.Context) ([]Endpoint, error) {
		calls++
		switch calls {
		case 1:
			return nil, errWANDNSPending
		case 2:
			return []Endpoint{{Address: "192.0.2.53:53", Interface: "wan-fixture", WANIdentity: "online"}}, nil
		default:
			return nil, errors.New("netifd status unreadable")
		}
	}}}
	if _, _, err := resolver.snapshot(t.Context()); !errors.Is(err, errWANDNSPending) {
		t.Fatal("startup should wait for ISP DNS rather than using a local fallback", err)
	}
	if _, _, err := resolver.snapshot(t.Context()); !errors.Is(err, errWANDNSPending) || calls != 1 {
		t.Fatal("concurrent startup lookup would repeat netifd discovery")
	}
	resolver.validUntil = time.Time{}
	if state, _, err := resolver.snapshot(t.Context()); err != nil || state.servers[0].Address != "192.0.2.53:53" {
		t.Fatal("failed to pick up WAN DNS after a delayed lease", err)
	}
	resolver.validUntil = time.Time{}
	if _, _, err := resolver.snapshot(t.Context()); err == nil {
		t.Fatal("stale WAN resolver reused after discovery could not verify it")
	}
}

func TestWANTransportBootstrapUsesConfiguredLiteralOnlyOnPhysicalWAN(t *testing.T) {
	dump := func(device, dns string) []byte {
		return []byte(`{"interface":[{"up":true,"interface":"wan","proto":"dhcp","l3_device":"` + device +
			`","dns-server":` + dns + `,"route":[{"target":"0.0.0.0","mask":0}]}]}`)
	}
	configured, err := ParseEndpoint("https://192.0.2.53/dns-query", true)
	if err != nil {
		t.Fatal(err)
	}
	servers, err := parseWANDNSWithFallback(dump("eth0", `[]`), nil, nil, configured)
	if err != nil || len(servers) != 1 || servers[0].Protocol != "doh" || servers[0].Interface != "eth0" || servers[0].URL != configured.URL {
		t.Fatal("the configured endpoint did not preserve its transport and physical uplink", servers, err)
	}
	servers, err = parseWANDNSWithFallback(dump("eth0", `["198.51.100.53"]`), nil, nil, configured)
	if err != nil || len(servers) != 1 || servers[0].Protocol != "udp" || servers[0].Address != "198.51.100.53:53" {
		t.Fatal("configured endpoint overrode the usable WAN DNS servers", servers, err)
	}
	if _, err := parseWANDNSWithFallback(dump("wg0", `[]`), nil, map[string]string{"wg0": "wireguard"}, configured); !errors.Is(err, errWANDNSUnavailable) {
		t.Fatal("fallback permitted an unverified uplink", err)
	}
	if _, err := parseWANDNSWithFallback(dump("eth0", `[]`), map[netip.Addr]bool{netip.MustParseAddr("192.0.2.53"): true}, nil, configured); !errors.Is(err, errWANDNSPending) {
		t.Fatal("fallback accepted the router as its own upstream", err)
	}
	for _, raw := range []string{"https://resolver.example/dns-query", "https://127.0.0.1/dns-query", "https://[2001:db8::53]/dns-query"} {
		endpoint, err := ParseEndpoint(raw, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseWANDNSWithFallback(dump("eth0", `[]`), nil, nil, endpoint); !errors.Is(err, errWANDNSPending) {
			t.Fatal("fallback accepted a recursive or unreachable endpoint", err)
		}
	}
}

func TestWANTransportBootstrapSupportsSocketAddressOverrides(t *testing.T) {
	isp, calls := bootstrapDNSFixture(t, func(question dnsmessage.Question) []dnsmessage.Resource {
		switch {
		case question.Name.String() == "_carrier._tcp.node.invalid." && question.Type == dnsmessage.TypeSRV:
			return []dnsmessage.Resource{
				bootstrapTestAnswer(question.Name, &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("reserve.invalid."), Port: 9090, Priority: 20}),
				bootstrapTestAnswer(question.Name, &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("primary.invalid."), Port: 8443, Priority: 10}),
			}
		case question.Name.String() == "node.invalid." && question.Type == dnsmessage.TypeTXT:
			return []dnsmessage.Resource{bootstrapTestAnswer(question.Name, &dnsmessage.TXTResource{TXT: []string{"new.", "invalid:443"}})}
		default:
			return nil
		}
	})
	resolver := &WANTransportResolver{validUntil: time.Now().Add(time.Hour)}
	resolver.state.current.Store(&wanDNSSnapshot{servers: []Endpoint{isp}})
	_, srv, err := resolver.LookupSRV(t.Context(), "carrier", "tcp", "node.invalid")
	if err != nil || len(srv) != 2 || srv[0].Target != "primary.invalid." || srv[0].Port != 8443 {
		t.Fatal("WAN lookup did not preserve prioritised SRV address and port settings", err)
	}
	txt, err := resolver.LookupTXT(t.Context(), "node.invalid")
	if err != nil || len(txt) != 1 || txt[0] != "new.invalid:443" || calls.Load() != 2 {
		t.Fatal("WAN lookup did not preserve TXT address and port settings", err)
	}
}

func TestWANTransportBootstrapUsesHealthyFamilyWhenCompanionIsSilent(t *testing.T) {
	host := dnsmessage.MustNewName("dual-stack-fixture.invalid.")
	alias := dnsmessage.MustNewName("canonical-fixture.invalid.")
	for _, tc := range []struct {
		name    string
		family  dnsmessage.Type
		address net.IP
		answer  dnsmessage.ResourceBody
	}{
		{"ipv4", dnsmessage.TypeA, net.IPv4(127, 0, 0, 1), &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}},
		{"ipv6", dnsmessage.TypeAAAA, net.IPv6loopback, &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isp, calls := bootstrapWANResponder(t, func(msg *dnsmessage.Message) bool {
				question := msg.Questions[0]
				if question.Type != tc.family {
					return false
				}
				if equalDNSNames(question.Name, host) {
					msg.Answers = []dnsmessage.Resource{bootstrapTestAnswer(host, &dnsmessage.CNAMEResource{CNAME: alias})}
				} else if equalDNSNames(question.Name, alias) {
					msg.Answers = []dnsmessage.Resource{bootstrapTestAnswer(alias, tc.answer)}
				}
				return true
			})
			resolver := bootstrapFixtureResolver(isp)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			addresses, err := resolver.LookupIP(ctx, "ip", host.String())
			if err != nil || len(addresses) != 1 || !addresses[0].Equal(tc.address) || ctx.Err() != nil {
				t.Fatalf("companion family consumed the caller's deadline: %v, %v (ctx: %v)", addresses, err, ctx.Err())
			}
			if calls.Load() < 3 {
				t.Fatal("did not exercise both families and an independent CNAME target")
			}
		})
	}
}

func TestWANTransportBootstrapRetainsBothFamiliesWithinGrace(t *testing.T) {
	host := "dual-stack-grace.invalid"
	isp, _ := bootstrapDNSFixture(t, func(question dnsmessage.Question) []dnsmessage.Resource {
		var answer dnsmessage.ResourceBody = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
		if question.Type == dnsmessage.TypeAAAA {
			time.Sleep(35 * time.Millisecond)
			answer = &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}
		}
		return []dnsmessage.Resource{bootstrapTestAnswer(question.Name, answer)}
	})
	addresses, err := bootstrapFixtureResolver(isp).LookupIP(t.Context(), "ip", host)
	if err != nil || len(addresses) != 2 || addresses[0].Equal(addresses[1]) {
		t.Fatalf("WAN grace did not retain the companion family: %v, %v", addresses, err)
	}
}

func TestWANTransportBootstrapAdaptsToShortCallerDeadline(t *testing.T) {
	resolverIP, calls := bootstrapWANResponder(t, func(msg *dnsmessage.Message) bool {
		question := msg.Questions[0]
		if question.Type == dnsmessage.TypeAAAA {
			return false
		}
		msg.Answers = []dnsmessage.Resource{bootstrapTestAnswer(question.Name, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})}
		return true
	})
	resolver := bootstrapFixtureResolver(resolverIP)
	const host = "short-deadline.invalid"
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if addresses, err := resolver.LookupIP(expired, "ip", host); len(addresses) != 0 || !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 0 {
		t.Fatalf("expired caller unexpectedly performed WAN DNS: %v, %v", addresses, err)
	}
	short, cancelShort := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancelShort()
	addresses, err := resolver.LookupIP(short, "ip", host)
	if err != nil || len(addresses) != 1 || short.Err() != nil {
		t.Fatalf("fixed grace outlived a short caller deadline: %v, %v (ctx: %v)", addresses, err, short.Err())
	}
}

func TestWANTransportBootstrapNXDomainCannotHideOtherFamilyOrExposeHost(t *testing.T) {
	const privateHost = "private-account-canary.invalid"
	isp, _ := bootstrapWANResponder(t, func(msg *dnsmessage.Message) bool {
		question := msg.Questions[0]
		if question.Type == dnsmessage.TypeA {
			msg.RCode = dnsmessage.RCodeNameError
		} else {
			msg.Answers = []dnsmessage.Resource{bootstrapTestAnswer(question.Name, &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}})}
		}
		return true
	})
	resolver := bootstrapFixtureResolver(isp)
	addresses, err := resolver.LookupIP(t.Context(), "ip", privateHost)
	if err != nil || len(addresses) != 1 || !addresses[0].Equal(net.IPv6loopback) {
		t.Fatalf("one NXDOMAIN masked the other family: %v, %v", addresses, err)
	}
	_, err = resolver.LookupIP(t.Context(), "ip4", privateHost)
	var notFound *net.DNSError
	if !errors.As(err, &notFound) || !notFound.IsNotFound ||
		strings.Contains(err.Error(), privateHost) || strings.Contains(err.Error(), isp.Address) {
		t.Fatal("WAN bootstrap NXDOMAIN lost its classification or exposed private details")
	}
	networkErr := &net.OpError{Op: "read", Net: "udp", Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: 53}, Err: io.ErrUnexpectedEOF}
	var retry *net.DNSError
	if err = wanTransportExchangeError(networkErr); !errors.As(err, &retry) || !retry.IsTemporary ||
		strings.Contains(err.Error(), "192.0.2.99") {
		t.Fatal("WAN transport error lost retry classification or exposed the resolver address")
	}
}
