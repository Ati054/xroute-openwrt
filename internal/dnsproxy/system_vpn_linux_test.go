package dnsproxy

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

func TestSystemVPNDNSUsesAppliedEndpointAndRequiresBinding(t *testing.T) {
	first := systemVPNTestDNS(t, [4]byte{192, 0, 2, 11})
	second := systemVPNTestDNS(t, [4]byte{192, 0, 2, 22})
	path := filepath.Join(t.TempDir(), "vpn-dns")
	resolver := NewSystemVPNResolver(path)
	const name = "vpn-only.example."
	if _, err := resolver.LookupIP(t.Context(), "lo", name); err == nil {
		t.Fatal("missing applied settings must fail closed")
	}
	check := func(endpoint, device, expected string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(endpoint), 0o600); err != nil {
			t.Fatal(err)
		}
		ip, err := resolver.LookupIP(t.Context(), device, name)
		if expected == "" {
			if err == nil || ip != nil {
				t.Fatalf("unexpected result through %q: %s, %v", device, ip, err)
			}
			return
		}
		if err != nil || ip.String() != expected {
			t.Fatalf("resolution through %q got %s, %v; want %s", device, ip, err, expected)
		}
	}
	check(first, "lo", "192.0.2.11")
	check(second, "lo", "192.0.2.22")
	check(first, "no-such-xrvpn", "")
	check(WANResolverURL, "lo", "")
	check("udp://127.0.0.1:53", "lo", "")
}

func TestSystemVPNDoHDoesNotReuseConnectionsAfterInterfaceRecreation(t *testing.T) {
	resolver := NewSystemVPNResolver("")
	previous := &net.Interface{Name: "wg-test", Index: 5}
	current := &net.Interface{Name: previous.Name, Index: 8}
	for _, endpoint := range []string{"https://resolver.example.test/dns-query", "https://1.1.1.1/dns-query"} {
		old := resolver.transport(previous, endpoint, nil)
		fresh := resolver.transport(current, endpoint, nil)
		if fresh == old {
			t.Fatalf("%s reused connections bound to the removed interface", endpoint)
		}
		if resolver.transport(current, endpoint, nil) != fresh {
			t.Fatalf("%s discarded the transport for a stable interface", endpoint)
		}
	}
}

func TestManagedLANDNSUsesOnlyTheConfirmedSystemVPNResolver(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, source, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			queries.Add(1)
			_, _ = udp.WriteTo(cacheableDoHReply(buffer[:n], 51), source)
		}
	}()
	s, publish, _, _, calls := pinnedFixture(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("explicit VPN DNS reached the global DNS resolver")
		w.WriteHeader(http.StatusBadGateway)
	})
	s.config.PathPinner = func(_ string, stamp dnsroute.Stamp) (*dnsroute.PinnedPath, error) {
		var dns dnsroute.InterfaceDNS
		if stamp.Tag != "b" {
			dns.Servers[0] = netip.MustParseAddr("127.0.0.1")
			if stamp.Tag == "vpn" {
				dns.Index = loopback.Index
			}
		}
		return dnsroute.NewPinnedPathWithInterfaceDNS(pinnedTestCore, stamp.Tag, t.Context(), func() {}, dns)
	}
	publish("resproxy-main", "vpn")
	// Use a random unprivileged endpoint instead of occupying the host's :53.
	s.routeMu.Lock()
	vpn := s.routeClients["resproxy-main"].pinned.systemVPN
	s.routeMu.Unlock()
	if vpn == nil || len(vpn.servers) != 1 || vpn.servers[0].Address != "127.0.0.1:53" {
		t.Fatalf("explicit DNS was not prepared: %+v", vpn)
	}
	vpn.servers[0].Address = udp.LocalAddr().String()
	source := netip.MustParseAddr("192.0.2.1")
	const name = "mail.corp.internal"
	for range 2 {
		answer := routeAnswer(t, s, name, source)
		if answer[3]&15 != 0 || answer[len(answer)-1] != 51 {
			t.Fatalf("explicit VPN did not resolve the LAN query: %x", answer)
		}
	}
	if queries.Load() != 1 || mapCount(calls, "a")+mapCount(calls, "b") != 0 {
		t.Fatal("unexpected global DNS or duplicate upstream lookup")
	}
	publish("resproxy-main", "vpn-unbound")
	if answer := routeAnswer(t, s, name, source); answer[3]&15 != 2 {
		t.Fatalf("old VPN cache or inherited DNS used after binding loss: %x", answer)
	}
	publish("resproxy-main", "b")
	if answer := routeAnswer(t, s, name, source); answer[3]&15 != 0 || answer[len(answer)-1] != 22 || mapCount(calls, "b") != 1 {
		t.Fatalf("the new route retained the old VPN DNS: %x", answer)
	}
}

func systemVPNTestDNS(t *testing.T, answer [4]byte) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				var req dnsmessage.Message
				if req.Unpack(body) != nil || len(req.Questions) != 1 || req.Questions[0].Name.String() != "vpn-only.example." {
					return
				}
				req.Response = true
				if q := req.Questions[0]; q.Type == dnsmessage.TypeA {
					req.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
						Body:   &dnsmessage.AResource{A: answer},
					}}
				}
				if body, err = req.Pack(); err == nil {
					binary.BigEndian.PutUint16(size[:], uint16(len(body)))
					_, _ = conn.Write(append(size[:], body...))
				}
			}()
		}
	}()
	return "tcp://" + listener.Addr().String()
}
