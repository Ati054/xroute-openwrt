package dnsproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDirectBootstrapHostResolvesAAAAAndAllAddressRecords(t *testing.T) {
	upstream, _ := bootstrapDNSFixture(t, func(q dnsmessage.Question) []dnsmessage.Resource {
		switch q.Type {
		case dnsmessage.TypeAAAA:
			return []dnsmessage.Resource{bootstrapTestAnswer(q.Name, &dnsmessage.AAAAResource{AAAA: netip.IPv6Loopback().As16()})}
		case dnsmessage.TypeA:
			if q.Name.String() == "multi.example.test." {
				return []dnsmessage.Resource{
					bootstrapTestAnswer(q.Name, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}}),
					bootstrapTestAnswer(q.Name, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}),
				}
			}
		}
		return nil
	})
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Address)
	}}
	for _, tc := range []struct{ host, want string }{{"v6.example.test.", "::1"}, {"multi.example.test.", "::1"}, {"multi.example.test.", "127.0.0.2"}, {"multi.example.test.", "127.0.0.1"}} {
		address, err := probeDirectHost(t.Context(), resolver, tc.host, func(ctx context.Context, ip netip.Addr) error {
			if ip.String() == tc.want {
				return nil
			}
			return errors.New("address unavailable")
		})
		if err != nil || address != tc.want {
			t.Fatalf("%s returned %s, error %v", tc.host, address, err)
		}
	}
}

func TestDirectBootstrapHostSilentCompanionFamily(t *testing.T) {
	upstream, _ := bootstrapWANResponder(t, func(query *dnsmessage.Message) bool {
		q := query.Questions[0]
		if q.Type != dnsmessage.TypeA {
			return false
		}
		query.Answers = []dnsmessage.Resource{bootstrapTestAnswer(q.Name, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})}
		return true
	})
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Address)
	}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := probeDirectHost(ctx, resolver, "silent.example.test.", func(ctx context.Context, ip netip.Addr) error { return ctx.Err() })
	if err != nil || got != "127.0.0.1" {
		t.Fatalf("working A was held by missing AAAA: %q, %v", got, err)
	}
}

func TestDirectBootstrapHostTriesRecordsWithinOneBudget(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, addresses := range [][]netip.Addr{{v4, v6}, {v6, v4}, {v6}, {v4}} {
		for success := range addresses {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			deadline, _ := ctx.Deadline()
			var visited []netip.Addr
			got, err := probeDirectAddresses(ctx, addresses, func(attempt context.Context, address netip.Addr) error {
				visited = append(visited, address)
				until, ok := attempt.Deadline()
				if !ok || until.After(deadline) || len(visited) < len(addresses) && !until.Before(deadline) {
					t.Fatal("address attempt did not share the total deadline")
				}
				if address != addresses[success] {
					return errors.New("first address unavailable")
				}
				return nil
			})
			cancel()
			if err != nil || got != addresses[success].String() || !slices.Equal(visited, addresses[:success+1]) {
				t.Fatalf("got %q, visits %v, error %v", got, visited, err)
			}
		}
	}
}

func TestDirectBootstrapHostCancellationStopsLaterProbes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	probes := 0
	_, err := probeDirectAddresses(ctx, []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Loopback()}, func(context.Context, netip.Addr) error {
		probes++
		cancel()
		return context.Canceled
	})
	if !errors.Is(err, context.Canceled) || probes != 1 {
		t.Fatalf("got %d probes, error %v", probes, err)
	}
}

func TestDirectBootstrapHostRejectsReplyToDifferentQuestion(t *testing.T) {
	upstream, _ := bootstrapWANResponder(t, func(query *dnsmessage.Message) bool {
		query.Questions[0].Name = dnsmessage.MustNewName("another.example.test.")
		return true
	})
	bad := "udp://" + upstream.Address
	s := wanSharingServer(t, nil, "udp://127.0.0.1:53")
	p := Prepared{server: s}
	p.started.Store(true)
	if _, err := PreflightDirect(t.Context(), bad); err == nil {
		t.Error("startup accepted an unrelated DNS response")
	}
	if _, err := p.PrepareResolvers(t.Context(), "https://example.test/dns-query", bad); err == nil {
		t.Error("hot resolver preparation accepted an unrelated DNS response")
	}
	if got := s.resolvers().directURL; got != s.config.DirectURL {
		t.Fatalf("preparation changed active WAN resolver to %s", got)
	}
}
