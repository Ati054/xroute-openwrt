package dnsproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsResponseSizeQuery(size, advertised int) []byte {
	query := dnsQuery(strconv.Itoa(size) + ".large.example.test")
	query[len(query)-3] = byte(dnsmessage.TypeTXT)
	if advertised >= 0 {
		query[11] = 1
		query = append(query, 0, 0, 41, byte(advertised>>8), byte(advertised), 0, 0, 0x80, 0, 0, 0)
	}
	return query
}

func sizedTXTResponse(query []byte) []byte {
	name, _ := questionName(query)
	size, _ := strconv.Atoi(strings.SplitN(name, ".", 2)[0])
	end, _ := skipName(query, 12)
	response := bytes.Clone(query[:end+4])
	response[2] |= 0x80
	response[3] = 0xa0 // recursion available and authenticated data
	response[7], response[11] = 1, 0
	opt := query[end+4:]
	rdata := size - len(response) - len(opt) - 12
	response = append(response, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 42, byte(rdata>>8), byte(rdata))
	for rdata > 0 {
		length := min(255, rdata-1)
		response = append(response, byte(length))
		response = append(response, bytes.Repeat([]byte{'a'}, length)...)
		rdata -= length + 1
	}
	if len(opt) != 0 {
		response[11] = 1
		response = append(response, opt...)
	}
	return response
}

func TestDNSUDPResponseSizeAndFullTCPRetry(t *testing.T) {
	server, address, _ := listenerFixtureWithAnswer(t, 0, 1<<20, nil, sizedTXTResponse, func(s *server) {
		s.config.TrustLocalRelay = true
	})
	for _, test := range []struct {
		name             string
		body, advertised int
		truncated        bool
	}{
		{"legacy-exact", 512, -1, false}, {"legacy-over", 513, -1, true},
		{"edns-below-minimum", 513, 400, true}, {"edns-512", 2606, 512, true},
		{"edns-700-exact", 700, 700, false}, {"edns-700-over", 701, 700, true},
		{"edns-1232-exact", 1232, 1232, false}, {"edns-1232-over", 1233, 1232, true},
		{"edns-cap", 2606, 4096, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := dnsResponseSizeQuery(test.body, test.advertised)
			for _, stream := range []string{"udp", "relay-udp", "tcp", "relay-tcp"} {
				full := stream == "tcp" || stream == "relay-tcp" || !test.truncated
				response := dnsSizeExchange(t, address, stream, query)
				if !matchingQuestion(query, response) {
					t.Fatalf("%s returned a malformed or mismatched answer (%d bytes)", stream, len(response))
				}
				if full {
					if len(response) != test.body || response[2]&2 != 0 || response[7] != 1 {
						t.Fatalf("%s lost the full answer: %d bytes, flags %x, answers %d", stream, len(response), response[2:4], response[7])
					}
					continue
				}
				limit := min(1232, max(512, test.advertised))
				if len(response) > limit || response[2]&2 == 0 || response[7] != 0 || response[9] != 0 || response[3] != 0xa0 {
					t.Fatalf("%s did not return a bounded TC response: %d bytes, flags %x, answers %d", stream, len(response), response[2:4], response[7])
				}
				var decoded dnsmessage.Message
				if err := decoded.Unpack(response); err != nil {
					t.Fatal(err)
				}
				if test.advertised < 0 && len(decoded.Additionals) != 0 || test.advertised >= 0 && (len(decoded.Additionals) != 1 || decoded.Additionals[0].Header.Type != dnsmessage.TypeOPT || decoded.Additionals[0].Header.TTL&0x8000 == 0) {
					t.Fatalf("%s did not preserve EDNS negotiation: %+v", stream, decoded.Additionals)
				}
			}
		})
	}
	if server.cacheHits.Load() == 0 {
		t.Fatal("transport matrix did not exercise cached responses")
	}
}

func TestDNSUDPTruncatedEDNSPreservesOptionsAndExtendedStatus(t *testing.T) {
	query := dnsResponseSizeQuery(1233, 512)
	response := sizedTXTResponse(query)
	response[3] |= 7 // BADCOOKIE: 23 = (1 << 4) + 7.
	response[len(response)-6] = 1
	cookie := []byte{0, 10, 0, 16, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	binary.BigEndian.PutUint16(response[len(response)-2:], uint16(len(cookie)))
	response = append(response, cookie...)
	before := bytes.Clone(response)
	truncated := limitUDPResponse(query, response)
	if len(truncated) > 512 || truncated[2]&2 == 0 || !bytes.Equal(response, before) {
		t.Fatal("truncation exceeded the client limit or changed the shared packet")
	}
	var decoded dnsmessage.Message
	if err := decoded.Unpack(truncated); err != nil {
		t.Fatal(err)
	}
	opt := decoded.Additionals[0]
	if decoded.RCode != 7 || opt.Header.TTL != 0x01008000 || opt.Header.Class != 1232 {
		t.Fatalf("truncation changed the extended status or EDNS flags: %+v", opt.Header)
	}
	options := opt.Body.(*dnsmessage.OPTResource).Options
	if len(options) != 1 || options[0].Code != 10 || !bytes.Equal(options[0].Data, cookie[4:]) {
		t.Fatal("a complete DNS cookie was lost during truncation")
	}
}

func TestDNSUDPRemovesOptionalPaddingWithoutTruncatingAnswer(t *testing.T) {
	query := dnsResponseSizeQuery(510, 512)
	baseline := sizedTXTResponse(query)
	full := bytes.Clone(baseline)
	options := append([]byte{0, 12, 0, 64}, make([]byte, 64)...)
	binary.BigEndian.PutUint16(full[len(full)-2:], uint16(len(options)))
	full = append(full, options...)
	if reply := limitUDPResponse(query, full); !bytes.Equal(reply, baseline) {
		t.Fatal("padding alone forced TCP or changed the answer")
	}
}

func TestDNSUDPDoesNotModifyAuthenticatedPackets(t *testing.T) {
	query := dnsResponseSizeQuery(600, -1)
	for _, recordType := range []byte{24, 250} {
		response := sizedTXTResponse(query)
		response[11] = 1
		response = append(response, 0, 0, recordType, 0, 255, 0, 0, 0, 0, 0, 2, 0, 0)
		if reply := limitUDPResponse(query, response); !bytes.Equal(reply, response) {
			t.Fatalf("modified transaction authentication record type %d", recordType)
		}
	}
}

func TestLocalDNSCompletesTruncatedUpstreamAnswerOverTCP(t *testing.T) {
	_, address, _ := listenerFixtureWithAnswer(t, 0, 1<<20, nil, sizedTXTResponse)
	query := dnsResponseSizeQuery(2606, -1)
	response, err := exchangeLocalDNS(t.Context(), address, query)
	if err != nil || len(response) != 2606 || response[2]&2 != 0 || !matchingQuestion(query, response) {
		t.Fatalf("local TCP retry lost the answer: %d bytes, %v", len(response), err)
	}
}

func TestLocalDNSKeepsRetiredScopeFencedDuringFallback(t *testing.T) {
	server, _, _ := listenerFixture(t, 0, 1<<20)
	policies := []Policy{{ID: "main"}, {ID: "device", SourceCIDRs: []string{"192.0.2.8/32"}}, {ID: "neighbour", SourceCIDRs: []string{"192.0.2.9/32"}}}
	if err := server.updatePolicies(policies); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	query := dnsQuery("printer.lan")
	started, release := make(chan struct{}), make(chan struct{})
	// Provide the delayed local reply through the real request coalescer so
	// the test can exercise a profile change without occupying loopback :53.
	if err := server.requests().submit(ctx, "local", "local:"+string(query[2:]), query, func(work context.Context) ([]byte, error) {
		close(started)
		select {
		case <-release:
			return cacheableDoHReply(query, 42), nil
		case <-work.Done():
			return nil, work.Err()
		}
	}, func([]byte, error) {}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	request := func(scope, address string) <-chan []byte {
		result := make(chan []byte, 1)
		server.resolveAsyncPeerForPolicy(ctx, query, netip.MustParseAddrPort(address), ingressRelayTCP, scope,
			func(reply []byte) { result <- reply }, relayOrigin{})
		return result
	}
	retired := request("device", "192.0.2.8:12345")
	active := request("neighbour", "192.0.2.9:12346")
	if err := server.updatePolicies(SuspendPolicySources(policies, map[string]bool{"device": true})); err != nil {
		t.Fatal(err)
	}
	close(release)
	for _, expected := range []struct {
		channel <-chan []byte
		rcode   byte
	}{{retired, 2}, {active, 0}} {
		select {
		case reply := <-expected.channel:
			if !matchingQuestion(query, reply) || reply[3]&15 != expected.rcode {
				t.Fatalf("local reply did not honor the current policy: got %x, want RCODE %d", reply, expected.rcode)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func dnsSizeExchange(t *testing.T, address, transport string, query []byte) []byte {
	t.Helper()
	network, packet := "udp4", query
	switch transport {
	case "relay-udp", "relay-tcp":
		packet = originRelay(t, "192.0.2.8:45678", "203.0.113.53:53", transport == "relay-tcp", query)
	case "tcp":
		network = "tcp4"
		packet = binary.BigEndian.AppendUint16(nil, uint16(len(query)))
		packet = append(packet, query...)
	}
	conn, err := net.DialTimeout(network, address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	if transport == "tcp" {
		var prefix [2]byte
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, binary.BigEndian.Uint16(prefix[:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	var buffer [4096]byte
	n, err := conn.Read(buffer[:])
	if err != nil {
		t.Fatal(err)
	}
	return buffer[:n]
}
