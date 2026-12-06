package dnsproxy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/resources"
)

func (s *server) remember(key string, response []byte) {
	fields, ttl := responseTTLs(response, 0)
	s.storeResponse(key, response, fields, ttl)
}

func TestCacheLRUEvictsColdEntryWithinByteBudget(t *testing.T) {
	response := cacheableDoHReply(dnsQuery("example.test"), 42)
	s := &server{cacheBudget: 4096}
	s.remember("a", response)
	s.cacheBudget = 3 * s.cacheBytes
	s.remember("b", response)
	s.remember("c", response)
	if s.cached("a", []byte{1, 2}) == nil {
		t.Fatal("hot entry lost")
	}
	s.remember("d", response)
	if len(s.cache) != 3 || s.cache["b"] != nil || s.cache["a"] == nil || s.cacheBytes > s.cacheBudget || s.cacheEvictions != 1 {
		t.Fatal("LRU or RAM budget violated")
	}
	s.remember("a", response)
	if len(s.cache) != 3 || s.cacheBytes > s.cacheBudget {
		t.Fatal("replacement leaked cache accounting")
	}
	oldBytes := s.cacheBytes
	s.cache["a"].expires = time.Now().Add(-time.Second)
	if s.cached("a", []byte{1, 2}) != nil || s.cache["a"] != nil || s.cacheBytes >= oldBytes {
		t.Fatal("expired entry retained")
	}
	s.clearCacheLocked()
	if len(s.cache) != 0 || s.cacheBytes != 0 || s.cacheHead != nil || s.cacheTail != nil {
		t.Fatal("retired generation retained LRU references")
	}
}

func appendCacheTestRR(body []byte, typ uint16, ttl uint32, data []byte) []byte {
	body = append(body, 0xc0, 0x0c)
	body = binary.BigEndian.AppendUint16(body, typ)
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint32(body, ttl)
	body = binary.BigEndian.AppendUint16(body, uint16(len(data)))
	return append(body, data...)
}

func TestDoHAgeAndNegativeLifetimeOnFirstAnswerAndCacheHit(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		rcode                          byte
		cname, soa                     bool
		age                            string
		soaTTL, soaMinimum             uint32
		wantAnswer, wantSOA, wantCache uint32
	}{
		{"positive", 0, false, false, "7", 0, 0, 93, 0, 93},
		{"combined-age", 0, false, false, "7, 42", 0, 0, 93, 0, 93},
		{"invalid-age", 0, false, false, "99999999999999999999x", 0, 0, 100, 0, 100},
		{"positive-expired", 0, false, false, "100", 0, 0, 0, 0, 0},
		{"overflow-age", 0, false, false, "999999999999999999999", 0, 0, 0, 0, 0},
		{"no-age", 0, false, false, "", 0, 0, 100, 0, 100},
		{"negative-alias-nxdomain", 3, true, true, "7", 90, 30, 93, 23, 23},
		{"negative-alias-nodata", 0, true, true, "7", 30, 90, 93, 23, 23},
		{"negative-no-answer", 3, false, true, "7", 90, 30, 0, 23, 23},
		{"nodata-no-answer", 0, false, true, "", 90, 30, 0, 30, 30},
		{"negative-expired", 3, true, true, "40", 90, 30, 60, 0, 0},
		{"negative-minimum-zero", 0, true, true, "", 90, 0, 100, 0, 0},
		{"no-soa-nodata", 0, true, false, "7", 0, 0, 93, 0, 0},
		{"no-soa-nxdomain", 3, true, false, "", 0, 0, 100, 0, 0},
		{"shorter-cname", 3, true, true, "7", 300, 240, 93, 233, 93},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Assemble the expected packets independently from the TTL walker.
			reply := func(query []byte, answerTTL, soaTTL, sigTTL uint32) []byte {
				body := bytes.Clone(query)
				body[2], body[3] = 0x81, 0xa0|tc.rcode // RA, AD
				switch {
				case tc.cname:
					body[7] = 1
					body = appendCacheTestRR(body, 5, answerTTL, []byte{5, 'a', 'l', 'i', 'a', 's', 0xc0, 12})
				case !tc.soa:
					body[7] = 1
					body = appendCacheTestRR(body, 1, answerTTL, []byte{192, 0, 2, 1})
				}
				if tc.soa {
					body[9] = 2
					data := append([]byte{0xc0, 12, 0xc0, 12}, make([]byte, 16)...)
					body = appendCacheTestRR(body, 6, soaTTL, binary.BigEndian.AppendUint32(data, tc.soaMinimum))
					// RRSIG over SOA, including original TTL 300, signer and signature.
					body = appendCacheTestRR(body, 46, sigTTL, []byte{0, 6, 8, 2, 0, 0, 1, 44, 0, 0, 0, 2, 0, 0, 0, 1, 0, 1, 0, 1})
				}
				body[11] = 1
				return append(body, 0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0)
			}
			var calls atomic.Int32
			s, publish := managedFixture(t, func(w http.ResponseWriter, r *http.Request) {
				query, _ := io.ReadAll(r.Body)
				calls.Add(1)
				w.Header().Set("Content-Type", "application/dns-message")
				if tc.age != "" {
					w.Header().Set("Age", tc.age)
				}
				w.Write(reply(query, 100, tc.soaTTL, 300))
			})
			publish("resproxy-main", "a")
			query := dnsQuery("ttl.example")
			client := netip.MustParseAddr("192.0.2.1")
			sigTTL := uint32(300)
			if tc.age == "7" {
				sigTTL -= 7
			} else if tc.age == "40" {
				sigTTL -= 40
			}
			want := reply(query, tc.wantAnswer, tc.wantSOA, sigTTL)
			if got := s.resolve(t.Context(), query, client); !bytes.Equal(got, want) {
				t.Fatalf("first reply\n got %x\nwant %x", got, want)
			}
			s.cacheMu.Lock()
			var lifetime time.Duration
			for _, e := range s.cache {
				lifetime = e.expires.Sub(e.stored)
				e.stored = e.stored.Add(-2 * time.Second)
			}
			s.cacheMu.Unlock()
			if lifetime != time.Duration(tc.wantCache)*time.Second {
				t.Fatalf("cache lifetime %v, want %d seconds", lifetime, tc.wantCache)
			}
			query[0]++
			wantCalls := int32(2)
			want = reply(query, tc.wantAnswer, tc.wantSOA, sigTTL)
			if tc.wantCache > 0 {
				wantCalls = 1
				want = reply(query, tc.wantAnswer-min(tc.wantAnswer, 2), tc.wantSOA-min(tc.wantSOA, 2), sigTTL-2)
			}
			if got := s.resolve(t.Context(), query, client); !bytes.Equal(got, want) || calls.Load() != wantCalls {
				t.Fatalf("second reply upstream calls %d, want %d\n got %x\nwant %x", calls.Load(), wantCalls, got, want)
			}
		})
	}
}

func TestResponseTTLDoesNotRewriteAuthenticatedPackets(t *testing.T) {
	query := dnsQuery("ttl.example")
	for _, typ := range []uint16{dnsTypeTSIG, dnsTypeSIG} {
		body := cacheableDoHReply(query, 1)
		body[11] = 1
		body = appendCacheTestRR(body, typ, 0, make([]byte, 20))
		before := bytes.Clone(body)
		if _, ttl := responseTTLs(body, 7); ttl != 0 || !bytes.Equal(body, before) {
			t.Fatalf("signed packet type %d changed or cached", typ)
		}
	}
}

func TestNegativeSOAWithUncachedDirectAndLocalUDP(t *testing.T) {
	query := dnsQuery("uncached.example")
	query[3], query[11] = 0x10, 1 // CD and EDNS DO
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0}
	questionEnd := len(query)
	query = append(query, opt...)
	response := bytes.Clone(query[:questionEnd])
	response[2], response[3], response[9] = 0x81, 0xb3, 1
	soa := binary.BigEndian.AppendUint32(append([]byte{0xc0, 12, 0xc0, 12}, make([]byte, 16)...), 30)
	gotWire := append(appendCacheTestRR(bytes.Clone(response), 6, 90, soa), opt...)
	wantWire := append(appendCacheTestRR(bytes.Clone(response), 6, 30, soa), opt...)
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			_, peer, err := listener.ReadFrom(buf)
			if err != nil {
				return
			}
			listener.WriteTo(gotWire, peer)
		}
	}()
	s := &server{config: Config{Mode: "proxy-only", DirectURL: "udp://" + listener.LocalAddr().String()}, cacheBudget: 1}
	t.Cleanup(func() { s.requests().close(); s.workers.Wait() })
	for i := 0; i < 2; i++ {
		if got := s.resolve(t.Context(), query, netip.MustParseAddr("127.0.0.1")); !bytes.Equal(got, wantWire) {
			t.Fatalf("uncached answer %x, want %x", got, wantWire)
		}
	}
	if s.upstreamExchanges.Load() != 2 || s.cacheHits.Load() != 0 {
		t.Fatal("expected uncached queries")
	}
	if got, err := exchangeLocalDNS(t.Context(), listener.LocalAddr().String(), query); err != nil || !bytes.Equal(got, wantWire) {
		t.Fatalf("local reply %x, %v", got, err)
	}
}

func TestCacheIsNotLimitedTo512AndPreservesTTL(t *testing.T) {
	s := &server{cacheBudget: dnsCacheBudget(256 * resources.MiB)}
	query := dnsQuery("ttl.test")
	response := cacheableDoHReply(query, 42)
	binary.BigEndian.PutUint32(response[len(query)+6:len(query)+10], 300)
	for i := 0; i < 2048; i++ {
		s.remember(fmt.Sprint(i), response)
	}
	if len(s.cache) != 2048 || s.cacheBytes > s.cacheBudget {
		t.Fatal("fixed entry-count limit or RAM budget violation")
	}
	if time.Until(s.cache["0"].expires) < 290*time.Second {
		t.Fatal("upstream TTL was shortened")
	}
	if s.cached("0", []byte{1, 2}) == nil {
		t.Fatal("valid cached answer lost")
	}
}

func TestCacheAgesAuthorityAndPreservesEDNSFlags(t *testing.T) {
	query := dnsQuery("ttl.test")
	response := cacheableDoHReply(query, 42)
	binary.BigEndian.PutUint32(response[len(query)+6:len(query)+10], 300)
	binary.BigEndian.PutUint16(response[8:10], 1)
	binary.BigEndian.PutUint16(response[10:12], 1)
	// Authority NS record, lifetime 60 seconds, compressed name and target.
	response = append(response, 0xc0, 0x0c, 0, 2, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c)
	// EDNS DO flag must stay intact and must not shorten the cache lifetime.
	response = append(response, 0, 0, 41, 16, 0, 0, 0, 0x80, 0, 0, 0)
	s := &server{cacheBudget: 4096}
	s.remember("all-sections", response)
	entry := s.cache["all-sections"]
	if entry == nil || len(entry.TTLs) != 2 || time.Until(entry.expires) < 55*time.Second || time.Until(entry.expires) > 61*time.Second {
		t.Fatal("wrong complete-response cache lifetime")
	}
	entry.stored = entry.stored.Add(-30 * time.Second)
	got := s.cached("all-sections", query[:2])
	if binary.BigEndian.Uint32(got[entry.TTLs[0].offset:]) != 270 || binary.BigEndian.Uint32(got[entry.TTLs[1].offset:]) != 30 {
		t.Fatal("resource records did not age together")
	}
	if binary.BigEndian.Uint32(got[len(got)-6:len(got)-2]) != 0x8000 {
		t.Fatal("EDNS flags changed")
	}
}

func TestDNSHighBitTTLIsZeroOnFirstAnswerAndExcludedFromCache(t *testing.T) {
	query := dnsQuery("ttl.example")
	for _, invalid := range []uint32{0x80000000, 0xffffffff} {
		for _, age := range []uint32{0, 7} {
			got := cacheableDoHReply(query, 1)
			at := len(query) + 6
			binary.BigEndian.PutUint32(got[at:], invalid)
			_, life := responseTTLs(got, age)
			if first := binary.BigEndian.Uint32(got[at:]); first != 0 || life != 0 {
				t.Errorf("wire=0x%x Age=%d -> first TTL=%d cache lifetime=%d; want both zero", invalid, age, first, life)
			}
		}
	}
}
