package dnsproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestResolverApplyDoesNotReusePreviousDoHCache(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		requests.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(cacheableDoHReply(query, r.URL.Path[len(r.URL.Path)-1]))
	}))
	defer upstream.Close()
	first, second := upstream.URL+"/dns-a", upstream.URL+"/dns-b"
	s := wanSharingServer(t, upstream.Client(), first)
	s.cacheBudget = 1 << 20
	prepared := &Prepared{server: s}
	prepared.started.Store(true)
	resolve := func(want byte) {
		t.Helper()
		reply := s.resolve(t.Context(), dnsQuery("proxy.example.test"), netip.MustParseAddr("198.51.100.8"))
		if len(reply) == 0 || reply[len(reply)-1] != want {
			t.Fatal("query used the previous resolver or its cache")
		}
	}
	resolve('a')
	resolve('a')
	for _, change := range []struct {
		url       string
		old, next byte
	}{{second, 'a', 'b'}, {first, 'b', 'a'}} {
		apply, err := prepared.PrepareResolvers(t.Context(), change.url, first)
		if err != nil {
			t.Fatal(err)
		}
		resolve(change.old)
		if err := apply(); err != nil {
			t.Fatal(err)
		}
		resolve(change.next)
		resolve(change.next)
	}
	if requests.Load() != 3 {
		t.Fatalf("wanted one exchange per resolver revision, got %d", requests.Load())
	}
}
