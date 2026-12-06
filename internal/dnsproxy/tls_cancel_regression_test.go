package dnsproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoHTLSDeadlineRetiresStalledConnectionAndNextQueryRecovers(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dohReply(query))
	}))
	defer upstream.Close()
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := stalled.Accept(); err == nil {
			accepted <- c
		}
	}()
	var dials atomic.Uint32
	tr := upstream.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			address = stalled.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	client := newDoHClient(tr)
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	query := dnsQuery("tls-recovery.example.test")
	_, err = exchangeDoH(ctx, client, upstream.URL, query)
	var phase *upstreamTimeoutPhase
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &phase) || phase.phase != 1 {
		t.Fatalf("stalled TLS was not classified as a TLS timeout: %v", err)
	}
	owner := client.Transport.(*recoveringTransport)
	owner.mu.Lock()
	retired := owner.current != tr
	owner.mu.Unlock()
	if !retired {
		t.Fatal("stalled TLS transport remained current")
	}
	select {
	case c := <-accepted:
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Fatalf("cancelled TLS connection was not released: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("fixture did not accept the first connection")
	}
	response, err := exchangeDoH(t.Context(), client, upstream.URL, query)
	if err != nil || !matchingQuestion(query, response) {
		t.Fatalf("the next query did not recover on a fresh transport: %v", err)
	}
}

func TestDoHCancelledTLSHandshakeReleasesConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	tr := &http.Transport{ForceAttemptHTTP2: true}
	client := newDoHClient(tr)
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = exchangeDoH(ctx, client, "https://"+listener.Addr().String()+"/dns-query", dnsQuery("example.org"))
	if err == nil {
		t.Fatal("stalled TLS handshake succeeded")
	}
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("no TLS connection")
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	_, err = io.Copy(io.Discard, c)
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("cancelled DNS lookup retained an unfinished TLS connection")
	}
}

func TestDoHTransientStageTimeoutRetriesSameResolver(t *testing.T) {
	for _, stage := range []string{"tls", "reused-headers"} {
		t.Run(stage, func(t *testing.T) {
			var requests atomic.Uint32
			stale := make(chan string, 1)
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query, err := io.ReadAll(r.Body)
				if err != nil {
					return
				}
				if requests.Add(1) == 2 && stage == "reused-headers" {
					stale <- r.RemoteAddr
					<-r.Context().Done()
					return
				}
				select {
				case old := <-stale:
					if old == r.RemoteAddr {
						t.Error("retry reused the stalled connection")
					}
				default:
				}
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(dohReply(query))
			}))
			upstream.EnableHTTP2 = true
			upstream.StartTLS()
			defer upstream.Close()

			stall, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			stallDone := make(chan struct{})
			defer func() {
				_ = stall.Close()
				<-stallDone
			}()
			go func() {
				defer close(stallDone)
				c, err := stall.Accept()
				if err == nil {
					defer c.Close()
					_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
					_, _ = io.Copy(io.Discard, c)
				}
			}()
			var dials atomic.Uint32
			tr := upstream.Client().Transport.(*http.Transport).Clone()
			tr.TLSHandshakeTimeout = 200 * time.Millisecond
			tr.ResponseHeaderTimeout = 200 * time.Millisecond
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if dials.Add(1) == 1 && stage == "tls" {
					address = stall.Addr().String()
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			client := newDoHClient(tr)
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if stage == "reused-headers" {
				if _, err := exchangeDoH(ctx, client, upstream.URL, dnsQuery("prime.example.test")); err != nil {
					t.Fatal(err)
				}
			}
			query := dnsQuery("retry.example.test")
			response, err := exchangeDoH(ctx, client, upstream.URL, query)
			if err != nil || !matchingQuestion(query, response) {
				t.Fatalf("lookup failed before trying the same resolver on a fresh connection: %v", err)
			}
			if dials.Load() != 2 {
				t.Fatalf("expected two connections, got %d", dials.Load())
			}
			if stage == "tls" {
				select {
				case <-stallDone:
				case <-ctx.Done():
					t.Fatal("stalled connection was not released")
				}
			} else if requests.Load() != 3 {
				t.Fatalf("expected warmup, stalled request and retry, got %d", requests.Load())
			}
		})
	}
}
