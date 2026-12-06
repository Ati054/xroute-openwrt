package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestAPKFetchUsesCONNECTForHTTPS(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/packages.adb" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "signed-index-fixture")
	}))
	defer origin.Close()
	destination, _ := url.Parse(origin.URL + "/packages.adb")
	var connects atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != destination.Host {
			http.Error(w, "expected a tunnel to local fixture", http.StatusBadRequest)
			return
		}
		if connects.Add(1) <= 3 {
			// Xray may acknowledge CONNECT before the upstream TCP dial fails.
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = rw.WriteString("HTTP/1.1 200 OK\r\n\r\n")
				_ = rw.Flush()
				_ = conn.Close()
			}
			return
		}
		upstream, err := net.DialTimeout("tcp", destination.Host, time.Second)
		if err != nil {
			http.Error(w, "fixture unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		local, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer local.Close()
		if _, err := rw.WriteString("HTTP/1.1 200 OK\r\n\r\n"); err != nil || rw.Flush() != nil {
			return
		}
		go func() { io.Copy(upstream, rw); upstream.Close() }()
		io.Copy(local, upstream)
	}))
	defer proxyServer.Close()
	proxy, _ := url.Parse(proxyServer.URL)
	var body bytes.Buffer
	if err := downloadAPKWithProxy(t.Context(), destination, time.Second, true, &body, http.ProxyURL(proxy)); err != nil {
		t.Fatal(err)
	}
	if connects.Load() != 4 || body.String() != "signed-index-fixture" {
		t.Fatal("the package body did not arrive through CONNECT")
	}
}

func TestAPKWaitsForExactCommittedPackageProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-proxy.ready")
	if err := os.WriteFile(path, []byte("previous 19079\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := waitForAPKProfile(t.Context(), path, "next", 20*time.Millisecond); err == nil {
		t.Fatal("acknowledged the previous package route")
	}
	updated := make(chan error, 1)
	go func() {
		time.Sleep(30 * time.Millisecond)
		updated <- os.WriteFile(path, []byte("next 19079\n"), 0600)
	}()
	err := waitForAPKProfile(t.Context(), path, "next", time.Second)
	if writeErr := <-updated; writeErr != nil {
		t.Fatal(writeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestAPKFetchDoesNotRetryAfterHeaders(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Length", "6")
		_, _ = io.WriteString(w, "one")
	}))
	defer origin.Close()
	destination, _ := url.Parse(origin.URL)
	var body bytes.Buffer
	if err := downloadAPKWithProxy(t.Context(), destination, time.Second, false, &body, nil); err != io.ErrUnexpectedEOF ||
		requests.Load() != 1 || body.String() != "one" {
		t.Fatalf("partial response was retried or lost: requests=%d, body=%q, err=%v", requests.Load(), body.String(), err)
	}
}

func TestAPKFetchHonorsExplicitNoProxyAndRechecksRedirects(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request bypassed the unavailable proxy")
	}))
	defer remote.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, remote.URL, http.StatusFound)
			return
		}
		io.WriteString(w, "local-mirror")
	}))
	defer local.Close()
	localURL, _ := url.Parse(local.URL)
	t.Setenv("no_proxy", "")
	t.Setenv("NO_PROXY", localURL.Host)
	args := func(address string) []string { return []string{"-q", "-T", "2", address, "-O", "-"} }
	var result bytes.Buffer
	if err := apkProxyFetch(t.Context(), args(local.URL), "", &result); err != nil || result.String() != "local-mirror" {
		t.Fatalf("explicitly excluded local mirror should work: %v", err)
	}
	if err := apkProxyFetch(t.Context(), args(local.URL+"/redirect"), "", io.Discard); err == nil {
		t.Fatal("redirect left the selected package route")
	}
	t.Setenv("no_proxy", ".internal.example")
	if err := apkProxyFetch(t.Context(), args(local.URL), "", io.Discard); err == nil {
		t.Fatal("uppercase value overrode explicit lowercase exclusions")
	}
}

func TestAPKNoProxyMatchesDomainsPortsAndCIDR(t *testing.T) {
	for _, tc := range []struct {
		url, exclusion string
		want           bool
	}{
		{"https://mirror.internal.example:443", ".internal.example:443", true},
		{"https://internal.example", ".internal.example", false},
		{"https://notinternal.example", "internal.example", false},
		{"https://mirror.internal.example", "internal.example", true},
		{"http://192.168.10.20", "192.168.10.0/24", true},
		{"https://[2001:db8::12]", "[2001:db8::12]:443", true},
		{"https://[2001:db8::12]", "2001:db8::/64", true},
		{"http://127.0.0.1:80", "", false},
	} {
		u, _ := url.Parse(tc.url)
		if got := apkBypassProxy(u, tc.exclusion); got != tc.want {
			t.Errorf("bypass %s for %q = %t, want %t", tc.url, tc.exclusion, got, tc.want)
		}
	}
}
