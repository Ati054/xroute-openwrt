package subscription

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestFetchNegotiatesOnlyRecognizedHTTP422(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		compatible int
		wantCode   bool
	}{
		{"flat-code", `{"code":"invalid_content","message":"PRIVATE-FEED"}`, 200, true},
		{"nested-code", `{"error":{"code":"invalid_content","detail":"PRIVATE-FEED"}}`, 200, true},
		{"both-formats-fail", `{"error":"invalid_content"}`, 503, true},
		{"unrelated-code", `{"code":"PRIVATE-FEED"}`, 200, false},
		{"large-error", `{"code":"invalid_content","message":"` + strings.Repeat("x", 4096) + `"}`, 200, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				if strings.Contains(r.UserAgent(), "Xray-core") {
					w.WriteHeader(http.StatusUnprocessableEntity)
					w.Write([]byte(tt.body))
					return
				}
				w.WriteHeader(tt.compatible)
				if tt.compatible == 200 {
					w.Write([]byte(testVLESS))
				}
			}))
			defer server.Close()
			body, _, _, err := Fetch(t.Context(), server.Client(), server.URL+"?token=PRIVATE-FEED", "")
			if tt.wantCode && tt.compatible == 200 {
				if err != nil || attempts.Load() != 2 || string(body) != testVLESS {
					t.Fatal("compatible representation was not returned", err)
				}
				return
			}
			var failure *HTTPError
			if !errors.As(err, &failure) || failure.Status != 422 || (failure.Code == "invalid_content") != tt.wantCode ||
				strings.Contains(err.Error(), "PRIVATE-FEED") || !strings.Contains(FailureDiagnostic(err), "HTTP 422") {
				t.Fatal("incorrect or unsanitized HTTP error", err)
			}
			if tt.wantCode && attempts.Load() != 2 || !tt.wantCode && attempts.Load() != 1 {
				t.Fatalf("unexpected fetch attempts: %d", attempts.Load())
			}
		})
	}
}

func TestFetchPrefersNativeAndKeepsValidatorsSeparate(t *testing.T) {
	const validator = `"shared-validator"`
	var mu sync.Mutex
	nativeAvailable := false
	var received []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		native := strings.HasPrefix(r.Header.Get("Accept"), "application/json,") && strings.Contains(r.UserAgent(), "Xray-core")
		variant := "compatible"
		if native {
			variant = "native"
		}
		conditional := r.Header.Get("If-None-Match")
		received = append(received, variant+":"+conditional)
		if native && !nativeAvailable {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		if conditional == validator {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", validator)
		if native {
			w.Write([]byte(`{"outbounds":[]}`))
		} else {
			w.Write([]byte(testVLESS))
		}
	}))
	defer server.Close()
	body, token, unchanged, err := Fetch(t.Context(), server.Client(), server.URL, "")
	if err != nil || unchanged || string(body) != testVLESS {
		t.Fatal("provider refusing native negotiation did not return a compatible body", err)
	}
	_, token, unchanged, err = Fetch(t.Context(), server.Client(), server.URL, token)
	if err != nil || !unchanged {
		t.Fatal("compatible HTTP cache validator was lost", err)
	}
	mu.Lock()
	nativeAvailable = true
	mu.Unlock()
	body, token, unchanged, err = Fetch(t.Context(), server.Client(), server.URL, token)
	if err != nil || unchanged || string(body) != `{"outbounds":[]}` || token != validator {
		t.Fatal("legacy cache validator hid a newly offered native profile", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(received, "|") != `native:|compatible:|native:|compatible:"shared-validator"|native:` {
		t.Fatalf("wrong representation or conditional request order: %q", received)
	}
}

func TestFetchKeepsSubscriptionTokenOutOfRedirectReferer(t *testing.T) {
	var mu sync.Mutex
	var referer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
			return
		}
		mu.Lock()
		referer = r.Referer()
		mu.Unlock()
		w.Write([]byte(testVLESS))
	}))
	defer server.Close()
	client := NewHTTPClient(0)
	client.Transport = server.Client().Transport
	if _, _, _, err := Fetch(t.Context(), client, server.URL+"/first?token=PRIVATE", ""); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if referer != "" {
		t.Fatal("redirect sent a private subscription URL")
	}
}

func TestFetchTriesCompatibleFormatForBrowserPage(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.UserAgent(), "Xray-core") {
			// A proxy can attach an arbitrary Content-Type. Inspect the page
			// bytes before treating an unknown-client page as a subscription.
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("<!doctype html><title>Subscription portal</title>"))
			return
		}
		w.Write([]byte(testVLESS))
	}))
	defer server.Close()
	body, _, _, err := Fetch(t.Context(), server.Client(), server.URL, "")
	if err != nil || string(body) != testVLESS {
		t.Fatal("browser page incorrectly replaced the subscription", err)
	}
}

func TestFetchHTTPSAndConditionalResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"generation-one"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"generation-one"`)
		_, _ = w.Write([]byte(testVLESS))
	}))
	defer server.Close()
	body, etag, unchanged, err := Fetch(context.Background(), server.Client(), server.URL, "")
	if err != nil || unchanged || len(body) == 0 || etag != `"generation-one"` {
		t.Fatalf("first fetch: %d %q %v %v", len(body), etag, unchanged, err)
	}
	_, _, unchanged, err = Fetch(context.Background(), server.Client(), server.URL, etag)
	if err != nil || !unchanged {
		t.Fatalf("conditional fetch: %v %v", unchanged, err)
	}
}

func TestFetchValidatesConditionalETag(t *testing.T) {
	const known = `"current,tag"`
	for _, tt := range []struct {
		name    string
		sent    string
		headers []string
		valid   bool
	}{
		{"omitted", known, nil, true},
		{"same", known, []string{known}, true},
		{"weak-to-strong", "W/" + known, []string{known}, true},
		{"strong-to-weak", known, []string{"W/" + known}, true},
		{"mismatch", known, []string{`"different"`}, false},
		{"malformed", known, []string{"unquoted"}, false},
		{"empty-header", known, []string{""}, false},
		{"repeated", known, []string{known, known}, false},
		{"combined", known, []string{known + ", " + known}, false},
		{"no-request-validator", "", nil, false},
		{"stored-wildcard", "*", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expected := tt.sent
				if expected == "*" {
					expected = ""
				}
				if got := r.Header.Get("If-None-Match"); got != expected {
					t.Errorf("If-None-Match = %q, want %q", got, expected)
				}
				for _, tag := range tt.headers {
					w.Header().Add("ETag", tag)
				}
				w.Header().Set("Subscription-Userinfo", "total=22")
				w.WriteHeader(http.StatusNotModified)
			}))
			defer server.Close()
			usage := Usage{Total: 11, Present: true}
			body, validator, unchanged, err := FetchWithUsage(t.Context(), server.Client(), server.URL, tt.sent, &usage)
			if tt.valid {
				if err != nil || len(body) != 0 || !unchanged || validator != tt.sent || usage.Total != 22 {
					t.Fatalf("valid 304 rejected: %q, %t, %v, usage %+v", validator, unchanged, err, usage)
				}
			} else if err == nil || len(body) != 0 || unchanged || validator != "" || usage.Total != 11 {
				t.Fatalf("invalid 304 accepted or mutated metadata: %q, %t, %v, usage %+v", validator, unchanged, err, usage)
			}
		})
	}
}

func TestFetchImportsBodyWithUnusableETag(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("ETag", `"first"`)
		w.Header().Add("ETag", `"second"`)
		w.Write([]byte(testVLESS))
	}))
	defer server.Close()
	body, tag, unchanged, err := Fetch(t.Context(), server.Client(), server.URL, "")
	if err != nil || string(body) != testVLESS || tag != "" || unchanged {
		t.Fatalf("body or invalid validator handling: %q, %q, %t, %v", body, tag, unchanged, err)
	}
}

func TestFetchRejectsUnsafeAndLargeFeed(t *testing.T) {
	if _, _, _, err := Fetch(context.Background(), http.DefaultClient, "http://unsafe.test/feed", ""); err == nil {
		t.Fatal("plain HTTP subscription accepted")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", MaxFeedBytes+1)))
	}))
	defer server.Close()
	if _, _, _, err := Fetch(context.Background(), server.Client(), server.URL, ""); err == nil {
		t.Fatal("oversized subscription accepted")
	}
}
