package xray

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// These tests keep actual TLS/HTTP2 download, upload and DoH response streams
// open BEFORE mutation. A successful request after mutation alone cannot prove
// continuity. The old outbound is unregistered before either stream finishes.
func TestProxyStreamsSurvivePlannedSwitchAndProbeRetirement(t *testing.T) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var localIP net.IP
	for _, address := range addresses {
		if prefix, ok := address.(*net.IPNet); ok && prefix.IP.To4() != nil && prefix.IP.IsPrivate() && !prefix.IP.IsLoopback() {
			localIP = prefix.IP
			break
		}
	}
	if localIP == nil {
		t.Fatal("a private non-loopback interface is required")
	}
	certDir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(123), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	for _, test := range []struct {
		name, protocol, network string
		secure, mux             bool
	}{
		{"vless-tcp", "vless", "tcp", false, false},
		{"vless-grpc", "vless", "grpc", false, false},
		{"vless-grpc-mux", "vless", "grpc", false, true},
		{"vless-ws", "vless", "ws", false, false},
		{"vless-xhttp", "vless", "xhttp", false, false},
		{"vmess", "vmess", "tcp", false, false},
		{"trojan", "trojan", "tcp", true, false},
		{"shadowsocks-aead", "shadowsocks", "tcp", false, false},
		{"shadowsocks-2022", "ss2022", "tcp", false, false},
		{"http", "http", "tcp", false, false},
		{"https", "http", "tcp", true, false},
		{"socks5", "socks", "tcp", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			frames := make(chan string, 16)
			dnsGate := make(chan struct{})
			handshakeGate, handshakeStarted := make(chan struct{}), make(chan struct{})
			var closeHandshake, markHandshake sync.Once
			defer closeHandshake.Do(func() { close(handshakeGate) })
			var closeFrames, closeDNS sync.Once
			defer closeFrames.Do(func() { close(frames) })
			defer closeDNS.Do(func() { close(dnsGate) })
			origin := func(exit string) *httptest.Server {
				t.Helper()
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("X-Test-Exit", exit)
					if r.URL.Path == "/dns-query" {
						q, err := io.ReadAll(r.Body)
						if err != nil {
							return
						}
						w.Header().Set("Content-Type", "application/dns-message")
						w.WriteHeader(200)
						w.(http.Flusher).Flush()
						select {
						case <-dnsGate:
						case <-r.Context().Done():
							return
						}
						q[2] |= 0x80
						_, _ = w.Write(q)
						return
					}
					if r.URL.Path == "/upload" {
						w.WriteHeader(200)
						w.(http.Flusher).Flush()
						scanner := bufio.NewScanner(r.Body)
						for scanner.Scan() {
							_, _ = fmt.Fprintln(w, "ACK:"+scanner.Text())
							w.(http.Flusher).Flush()
						}
						return
					}
					if r.URL.Path != "/stream" {
						_, _ = io.WriteString(w, exit)
						return
					}
					w.WriteHeader(200)
					_, _ = io.WriteString(w, "START\n")
					w.(http.Flusher).Flush()
					for {
						select {
						case frame, ok := <-frames:
							if !ok {
								return
							}
							if _, err := fmt.Fprintln(w, frame); err != nil {
								return
							}
							w.(http.Flusher).Flush()
						case <-r.Context().Done():
							return
						}
					}
				}))
				listener, err := net.Listen("tcp4", net.JoinHostPort(localIP.String(), "0"))
				if err != nil {
					t.Fatal(err)
				}
				s.Listener = listener
				s.EnableHTTP2 = true
				s.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
					if exit == "A" {
						for _, alpn := range info.SupportedProtos {
							if alpn == "xroute-pending-handshake" {
								markHandshake.Do(func() { close(handshakeStarted) })
								select {
								case <-handshakeGate:
								case <-info.Context().Done():
									return nil, info.Context().Err()
								}
							}
						}
					}
					return nil, nil
				}}
				s.StartTLS()
				t.Cleanup(s.Close)
				return s
			}
			firstOrigin, secondOrigin := origin("A"), origin("B")
			peer := func(exit string, target *httptest.Server) json.RawMessage {
				t.Helper()
				port := freePort(t)
				protocol := test.protocol
				if protocol == "ss2022" {
					protocol = "shadowsocks"
				}
				settings := map[string]any{}
				uuid := "11111111-1111-1111-1111-111111111111"
				stream := map[string]any{"network": test.network}
				parameters := url.Values{"security": []string{"none"}, "type": []string{test.network}}
				switch test.network {
				case "grpc":
					stream["grpcSettings"] = map[string]any{"serviceName": "continuity"}
					parameters.Set("serviceName", "continuity")
				case "ws":
					stream["wsSettings"] = map[string]any{"path": "/continuity"}
					parameters.Set("path", "/continuity")
				case "xhttp":
					stream["xhttpSettings"] = map[string]any{"path": "/continuity", "mode": "auto"}
					parameters.Set("path", "/continuity")
					parameters.Set("mode", "auto")
				}
				if test.secure {
					stream["security"] = "tls"
					stream["tlsSettings"] = map[string]any{"alpn": []string{"http/1.1"}, "certificates": []any{map[string]any{"certificateFile": certFile, "keyFile": keyFile}}}
					parameters.Set("security", "tls")
					parameters.Set("sni", "localhost")
					parameters.Set("pcs", hex.EncodeToString(pin[:]))
				}
				credential, scheme := uuid, protocol
				switch test.protocol {
				case "vless":
					settings["decryption"] = "none"
					settings["clients"] = []any{map[string]any{"id": uuid}}
					parameters.Set("encryption", "none")
				case "vmess":
					settings["clients"] = []any{map[string]any{"id": uuid}}
				case "trojan":
					credential = "continuity-password"
					settings["clients"] = []any{map[string]any{"password": credential}}
				case "shadowsocks", "ss2022":
					scheme = "ss"
					method, password := "aes-256-gcm", "continuity-password"
					if test.protocol == "ss2022" {
						method = "2022-blake3-aes-128-gcm"
						password = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
					}
					settings = map[string]any{"method": method, "password": password, "network": "tcp,udp"}
					credential = method + ":" + url.QueryEscape(password)
				case "http", "socks":
					credential = "continuity-user:continuity-password"
					settings["accounts"] = []any{map[string]any{"user": "continuity-user", "pass": "continuity-password"}}
					if protocol == "socks" {
						scheme = "socks5"
						settings["auth"] = "password"
						settings["udp"] = true
					} else if test.secure {
						scheme = "https"
					}
				}
				destination := target.Listener.Addr().String()
				config, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings, "streamSettings": stream}}, "outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": destination, "finalRules": []any{map[string]any{"action": "allow", "ip": []string{localIP.String() + "/32"}}}}}}})
				instance, err := core.StartInstance("json", config)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = instance.Close() })
				link := fmt.Sprintf("%s://%s@127.0.0.1:%d?%s#%s", scheme, credential, port, parameters.Encode(), exit)
				nodes, _, err := subscription.ParseValidated("continuity", []byte(link), 1, ValidateOutbound)
				if err != nil || len(nodes) != 1 {
					t.Fatalf("import: %v", err)
				}
				definition, err := RenderOutbound(nodes[0])
				if err != nil {
					t.Fatal(err)
				}
				if test.mux {
					var out map[string]any
					_ = json.Unmarshal(definition, &out)
					out["mux"] = map[string]any{"enabled": true, "concurrency": 8}
					definition, _ = json.Marshal(out)
				}
				return definition
			}
			first, second := peer("A", firstOrigin), peer("B", secondOrigin)
			base := DefaultBaseConfig()
			base.ProbeBudget = 1
			releasePorts := ownedTestLayout(t, &base)
			body, err := RenderBase(base)
			if err != nil {
				t.Fatal(err)
			}
			apiAddress := fmt.Sprintf("127.0.0.1:%d", base.APIPort)
			releasePorts()
			engine, err := StartEmbedded(body, apiAddress)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = engine.Close() })
			manager := NewManager("unused-embedded", apiAddress, t.TempDir())
			manager.Run = engine.Command
			selected, err := manager.Switch(ctx, "resproxy-main", "node-a", first)
			if err != nil {
				t.Fatal(err)
			}
			oldHandler := engine.core.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler(selected.SelectedTag)
			lifetime, ok := oldHandler.(outbound.RetainableHandler)
			if !ok {
				t.Fatal("selected handler has no session lifetime observation")
			}
			var socketsMu sync.Mutex
			var clientSockets []net.Conn
			closeClientSockets := func() {
				socketsMu.Lock()
				defer socketsMu.Unlock()
				for _, conn := range clientSockets {
					_ = conn.Close()
				}
				clientSockets = nil
			}
			defer closeClientSockets()
			dialer := &net.Dialer{}
			transport := func(port int) *http.Transport {
				proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
				pool := x509.NewCertPool()
				pool.AddCert(firstOrigin.Certificate())
				pool.AddCert(secondOrigin.Certificate())
				return &http.Transport{
					Proxy: http.ProxyURL(proxy), ForceAttemptHTTP2: true,
					TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: firstOrigin.Certificate().DNSNames[0]},
					DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						conn, err := dialer.DialContext(ctx, network, address)
						if err == nil {
							socketsMu.Lock()
							clientSockets = append(clientSockets, conn)
							socketsMu.Unlock()
						}
						return conn, err
					},
				}
			}
			tr := transport(base.HTTPPort)
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}
			request, _ := http.NewRequestWithContext(ctx, "GET", firstOrigin.URL+"/stream", nil)
			streamResponse, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer streamResponse.Body.Close()
			if streamResponse.ProtoMajor != 2 || streamResponse.Header.Get("X-Test-Exit") != "A" {
				t.Fatal("test did not establish TLS/HTTP2 through proxy A")
			}
			down := bufio.NewReader(streamResponse.Body)
			readLine := func(reader *bufio.Reader, want string) {
				t.Helper()
				line, err := reader.ReadString('\n')
				if err != nil || line != want+"\n" {
					t.Fatalf("active stream interrupted: got %q, want %q, err=%v", line, want, err)
				}
			}
			readLine(down, "START")
			uploadReader, uploadWriter := io.Pipe()
			defer uploadWriter.Close()
			defer uploadReader.Close()
			request, _ = http.NewRequestWithContext(ctx, "POST", firstOrigin.URL+"/upload", uploadReader)
			upload, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer upload.Body.Close()
			up := bufio.NewReader(upload.Body)
			pulse := func(label string) {
				t.Helper()
				frames <- label
				readLine(down, label)
				if _, err := fmt.Fprintln(uploadWriter, label); err != nil {
					t.Fatal(err)
				}
				readLine(up, "ACK:"+label)
			}
			pulse("initial")
			dnsQuery := []byte{0x43, 0x21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
			request, _ = http.NewRequestWithContext(ctx, "POST", firstOrigin.URL+"/dns-query", strings.NewReader(string(dnsQuery)))
			doh, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer doh.Body.Close()
			// Hold a separate connection after its real ClientHello arrives,
			// before TLS completes. Established HTTP/2 streams alone do not test
			// the field failure phase (TLS) during an outbound replacement.
			handshakeTransport := transport(base.HTTPPort)
			handshakeTransport.TLSClientConfig.NextProtos = []string{"h2", "http/1.1", "xroute-pending-handshake"}
			defer handshakeTransport.CloseIdleConnections()
			type handshakeResult struct {
				response *http.Response
				err      error
			}
			handshakeResultCh := make(chan handshakeResult, 1)
			go func() {
				request, _ := http.NewRequestWithContext(ctx, "GET", firstOrigin.URL+"/ready", nil)
				response, err := (&http.Client{Transport: handshakeTransport}).Do(request)
				handshakeResultCh <- handshakeResult{response, err}
			}()
			select {
			case <-handshakeStarted:
			case <-time.After(3 * time.Second):
				t.Fatal("pending TLS ClientHello was not observed at origin A")
			}
			unchanged, err := manager.Switch(ctx, "resproxy-main", "node-a", first)
			if err != nil || unchanged.Changed {
				t.Fatalf("unchanged refresh replaced active handler: %v", err)
			}
			pulse("unchanged-source")
			var previousProbe string
			for index := 0; index < 4; index++ {
				probe, err := manager.Switch(ctx, "outbound-health-probe", fmt.Sprintf("probe-%d", index), first)
				if err != nil {
					t.Fatal(err)
				}
				probeTransport := transport(base.ProbeBasePort)
				probeRequest, _ := http.NewRequestWithContext(ctx, "GET", firstOrigin.URL+"/ready", nil)
				response, err := (&http.Client{Transport: probeTransport}).Do(probeRequest)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				probeTransport.CloseIdleConnections()
				if previousProbe != "" {
					if err := manager.Retire(ctx, "outbound-health-probe", previousProbe); err != nil {
						t.Fatal(err)
					}
				}
				previousProbe = probe.SelectedTag
				pulse(fmt.Sprintf("after-probe-%d", index))
			}
			next := base
			next.Policies = append([]BasePolicy(nil), base.Policies...)
			next.Policies[0].Rules = []RouteRule{{ID: "unused-rule", Action: "direct", Domains: []string{"full:unused.example.test"}}}
			if err := manager.PublishRouting(ctx, base, next); err != nil {
				t.Fatal(err)
			}
			pulse("routing-published")
			replacement, err := manager.Switch(ctx, "resproxy-main", "node-b", second)
			if err != nil {
				t.Fatal(err)
			}
			if replacement.PreviousTag != selected.SelectedTag {
				t.Fatal("test did not replace the active handler")
			}
			if err := manager.Retire(ctx, "resproxy-main", selected.SelectedTag); err != nil {
				t.Fatal(err)
			}
			if present, err := manager.loaded(ctx, selected.SelectedTag); err != nil || present {
				t.Fatalf("old handler still discoverable: %v", err)
			}
			select {
			case <-lifetime.Drained():
				t.Fatal("removed handler drained while its TLS/HTTP2 flows were still open")
			default:
			}
			pulse("old-handler-unregistered")
			freshTransport := transport(base.HTTPPort)
			defer freshTransport.CloseIdleConnections()
			request, _ = http.NewRequestWithContext(ctx, "GET", firstOrigin.URL+"/ready", nil)
			fresh, err := (&http.Client{Transport: freshTransport}).Do(request)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, fresh.Body)
			fresh.Body.Close()
			if fresh.Header.Get("X-Test-Exit") != "B" {
				t.Fatal("new connection did not use proxy B")
			}
			pulse("new-exit-confirmed")
			closeHandshake.Do(func() { close(handshakeGate) })
			select {
			case result := <-handshakeResultCh:
				if result.err != nil {
					t.Fatal("pending TLS handshake interrupted by planned switch", result.err)
				}
				_, readErr := io.Copy(io.Discard, result.response.Body)
				result.response.Body.Close()
				if readErr != nil || result.response.Header.Get("X-Test-Exit") != "A" {
					t.Fatal("pending TLS connection changed exit or broke", readErr)
				}
			case <-ctx.Done():
				t.Fatal("pending TLS connection did not finish after switch", ctx.Err())
			}
			handshakeTransport.CloseIdleConnections()
			closeDNS.Do(func() { close(dnsGate) })
			answer, err := io.ReadAll(doh.Body)
			if err != nil || len(answer) != len(dnsQuery) || answer[2]&0x80 == 0 {
				t.Fatalf("inflight DoH response interrupted by planned switch: %v", err)
			}
			if err := uploadWriter.Close(); err != nil {
				t.Fatal(err)
			}
			if tail, err := io.ReadAll(up); err != nil || len(tail) != 0 {
				t.Fatalf("upload did not finish cleanly: %v", err)
			}
			closeFrames.Do(func() { close(frames) })
			if tail, err := io.ReadAll(down); err != nil || len(tail) != 0 {
				t.Fatalf("download did not finish cleanly: %v", err)
			}
			tr.CloseIdleConnections()
			// HTTP/2 can still be accounting for a completed stream when
			// CloseIdleConnections runs. Close the test's client-side sockets to
			// establish that there are actually no connections left to retain.
			closeClientSockets()
			drainDeadline := 12 * time.Second
			if test.protocol == "socks" {
				// TCP EOF should reach the SOCKS server before the minimum
				// inactivity timer can expire.
				drainDeadline = 3 * time.Second
			}
			select {
			case <-lifetime.Drained():
			// The rendered level-0 downlink-only policy is five seconds.
			// ActivityTimer uses periodic inactivity checks, so normal EOF
			// cleanup may take two policy intervals. This bounds that drain,
			// rather than requiring it to beat the configured policy.
			case <-time.After(drainDeadline):
				trace := make([]byte, 256<<10)
				t.Log(string(trace[:runtime.Stack(trace, true)]))
				t.Fatal("retired handler kept resources after all old connections finished")
			}
		})
	}
}
