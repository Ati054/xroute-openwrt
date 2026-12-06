package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

type localWireGuardWANResolver struct {
	*net.Resolver
	host string
	ip   net.IP
	hits atomic.Int32
}

func (r *localWireGuardWANResolver) LookupIP(_ context.Context, family, host string) ([]net.IP, error) {
	if family != "ip" || host != r.host {
		return nil, errors.New("unexpected WireGuard WAN DNS request")
	}
	r.hits.Add(1)
	return []net.IP{r.ip}, nil
}

func TestOwnedWireGuardEndpointUsesWANBeforeApplicationDNS(t *testing.T) {
	const endpoint = "wg-endpoint.fixture.test"
	definition := ownedTunnelDefinition(t, "wireguard", ownedTunnelOrigin(t, "wireguard-wan"))
	peer := definition["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)
	host, port, err := net.SplitHostPort(peer["endpoint"].(string))
	if err != nil {
		t.Fatal(err)
	}
	peer["endpoint"] = net.JoinHostPort(endpoint, port)
	resolver := &localWireGuardWANResolver{host: endpoint, ip: net.ParseIP(host)}
	internet.SetTransportBootstrapResolver(resolver)
	t.Cleanup(func() { internet.SetTransportBootstrapResolver(nil) })
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	release := ownedTestLayout(t, &base)
	input, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(input, &config); err != nil {
		t.Fatal(err)
	}
	// The application resolver must not supply the direct transport endpoint.
	config["dns"] = map[string]any{"hosts": map[string]any{endpoint: "127.0.0.2"}}
	input, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := StartEmbedded(input, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	paths, err := NewOwnedRuntime(t.Context(), engine.APIClient, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := paths.BeginSelection(t.Context(), "resproxy-main", "wan-wireguard", compiledTunnelFixture(t, definition, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	client, reader := ownedTunnelTCP(t, base.HTTPPort, false)
	ownedTunnelExchange(t, client, reader, "wireguard-wan")
	if resolver.hits.Load() != 1 {
		t.Fatal("WireGuard did not resolve its physical endpoint through the WAN hook")
	}
}

func TestPackageProxyOverWireGuardRecoversFromIPv6Blackhole(t *testing.T) {
	const host = "example.com" // The local httptest certificate covers this name.
	const content = "local signed repository fixture"
	repository := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.TLS.ServerName != host {
			http.Error(w, "destination name changed", http.StatusBadRequest)
			return
		}
		io.WriteString(w, content)
	}))
	defer repository.Close()
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	var usedAAAA atomic.Bool
	go func() {
		var packet [1024]byte
		for {
			n, peer, err := dns.ReadFrom(packet[:])
			if err != nil {
				return
			}
			var answer dnsmessage.Message
			if answer.Unpack(packet[:n]) != nil || len(answer.Questions) != 1 || answer.Questions[0].Name.String() != host+"." {
				continue
			}
			q := answer.Questions[0]
			answer.Response, answer.RecursionAvailable = true, true
			var body dnsmessage.ResourceBody = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 5}}
			if q.Type == dnsmessage.TypeAAAA {
				usedAAAA.Store(true)
				body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::5").As16()}
			}
			answer.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: body}}
			if result, err := answer.Pack(); err == nil {
				_, _ = dns.WriteTo(result, peer)
			}
		}
	}()
	key := func() *ecdh.PrivateKey {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return private
	}
	clientKey, serverKey := key(), key()
	b64 := base64.StdEncoding.EncodeToString
	ports, release := testports.Reserve(t, 1, 1)
	peerPort, packagePort := ports[0], ports[1]
	base := DefaultBaseConfig()
	base.PackagePolicy, base.ProbeBudget = "main", 1
	releaseBase := ownedTestLayout(t, &base)
	input, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(input, &config); err != nil {
		t.Fatal(err)
	}
	for _, raw := range config["inbounds"].([]any) {
		if in := raw.(map[string]any); in["tag"] == packageInbound {
			in["port"] = packagePort
		}
	}
	input, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	resolver := ownedTunnelRedirect(dns.LocalAddr().String())
	resolver["tag"] = "resolver"
	// The client has both tunnel addresses. This peer admits only the client's
	// IPv4 source, so the AAAA TCP SYNs cannot reach the peer's network stack.
	release()
	startOwnedTunnelPeer(t, map[string]any{
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": peerPort, "protocol": "wireguard", "settings": map[string]any{
			"secretKey": b64(serverKey.Bytes()), "address": []string{"10.14.0.1"},
			"peers": []any{map[string]any{"publicKey": b64(clientKey.PublicKey().Bytes()), "allowedIPs": []string{"10.14.0.2/32"}}},
		}}},
		"outbounds": []any{ownedTunnelRedirect(repository.Listener.Addr().String()), resolver},
		"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "port": "53", "outboundTag": "resolver"}}},
	})
	releaseBase()
	engine, err := StartEmbedded(input, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	paths, err := NewOwnedRuntime(t.Context(), engine.APIClient, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	definition := compiledTunnelFixture(t, map[string]any{"protocol": "wireguard", "settings": map[string]any{
		"secretKey": b64(clientKey.Bytes()), "noKernelTun": true, "address": []string{"10.14.0.2", "fd14::2"}, "remoteDNS": []string{"192.0.2.53"},
		"peers": []any{map[string]any{"publicKey": b64(serverKey.PublicKey().Bytes()), "endpoint": fmt.Sprintf("127.0.0.1:%d", peerPort), "allowedIPs": []string{"0.0.0.0/0", "::/0"}}},
	}}, nil)
	tx, err := paths.BeginSelection(t.Context(), base.PackageProxySelector(), "package-wireguard", definition)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	transport := repository.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", packagePort)})
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	before := time.Now()
	response, err := client.Get("https://" + host + "/APKINDEX.tar.gz")
	if err != nil {
		t.Fatal("package CONNECT failed through dual-stack WireGuard", err)
	}
	defer response.Body.Close()
	if body, err := io.ReadAll(response.Body); err != nil || response.StatusCode != http.StatusOK || string(body) != content || !usedAAAA.Load() || time.Since(before) > 2*time.Second {
		t.Fatal("package request did not preserve TLS and proceed through IPv4", response.StatusCode, err)
	}
}
