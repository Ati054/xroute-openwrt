package xray

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/crypto/curve25519"
)

func ownedTestLayout(t *testing.T, base *BaseConfig) func() {
	t.Helper()
	ports, release := testports.Reserve(t, 1, 1, 1, 1, len(base.Policies), base.ProbeLaneCount()+1)
	base.APIPort, base.TransparentPort, base.HTTPPort, base.SocksPort, base.DNSPolicyBasePort, base.ProbeBasePort = ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	return release
}

// Separate peer processes avoid Xray's global system-dialer manager being
// overwritten by another embedded core in the same process. No user profile,
// public resolver, kernel TUN device or privileged host route is used here.
func TestOwnedTunnelPeerProcess(t *testing.T) {
	path := os.Getenv("XROUTE_TEST_TUNNEL_CONFIG")
	if path == "" {
		return
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := core.StartInstance("json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	fmt.Println("XROUTE_TUNNEL_READY")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func startOwnedTunnelPeer(t *testing.T, config map[string]any) {
	t.Helper()
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "peer.json")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	binaryPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(binaryPath, "-test.run=^TestOwnedTunnelPeerProcess$", "-test.timeout=2m")
	child.Env = append(os.Environ(), "XROUTE_TEST_TUNNEL_CONFIG="+path)
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "peer.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = log
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	t.Cleanup(func() {
		input.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			child.Process.Kill()
			<-done
		}
		log.Close()
	})
	ready := make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(output)
		signalled := false
		for scanner.Scan() {
			if scanner.Text() == "XROUTE_TUNNEL_READY" && !signalled {
				close(ready)
				signalled = true
			}
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatalf("tunnel peer exited before readiness: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("tunnel peer did not report readiness")
	}
}

func ownedTunnelOrigin(t *testing.T, marker string) string {
	t.Helper()
	var listener net.Listener
	var packet net.PacketConn
	var err error
	// A kernel-assigned TCP port may already have an independent UDP user.
	// Keep trying pairs while holding TCP open during the UDP bind.
	for range 8 {
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		packet, err = net.ListenPacket("udp4", listener.Addr().String())
		if err == nil {
			break
		}
		listener.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close(); packet.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadBytes('\n')
					if err != nil {
						return
					}
					if _, err = conn.Write(append([]byte(marker+":"), line...)); err != nil {
						return
					}
				}
			}()
		}
	}()
	go func() {
		body := make([]byte, 4096)
		for {
			n, addr, err := packet.ReadFrom(body)
			if err != nil {
				return
			}
			_, _ = packet.WriteTo(append([]byte(marker+":"), body[:n]...), addr)
		}
	}()
	return listener.Addr().String()
}

func ownedTunnelTLS(t *testing.T) (map[string]any, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	certPath, keyPath := filepath.Join(root, "cert.pem"), filepath.Join(root, "key.pem")
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := sha256.Sum256(der)
	return map[string]any{"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}}}, hex.EncodeToString(stamp[:])
}

func ownedTunnelTCP(t *testing.T, port int, ipv6 bool) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	target := "192.0.2.1:7"
	if ipv6 {
		target = "[2001:db8::1]:7"
	}
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		conn.Close()
		t.Fatal("tunnel CONNECT failed", line, err)
	}
	for {
		line, err = reader.ReadString('\n')
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	t.Cleanup(func() { conn.Close() })
	return conn, reader
}

func ownedTunnelExchange(t *testing.T, conn net.Conn, reader *bufio.Reader, marker string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	message := strings.Repeat("tcp", 350) + "\n"
	if _, err := io.WriteString(conn, message); err != nil {
		t.Fatal(err)
	}
	line, err := reader.ReadString('\n')
	if err != nil || line != marker+":"+message {
		t.Fatal("tunnel TCP payload/exit mismatch", len(line), err)
	}
}

func ownedTunnelUDP(t *testing.T, port int) (net.Conn, *net.UDPConn) {
	t.Helper()
	control, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	control.SetDeadline(time.Now().Add(12 * time.Second))
	control.Write([]byte{5, 1, 0})
	var auth [2]byte
	if _, err = io.ReadFull(control, auth[:]); err != nil || auth != [2]byte{5, 0} {
		control.Close()
		t.Fatal("SOCKS handshake failed", err)
	}
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var reply [10]byte
	if _, err = io.ReadFull(control, reply[:]); err != nil || reply[1] != 0 || reply[3] != 1 {
		control.Close()
		t.Fatal("SOCKS UDP associate failed", err)
	}
	packet, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(reply[8:]))})
	if err != nil {
		control.Close()
		t.Fatal(err)
	}
	packet.SetDeadline(time.Now().Add(12 * time.Second))
	t.Cleanup(func() { control.Close(); packet.Close() })
	return control, packet
}

func ownedTunnelDatagrams(t *testing.T, packet *net.UDPConn, marker string) {
	t.Helper()
	packet.SetDeadline(time.Now().Add(12 * time.Second))
	for _, size := range []int{64, 512, 1024} {
		payload := bytes.Repeat([]byte{byte(size / 64)}, size)
		frame := append([]byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 7}, payload...)
		if _, err := packet.Write(frame); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 4096)
		n, err := packet.Read(response)
		if err != nil || n < 10 || !bytes.Equal(response[10:n], append([]byte(marker+":"), payload...)) {
			t.Fatal("tunnel UDP datagram boundary/exit mismatch", size, n, err)
		}
	}
}

func ownedTunnelDefinition(t *testing.T, variant, destination string) map[string]any {
	t.Helper()
	// A userspace tunnel's 127/8 is its own virtual loopback, not this host.
	// Cascaded peers therefore listen on this lab's private non-loopback IP.
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	host := ""
	for _, address := range addresses {
		if subnet, ok := address.(*net.IPNet); ok && subnet.IP.To4() != nil && subnet.IP.IsPrivate() && !subnet.IP.IsLoopback() {
			host = subnet.IP.String()
			break
		}
	}
	if host == "" {
		t.Fatal("private non-loopback lab address required")
	}
	if variant == "wireguard-v6-endpoint" {
		if probe, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
			t.Skip("IPv6 loopback UDP is unavailable")
		} else {
			probe.Close()
		}
		host = "::1"
	}
	port := freePort(t)
	settings := map[string]any{}
	in := map[string]any{"listen": host, "port": port, "protocol": "wireguard", "settings": settings}
	out := map[string]any{"protocol": "wireguard"}
	if variant == "http" {
		in["protocol"] = "http"
		out["protocol"] = "http"
		out["settings"] = map[string]any{"address": host, "port": port}
	} else if variant == "socks" {
		in["protocol"] = "socks"
		in["settings"] = map[string]any{"auth": "noauth", "udp": true, "ip": host}
		out["protocol"] = "socks"
		out["settings"] = map[string]any{"address": host, "port": port}
	} else if variant == "shadowsocks" {
		in["protocol"] = "shadowsocks"
		in["settings"] = map[string]any{"method": "chacha20-ietf-poly1305", "password": "local-fixture-only", "network": []string{"tcp", "udp"}}
		out["protocol"] = "shadowsocks"
		out["settings"] = map[string]any{"address": host, "port": port, "method": "chacha20-ietf-poly1305", "password": "local-fixture-only"}
	} else if variant == "vless" || variant == "vless-no-udp" || variant == "xhttp-split" {
		in["protocol"] = "vless"
		in["settings"] = map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": "11111111-1111-1111-1111-111111111111"}}}
		out["protocol"] = "vless"
		out["settings"] = map[string]any{"address": host, "port": port, "id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}
		if variant == "xhttp-split" {
			serverTLS, pin := ownedTunnelTLS(t)
			serverTLS["alpn"] = []string{"h2"}
			in["streamSettings"] = map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": serverTLS, "xhttpSettings": map[string]any{"mode": "stream-up", "path": "/fixture"}}
			clientTLS := map[string]any{"serverName": "localhost", "alpn": []string{"h2"}, "pinnedPeerCertSha256": pin}
			out["streamSettings"] = map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": clientTLS, "xhttpSettings": map[string]any{"mode": "stream-up", "path": "/fixture", "downloadSettings": map[string]any{"network": "xhttp", "address": host, "port": port, "security": "tls", "tlsSettings": clientTLS, "xhttpSettings": map[string]any{"mode": "stream-up", "path": "/fixture"}}}}
		}
	} else if variant == "wireguard" || variant == "wireguard-profile" || variant == "wireguard-v6-endpoint" {
		server, client := make([]byte, 32), make([]byte, 32)
		if _, err := rand.Read(server); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(client); err != nil {
			t.Fatal(err)
		}
		serverPublic, err := curve25519.X25519(server, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		clientPublic, err := curve25519.X25519(client, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		key := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
		settings["secretKey"], settings["address"] = key(server), []string{"10.14.0.1", "fd14::1"}
		settings["peers"] = []any{map[string]any{"publicKey": key(clientPublic), "allowedIPs": []string{"10.14.0.2/32", "fd14::2/128"}}}
		out["settings"] = map[string]any{"secretKey": key(client), "address": []string{"10.14.0.2", "fd14::2"}, "noKernelTun": true, "remoteDNS": []string{"192.0.2.53"}, "peers": []any{map[string]any{"publicKey": key(serverPublic), "endpoint": net.JoinHostPort(host, fmt.Sprint(port)), "allowedIPs": []string{"0.0.0.0/0", "::/0"}}}}
		if variant == "wireguard-profile" {
			profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.14.0.2/32, fd14::2/128\nDNS = 192.0.2.53\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0, ::/0\n",
				key(client), key(serverPublic), net.JoinHostPort(host, fmt.Sprint(port)))
			body, _, err := subscription.PrepareManualInput(t.Context(), []byte(profile), ValidateOutbound)
			if err != nil {
				t.Fatal(err)
			}
			nodes, _, err := subscription.ParseValidated("local-fixture", body, 1, ValidateOutbound)
			if err != nil || len(nodes) != 1 {
				t.Fatal("could not reload WireGuard client profile", err)
			}
			wire, err := RenderOutbound(nodes[0])
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(wire, &out); err != nil {
				t.Fatal(err)
			}
		}
	} else if variant == "hysteria2" {
		tls, pin := ownedTunnelTLS(t)
		tls["alpn"] = []string{"h3"}
		in["protocol"] = "hysteria"
		in["settings"] = map[string]any{"version": 2, "users": []any{map[string]any{"auth": "local-fixture-only"}}}
		in["streamSettings"] = map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": map[string]any{"version": 2, "auth": "local-fixture-only", "udpIdleTimeout": 2}}
		out["protocol"] = "hysteria"
		out["settings"] = map[string]any{"version": 2, "address": host, "port": port}
		out["streamSettings"] = map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": map[string]any{"serverName": "localhost", "alpn": []string{"h3"}, "pinnedPeerCertSha256": pin}, "hysteriaSettings": map[string]any{"version": 2, "auth": "local-fixture-only", "udpIdleTimeout": 2}}
	} else {
		tls, pin := ownedTunnelTLS(t)
		alpn := []string{"h3"}
		if variant == "masque-h2" || variant == "masque-h2-fragment" {
			alpn = []string{"h2"}
		}
		tls["alpn"] = alpn
		in["protocol"] = "masque"
		in["settings"] = map[string]any{"address": []string{"10.14.0.1/24", "fd14::1/64"}, "users": []any{map[string]any{"email": "fixture@example.test", "pass": "local-fixture-only"}}}
		in["streamSettings"] = map[string]any{"network": "masque", "security": "tls", "tlsSettings": tls, "masqueSettings": map[string]any{}}
		out["protocol"] = "masque"
		out["settings"] = map[string]any{"address": host, "port": port, "remoteDNS": []string{"192.0.2.53"}}
		out["streamSettings"] = map[string]any{"network": "masque", "security": "tls", "tlsSettings": map[string]any{"serverName": "localhost", "alpn": alpn, "pinnedPeerCertSha256": pin}, "masqueSettings": map[string]any{"user": "fixture@example.test", "pass": "local-fixture-only"}}
		if variant == "masque-h2-fragment" {
			stream := out["streamSettings"].(map[string]any)
			stream["tlsSettings"].(map[string]any)["fingerprint"] = "chrome"
			stream["finalmask"] = map[string]any{"tcp": []map[string]any{{
				"type": "fragment", "settings": map[string]any{"packets": "tlshello", "length": "16-32", "delay": "0-2"},
			}}}
		}
	}
	peer := map[string]any{"log": map[string]any{"loglevel": "none"}, "inbounds": []any{in}, "outbounds": []any{ownedTunnelRedirect(destination)}}
	if variant == "vless-no-udp" {
		peer["outbounds"] = append(peer["outbounds"].([]any), map[string]any{"protocol": "blackhole", "tag": "discard-udp"})
		peer["routing"] = map[string]any{"rules": []any{map[string]any{"type": "field", "network": "udp", "outboundTag": "discard-udp"}}}
	}
	startOwnedTunnelPeer(t, peer)
	return out
}

func ownedTunnelRedirect(destination string) map[string]any {
	settings := map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}
	if destination != "" {
		settings["redirect"] = destination
	}
	return map[string]any{"protocol": "freedom", "settings": settings}
}

func limitMasqueDatagrams(t *testing.T, definition map[string]any, limit int) {
	t.Helper()
	settings := definition["settings"].(map[string]any)
	address := &net.UDPAddr{IP: net.ParseIP(settings["address"].(string)), Port: settings["port"].(int)}
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.IP})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	upstream, err := net.DialUDP("udp4", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	settings["port"] = front.LocalAddr().(*net.UDPAddr).Port
	var returnAddress atomic.Pointer[net.UDPAddr]
	go func() {
		packet := make([]byte, 2048)
		for {
			n, sender, err := front.ReadFromUDP(packet)
			if err != nil {
				return
			}
			returnAddress.Store(sender)
			if n <= limit {
				_, _ = upstream.Write(packet[:n])
			}
		}
	}()
	go func() {
		packet := make([]byte, 2048)
		for {
			n, err := upstream.Read(packet)
			if err != nil {
				return
			}
			if sender := returnAddress.Load(); sender != nil {
				_, _ = front.WriteToUDP(packet[:n], sender)
			}
		}
	}()
}

func TestMASQUECascadeReleasesUnresponsivePacketPipe(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	underlay := ownedTunnelDefinition(t, "shadowsocks", "")
	underlay["tag"] = "qa-masque-entry"
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	release := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	config["outbounds"] = append(config["outbounds"].([]any), underlay)
	body, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		dest := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(peer.LocalAddr().(*net.UDPAddr).Port))
		conn, err := masque.Dial(ctx, dest, &internet.MemoryStreamConfig{
			ProtocolSettings: &masque.Config{}, SecuritySettings: &xraytls.Config{ServerName: "localhost"},
			SocketSettings: &internet.SocketConfig{DialerProxy: "qa-masque-entry"},
		})
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, _, err := peer.ReadFromUDP(make([]byte, 2048)); err != nil {
		t.Fatal("MASQUE handshake did not traverse the entry before timeout", err)
	} else if n != 1328 {
		t.Fatalf("generic CONNECT-IP changed its first QUIC datagram: %d", n)
	}
	select {
	case err := <-result:
		if err == nil || ctx.Err() == nil {
			t.Fatal("expected the unresponsive QUIC handshake to time out", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("MASQUE timed out but did not release the proxied QUIC packet reader")
	}
}

type warpPathPacketConn struct {
	net.PacketConn
	limit    int
	delay    time.Duration
	first    atomic.Int32
	maxReply atomic.Int32
	accepted atomic.Int32
}

func (p *warpPathPacketConn) WriteTo(data []byte, peer net.Addr) (int, error) {
	size := int32(len(data))
	for last := p.maxReply.Load(); size > last && !p.maxReply.CompareAndSwap(last, size); last = p.maxReply.Load() {
	}
	if len(data) > p.limit {
		// The path silently drops oversized responses before they reach the client.
		return len(data), nil
	}
	return p.PacketConn.WriteTo(data, peer)
}

func (p *warpPathPacketConn) ReadFrom(data []byte) (int, net.Addr, error) {
	for {
		n, peer, err := p.PacketConn.ReadFrom(data)
		if err != nil {
			return n, peer, err
		}
		p.first.CompareAndSwap(0, int32(n))
		if n > p.limit {
			continue
		}
		if p.delay > 0 {
			time.Sleep(p.delay)
			p.delay = 0
		}
		return n, peer, nil
	}
}

type warpPacketEcho struct{}

func (warpPacketEcho) HandleConnection(conn net.Conn, target xnet.Destination) {
	defer conn.Close()
	if target.Network == xnet.Network_UDP {
		packet := make([]byte, 2048)
		for {
			n, err := conn.Read(packet)
			if err != nil {
				return
			}
			if _, err := conn.Write(append([]byte("WARP:"), packet[:n]...)); err != nil {
				return
			}
		}
	}
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if _, err := fmt.Fprint(conn, "WARP:", line); err != nil {
			return
		}
	}
}

func startWarpPathPeer(t *testing.T, host string, limit int, delay time.Duration) (map[string]any, *warpPathPacketConn) {
	t.Helper()
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	clientIPs := []netip.Prefix{netip.MustParsePrefix("10.1.0.2/32"), netip.MustParsePrefix("fd00::2/128")}
	device, _, err := wireguard.CreateNetTUN([]netip.Addr{v4, v6}, nil, 1280, warpPacketEcho{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	tlsSettings, _ := ownedTunnelTLS(t)
	files := tlsSettings["certificates"].([]any)[0].(map[string]any)
	cert, err := tls.LoadX509KeyPair(files["certificateFile"].(string), files["keyFile"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// A server whose TLS flight fits in 1200 bytes cannot expose an oversized
	// response. Keep the pinned leaf and extend the fixture's certificate list.
	for range 5 {
		cert.Certificate = append(cert.Certificate, cert.Certificate[0])
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	path := &warpPathPacketConn{PacketConn: udp, limit: limit, delay: delay}
	server := &http3.Server{
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{InitialPacketSize: 1420, DisablePathMTUDiscovery: true},
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{cert}},
		ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
			path.accepted.Add(1)
			return ctx
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != "cf-connect-ip" {
				http.Error(w, "expected WARP CONNECT-IP", http.StatusBadRequest)
				return
			}
			tunnel, err := (&connectip.Proxy{}).Proxy(w, nil)
			if err != nil {
				return
			}
			defer tunnel.Close()
			if err := tunnel.AssignAddresses(clientIPs); err != nil {
				return
			}
			if err := tunnel.AdvertiseRoute([]connectip.IPRoute{{StartIP: v4, EndIP: v4}, {StartIP: v6, EndIP: v6}}); err != nil {
				return
			}
			go func() {
				packets, sizes := [][]byte{make([]byte, 1280)}, []int{0}
				for {
					if _, err := device.Read(packets, sizes, 0); err != nil {
						return
					}
					if _, err := tunnel.WritePacket(packets[0][:sizes[0]]); err != nil {
						return
					}
				}
			}()
			packet := make([]byte, 2048)
			for {
				n, err := tunnel.ReadPacket(packet)
				if err != nil {
					return
				}
				if _, err := device.Write([][]byte{packet[:n]}, 0); err != nil {
					return
				}
			}
		}),
	}
	t.Cleanup(func() { _ = server.Close(); _ = udp.Close() })
	go func() { _ = server.Serve(path) }()
	return map[string]any{
		"protocol": "masque",
		"settings": map[string]any{"address": host, "port": udp.LocalAddr().(*net.UDPAddr).Port},
		"streamSettings": map[string]any{
			"network": "masque", "security": "tls",
			"tlsSettings": map[string]any{"serverName": "localhost", "alpn": []string{"h3"}},
			"masqueSettings": map[string]any{"warp": map[string]any{
				"privateKey": base64.StdEncoding.EncodeToString(private),
				"publicKey":  base64.StdEncoding.EncodeToString(parsed.RawSubjectPublicKeyInfo),
				"address":    []string{clientIPs[0].String(), clientIPs[1].String()},
			}},
		},
	}, path
}

func TestQUICReceivePayloadLimitConstrainsHandshake(t *testing.T) {
	for _, test := range []struct {
		name      string
		path      int
		cap       uint16
		chrome    bool
		wantFirst int32
		wantReply int32
		wantError bool
	}{
		{name: "initial-only-stalls", path: 1232, wantFirst: 1200, wantReply: 1420, wantError: true},
		{name: "normal-capped", path: 1232, cap: 1200, wantFirst: 1200, wantReply: 1200},
		{name: "chrome-capped", path: 1232, cap: 1200, chrome: true, wantFirst: 1200, wantReply: 1200},
		{name: "chrome-default", path: 1472, chrome: true, wantFirst: 1250, wantReply: 1420},
	} {
		t.Run(test.name, func(t *testing.T) {
			leaf, path := startWarpPathPeer(t, "127.0.0.1", test.path, 0)
			stream := leaf["streamSettings"].(map[string]any)
			warp := stream["masqueSettings"].(map[string]any)["warp"].(map[string]any)
			pin, err := base64.StdEncoding.DecodeString(warp["publicKey"].(string))
			if err != nil {
				t.Fatal(err)
			}
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			transport := &quic.Transport{Conn: socket}
			if test.chrome {
				transport.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
			}
			defer transport.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
			defer cancel()
			conn, err := transport.Dial(ctx, path.LocalAddr(), &tls.Config{
				NextProtos:         []string{http3.NextProtoH3},
				InsecureSkipVerify: true, // A private fixture with an explicit SPKI check below.
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) == 0 {
						return errors.New("fixture QUIC certificate missing")
					}
					cert, err := x509.ParseCertificate(raw[0])
					if err != nil || !bytes.Equal(cert.RawSubjectPublicKeyInfo, pin) {
						return errors.New("fixture QUIC certificate mismatch")
					}
					return nil
				},
			}, &quic.Config{InitialPacketSize: 1200, MaxUDPPayloadSize: test.cap, ChromeParrot: test.chrome})
			if conn != nil {
				defer conn.CloseWithError(0, "")
			}
			if test.wantError && !errors.Is(err, context.DeadlineExceeded) || !test.wantError && err != nil {
				t.Fatalf("unexpected QUIC handshake result: %v", err)
			}
			if first, reply := path.first.Load(), path.maxReply.Load(); first != test.wantFirst || reply != test.wantReply {
				t.Fatalf("UDP sizes: Initial %d, server %d, want %d/%d", first, reply, test.wantFirst, test.wantReply)
			}
		})
	}
}

func TestOwnedUDPLinkCeiling(t *testing.T) {
	targets := []struct {
		address string
		header  int
	}{
		{"192.0.2.42", 28},
		{"2001:db8::42", 48},
		{"warp.example.test", 48},
	}
	for _, target := range targets {
		addr := xnet.ParseAddress(target.address)
		if got := xnet.UDPPayloadCeiling(1280, addr); got != 1280-target.header {
			t.Fatalf("1280-byte link to %s: UDP ceiling %d", target.address, got)
		}
	}
	device, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("local Linux loopback device unavailable")
	}
	instance, err := core.StartInstance("json", []byte(`{
		"outbounds": [
			{"tag":"plain", "protocol":"freedom"},
			{"tag":"bound", "protocol":"freedom", "streamSettings":{"sockopt":{"interface":"lo"}}},
			{"tag":"detoured", "protocol":"freedom", "streamSettings":{"sockopt":{"interface":"lo", "dialerProxy":"plain"}}},
			{"tag":"redirected", "protocol":"freedom", "settings":{"redirect":"[::1]:443"}, "streamSettings":{"sockopt":{"interface":"lo"}}},
			{"tag":"missing", "protocol":"freedom", "streamSettings":{"sockopt":{"interface":"xr-absent-qa"}}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	manager := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	for _, target := range targets {
		for _, check := range []struct {
			tag  string
			want int
		}{
			{"plain", 0}, {"bound", device.MTU - target.header}, {"detoured", 0},
			{"redirected", device.MTU - 48}, {"missing", 0},
		} {
			handler, ok := manager.GetHandler(check.tag).(interface{ UDPPayloadCeiling(xnet.Destination) int })
			if !ok {
				t.Fatalf("outbound %s has no UDP ceiling interface", check.tag)
			}
			dest := xnet.UDPDestination(xnet.ParseAddress(target.address), 443)
			if got := handler.UDPPayloadCeiling(dest); got != check.want {
				t.Fatalf("%s to %s: UDP ceiling %d, want %d", check.tag, target.address, got, check.want)
			}
		}
	}
}

func TestWARPHTTP3InitialPacketSizeAndPathMTU(t *testing.T) {
	for _, test := range []struct {
		name         string
		entry        string
		limit        int
		mtu          int
		delay        time.Duration
		ipv6         bool
		wantReply    int32
		wantAccepted int32
	}{
		{name: "wireguard-1280-ipv4-budget", entry: "wireguard", limit: 1252, mtu: 1280, wantReply: 1200, wantAccepted: 1},
		{name: "wireguard-1280-ipv6-budget", entry: "wireguard", limit: 1232, mtu: 1280, wantReply: 1200, wantAccepted: 1},
		{name: "wireguard-wide-assumption-fails", entry: "wireguard", limit: 1232, mtu: 1420, wantReply: 1326, wantAccepted: 2},
		{name: "wireguard-wide-dual-stack", entry: "wireguard", limit: 1330, mtu: 1420, ipv6: true, wantReply: 1326, wantAccepted: 1},
		{name: "shadowsocks-delayed-narrow", entry: "shadowsocks", limit: 1232, delay: 3 * time.Second, wantReply: 1200, wantAccepted: 1},
		{name: "shadowsocks-delayed-dual-stack", entry: "shadowsocks", limit: 1330, delay: 3 * time.Second, ipv6: true, wantReply: 1326, wantAccepted: 2},
		{name: "direct-dual-stack", limit: 1420, ipv6: true, wantReply: 1420, wantAccepted: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := "127.0.0.1"
			wantFirst := int32(1350)
			var underlay map[string]any
			if test.entry != "" {
				wantFirst = 1200
				underlay = ownedTunnelDefinition(t, test.entry, "")
				settings := underlay["settings"].(map[string]any)
				if test.entry == "wireguard" {
					host, _, _ = net.SplitHostPort(settings["peers"].([]any)[0].(map[string]any)["endpoint"].(string))
					settings["mtu"] = test.mtu
				} else {
					host = settings["address"].(string)
				}
			}
			leaf, path := startWarpPathPeer(t, host, test.limit, test.delay)
			base := DefaultBaseConfig()
			release := ownedTestLayout(t, &base)
			body, err := RenderBase(base)
			if err != nil {
				t.Fatal(err)
			}
			release()
			engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			runtime, err := NewOwnedRuntime(t.Context(), engine.APIClient, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := runtime.BeginSelection(t.Context(), "resproxy-main", "warp-fixture", compiledTunnelFixture(t, leaf, underlay))
			if err != nil {
				t.Fatal(err)
			}
			if err := selected.Commit(); err != nil {
				t.Fatal(err)
			}
			v4, reader4 := ownedTunnelTCP(t, base.HTTPPort, false)
			ownedTunnelExchange(t, v4, reader4, "WARP")
			_, udp := ownedTunnelUDP(t, base.SocksPort)
			ownedTunnelDatagrams(t, udp, "WARP")
			if first := path.first.Load(); first != wantFirst {
				t.Fatalf("first QUIC datagram was %d bytes, want %d", first, wantFirst)
			}
			if reply := path.maxReply.Load(); reply != test.wantReply {
				t.Fatalf("largest server datagram was %d bytes, want %d", reply, test.wantReply)
			}
			if accepted := path.accepted.Load(); accepted != test.wantAccepted {
				t.Fatalf("the HTTP/3 server accepted %d connections, want %d", accepted, test.wantAccepted)
			}
			if test.ipv6 {
				v6, reader6 := ownedTunnelTCP(t, base.HTTPPort, true)
				ownedTunnelExchange(t, v6, reader6, "WARP")
				// The echo adds five bytes. Its IPv6 UDP packet fills a full
				// 1280-byte IP datagram on the receive side of the tunnel.
				payload := bytes.Repeat([]byte{0x7e}, 1280-40-8-len("WARP:"))
				address := netip.MustParseAddr("2001:db8::1").As16()
				header := append([]byte{0, 0, 0, 4}, address[:]...)
				header = append(header, 0, 7)
				udp.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := udp.Write(append(header, payload...)); err != nil {
					t.Fatal(err)
				}
				var result [2048]byte
				n, err := udp.Read(result[:])
				if err != nil || n < len(header) || !bytes.Equal(result[len(header):n], append([]byte("WARP:"), payload...)) {
					t.Fatalf("full-size IPv6 packet did not return through WARP: length %d, %v", n, err)
				}
			} else {
				v6, reader6 := ownedTunnelTCP(t, base.HTTPPort, true)
				_ = v6.SetDeadline(time.Now().Add(time.Second))
				_, _ = v6.Write([]byte("must not leave the IPv4-only tunnel\n"))
				if _, err := reader6.ReadString('\n'); err == nil {
					t.Fatal("IPv6 traffic escaped the narrow WARP path")
				}
			}
		})
	}
}

func TestWireGuardRetriesAnotherResolvedAddressAfterSilentPeer(t *testing.T) {
	for _, variant := range []string{"wireguard", "wireguard-v6-endpoint"} {
		t.Run(variant, func(t *testing.T) { checkWireGuardAddressRetry(t, variant) })
	}
}

func checkWireGuardAddressRetry(t *testing.T, variant string) {
	t.Helper()
	origin := ownedTunnelOrigin(t, "wg-retry")
	connection := ownedTunnelDefinition(t, variant, origin)
	peers := connection["settings"].(map[string]any)["peers"].([]any)
	peer := peers[0].(map[string]any)
	workingHost, port, err := net.SplitHostPort(peer["endpoint"].(string))
	if err != nil {
		t.Fatal(err)
	}
	silent, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	const hostname = "wireguard-retry.example.test"
	peer["endpoint"] = net.JoinHostPort(hostname, port)
	connection["tag"] = "wg"
	httpPort := freePort(t)
	startOwnedTunnelPeer(t, map[string]any{
		"dns":       map[string]any{"hosts": map[string]any{hostname: []string{"127.0.0.1", workingHost}}},
		"policy":    map[string]any{"levels": map[string]any{"0": map[string]any{"handshake": 20}}},
		"log":       map[string]any{"loglevel": "none"},
		"inbounds":  []any{map[string]any{"tag": "test", "listen": "127.0.0.1", "port": httpPort, "protocol": "http"}},
		"outbounds": []any{map[string]any{"protocol": "blackhole", "tag": "closed"}, connection},
		"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "inboundTag": []string{"test"}, "outboundTag": "wg"}}},
	})
	client, reader := ownedTunnelTCP(t, httpPort, false)
	if err := client.SetDeadline(time.Now().Add(9 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "fallback\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	if err := silent.SetReadDeadline(time.Now().Add(7 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err := silent.ReadFrom(buf)
	if err != nil || n != 148 || buf[0] != 1 {
		t.Fatalf("silent address did not get the initial WireGuard attempt: %d, %v", n, err)
	}
	if line, err := reader.ReadString('\n'); err != nil || line != "wg-retry:fallback\n" {
		t.Fatalf("WireGuard tunnel did not move to the working address: %q, %v", line, err)
	}
	ownedTunnelExchange(t, client, reader, "wg-retry")
}

func TestOwnedTunnelProtocolsTCPUDPIPv6AndPlannedSwitch(t *testing.T) {
	for _, test := range []struct{ leaf, parent string }{
		{"wireguard", ""}, {"wireguard-profile", ""}, {"masque-h2", ""}, {"masque-h3", ""},
		{"masque-h2", "http"}, {"masque-h3", "vless"},
		{"masque-h3", "wireguard"}, {"masque-h3", "shadowsocks"},
		{"wireguard", "vless"}, {"wireguard", "masque-h2"},
		{"vless", "wireguard"}, {"vless", "masque-h3"},
		{"masque-h2", "wireguard"}, {"masque-h3", "masque-h2"},
		{"masque-h2-fragment", "wireguard"}, {"masque-h2-fragment", "shadowsocks"},
		{"hysteria2", ""}, {"hysteria2", "vless"}, {"vless", "hysteria2"},
		{"hysteria2", "masque-h2"}, {"masque-h3", "hysteria2"}, {"hysteria2", "wireguard"},
		{"socks", ""}, {"shadowsocks", ""},
		{"socks", "vless"}, {"shadowsocks", "vless"},
		{"vless", "socks"}, {"vless", "shadowsocks"},
		{"xhttp-split", "http"},
	} {
		name := test.leaf
		if test.parent != "" {
			name += "-via-" + test.parent
		}
		t.Run(name, func(t *testing.T) {
			originA, originB := ownedTunnelOrigin(t, "A"), ownedTunnelOrigin(t, "B")
			out := ownedTunnelDefinition(t, test.leaf, originA)
			if test.leaf == "masque-h3" && (test.parent == "wireguard" || test.parent == "shadowsocks") {
				limitMasqueDatagrams(t, out, 1330)
			}
			var parent map[string]any
			if test.parent != "" {
				redirect := ""
				if test.leaf == "xhttp-split" {
					settings := out["settings"].(map[string]any)
					redirect = net.JoinHostPort(settings["address"].(string), fmt.Sprint(settings["port"]))
					// The real peer listens only on its private lab address. A
					// leaked direct download to this loopback address has no listener.
					settings["address"] = "127.0.0.2"
					out["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)["downloadSettings"].(map[string]any)["address"] = "127.0.0.2"
				}
				parent = ownedTunnelDefinition(t, test.parent, redirect)
			}
			base := DefaultBaseConfig()
			base.ProbeBudget = 1
			releasePorts := ownedTestLayout(t, &base)
			body, err := RenderBase(base)
			if err != nil {
				t.Fatal(err)
			}
			var config map[string]any
			if err = json.Unmarshal(body, &config); err != nil {
				t.Fatal(err)
			}
			config["policy"] = map[string]any{"levels": map[string]any{"0": map[string]any{"connIdle": 2, "uplinkOnly": 2, "downlinkOnly": 2}}}
			body, err = json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			releasePorts()
			engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
			if err != nil {
				t.Fatal(err)
			}
			life, stop := context.WithCancel(t.Context())
			defer func() { engine.Close(); stop() }()
			runtime, err := NewOwnedRuntime(life, engine.APIClient, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			definition := compiledTunnelFixture(t, out, parent)
			tx, err := runtime.BeginSelection(t.Context(), "resproxy-main", "tunnel-a", definition)
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			handler := engine.core.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler(tx.SelectedTag())
			retained, ok := handler.(outbound.RetainableHandler)
			if !ok {
				t.Fatal("tunnel handler does not expose actual drain")
			}
			conn, reader := ownedTunnelTCP(t, base.HTTPPort, false)
			ownedTunnelExchange(t, conn, reader, "A")
			conn6, reader6 := ownedTunnelTCP(t, base.HTTPPort, true)
			ownedTunnelExchange(t, conn6, reader6, "A")
			control, packet := ownedTunnelUDP(t, base.SocksPort)
			ownedTunnelDatagrams(t, packet, "A")
			next, err := json.Marshal(ownedTunnelRedirect(originB))
			if err != nil {
				t.Fatal(err)
			}
			tx, err = runtime.BeginSelection(t.Context(), "resproxy-main", "exit-b", next)
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-retained.Drained():
				t.Fatal("planned switch closed the active tunnel")
			default:
			}
			ownedTunnelExchange(t, conn, reader, "A")
			ownedTunnelExchange(t, conn6, reader6, "A")
			ownedTunnelDatagrams(t, packet, "A")
			fresh, freshReader := ownedTunnelTCP(t, base.HTTPPort, false)
			ownedTunnelExchange(t, fresh, freshReader, "B")
			fresh.Close()
			control.Close()
			packet.Close()
			conn.Close()
			conn6.Close()
			blockOwned(t, runtime, "resproxy-main")
			wait, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			if err = runtime.WaitIdle(wait); err != nil {
				t.Fatal("tunnel resources did not drain", err)
			}
		})
	}
}

func compiledTunnelFixture(t *testing.T, root, parent map[string]any) json.RawMessage {
	t.Helper()
	draft := connectioncatalog.Draft{}
	add := func(id, transit string, out map[string]any) {
		body, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		caps, err := AdmitOwnOutbound(t.Context(), body)
		if err != nil {
			t.Fatal("fixture admission", err)
		}
		draft.Bases = append(draft.Bases, connectioncatalog.Base{ID: id, Source: "fixture", Definition: body})
		draft.Targets = append(draft.Targets, connectioncatalog.Target{Source: "fixture", Base: id, Graph: connectiongraph.Target{ID: id, Kind: connectiongraph.Node, Transit: transit, TCP: caps.TCP, UDP: caps.UDP, OuterUDP: caps.OuterUDP, OuterTCP: caps.OuterTCP, OuterPort: caps.OuterPort, DenyUDP443: caps.DenyUDP443, Requirements: caps.Requirements}})
	}
	transit := ""
	if parent != nil {
		add("parent", "", parent)
		transit = "parent"
	}
	add("root", transit, root)
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(t.Context(), draft)
	if err != nil {
		t.Fatal("fixture graph staging", err)
	}
	snapshot, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	e, err := snapshot.Evaluate(1, nil, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := snapshot.Resolve(t.Context(), e, "root", "tcp", 443)
	if err != nil {
		t.Fatal("fixture resolution", err)
	}
	body, err := CompileResolvedPath(t.Context(), p)
	if err != nil {
		t.Fatal("fixture path compilation", err)
	}
	return body
}
