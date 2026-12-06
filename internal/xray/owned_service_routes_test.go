package xray

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
)

func TestDetectedBitTorrentUsesTheSelectedConnection(t *testing.T) {
	proxy, wan := ownedTunnelOrigin(t, "VPN"), ownedTunnelOrigin(t, "WAN")
	base := DefaultBaseConfig()
	base.ProbeBudget, base.DefaultPolicy = 1, "main"
	base.Policies = []BasePolicy{
		{ID: "device", SourceCIDRs: []string{"127.0.0.2/32"}, Rules: []RouteRule{
			{ID: "torrent-wan", Action: "direct", Protocols: []string{"bittorrent"}},
		}},
		{ID: "main", UnmatchedWAN: true, Rules: []RouteRule{
			{ID: "torrent-vpn", Action: "proxy", PoolID: "chosen-vpn", Protocols: []string{"bittorrent"}},
		}},
		{ID: "chosen-vpn", EgressPool: true},
	}
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	for _, value := range config["inbounds"].([]any) {
		inbound := value.(map[string]any)
		if inbound["tag"] == "resproxy-transparent" {
			// Keep the production sniffing configuration. Inject the original
			// destination without requiring host TPROXY or firewall changes.
			inbound["settings"] = map[string]any{"address": "203.0.113.1", "port": 6881, "network": "tcp"}
			delete(inbound, "streamSettings")
		}
	}
	for _, value := range config["outbounds"].([]any) {
		outbound := value.(map[string]any)
		if outbound["tag"] == "direct-wan" {
			outbound["settings"] = ownedTunnelRedirect(wan)["settings"]
		}
	}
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
	paths, err := NewOwnedRuntime(life, engine.APIClient, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	definition, err := json.Marshal(ownedTunnelRedirect(proxy))
	if err != nil {
		t.Fatal(err)
	}
	selection, err := paths.BeginPolicySelection(t.Context(), "resproxy-chosen-vpn", "", "vpn", definition, false)
	if err != nil {
		if selection != nil {
			_ = selection.Rollback(t.Context())
		}
		t.Fatal(err)
	}
	if err := selection.Commit(); err != nil {
		t.Fatal(err)
	}
	torrent := append([]byte("\x13BitTorrent protocol"), bytes.Repeat([]byte{0}, 48)...)
	torrent = append(torrent, '\n')
	for _, check := range []struct {
		from, want string
		payload    []byte
	}{
		{"127.0.0.1", "VPN", torrent},
		{"127.0.0.2", "WAN", torrent},
		{"127.0.0.1", "WAN", []byte("ordinary traffic\n")},
	} {
		dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(check.from)}}
		conn, err := dialer.DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", base.TransparentPort))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		_, err = conn.Write(check.payload)
		if err == nil {
			var reply string
			reply, err = bufio.NewReader(conn).ReadString('\n')
			if err == nil && reply != check.want+":"+string(check.payload) {
				err = fmt.Errorf("unexpected exit marker %q", strings.SplitN(reply, ":", 2)[0])
			}
		}
		_ = conn.Close()
		if err != nil {
			t.Fatalf("source %s should use %s: %v", check.from, check.want, err)
		}
	}
}

// These are generated OpenWrt service rules, not the inherited/unrendered
// svc-* health contract: direct traffic stays static, strict traffic follows
// the primary and opted-in fallback follows its owned auxiliary.
func TestOwnedServiceRulesKeepWANStrictAndPlannedStreamsSeparate(t *testing.T) {
	a, b, wan := ownedTunnelOrigin(t, "A"), ownedTunnelOrigin(t, "B"), ownedTunnelOrigin(t, "WAN")
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	rules := func(outage string) []RouteRule {
		return []RouteRule{
			{ID: "bank", Action: "direct", CIDRs: []string{"203.0.113.0/24"}, ServicePacks: []string{"fixture-bank"}, ServiceDomains: []string{"full:bank.fixture"}},
			{ID: "service", Action: "proxy", ProxyOutageAction: outage, CIDRs: []string{"198.18.0.0/24"}, ServicePacks: []string{"fixture-service"}, ServiceDomains: []string{"full:service.fixture"}},
			{ID: "legacy", Action: "proxy", OutageAction: "wan", Domains: []string{"full:fallback.fixture"}},
			{ID: "independent", Action: "proxy", PoolID: "pool-extra", Domains: []string{"full:pool.fixture"}, CIDRs: []string{"198.19.0.0/24"}},
			{ID: "pool-fallback", Action: "proxy", PoolID: "pool-extra", OutageAction: "wan", Domains: []string{"full:pool-fallback.fixture"}},
			{ID: "pool-list-block", Action: "proxy", PoolID: "pool-extra", FallbackToList: true, Domains: []string{"full:pool-list-block.fixture"}},
			{ID: "pool-list-wan", Action: "proxy", PoolID: "pool-extra", FallbackToList: true, OutageAction: "wan", Domains: []string{"full:pool-list-wan.fixture"}},
		}
	}
	base.Policies = []BasePolicy{{ID: "strict", Rules: rules("block")}, {ID: "ordinary", SourceCIDRs: []string{"127.0.0.2/32"}, Rules: rules("wan")},
		{ID: "pool-extra", EgressPool: true, PoolWAN: true}}
	base.DefaultPolicy = "strict"
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	config["policy"] = map[string]any{"levels": map[string]any{"0": map[string]any{"connIdle": 3, "uplinkOnly": 1, "downlinkOnly": 1}}}
	// Inject source + original domain through the rendered transparent tag.
	// Kernel TPROXY capture itself remains part of VM qualification.
	for _, value := range config["inbounds"].([]any) {
		in := value.(map[string]any)
		if in["tag"] == "resproxy-transparent" {
			in["protocol"] = "http"
			in["settings"] = map[string]any{"allowTransparent": false}
			delete(in, "streamSettings")
			delete(in, "sniffing")
		}
	}
	for _, value := range config["outbounds"].([]any) {
		out := value.(map[string]any)
		if out["tag"] == "direct-wan" {
			out["settings"] = ownedTunnelRedirect(wan)["settings"]
		}
	}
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
	paths, err := NewOwnedRuntime(life, engine.APIClient, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	selectNode := func(policy, node, destination string, outage bool) {
		t.Helper()
		var definition json.RawMessage
		if destination != "" {
			definition, err = json.Marshal(ownedTunnelRedirect(destination))
			if err != nil {
				t.Fatal(err)
			}
		}
		tx, err := paths.BeginPolicySelection(t.Context(), "resproxy-"+policy, WANFallbackTag(policy), node, definition, outage)
		if err != nil {
			if tx != nil {
				tx.Rollback(t.Context())
			}
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	dial := func(source, domain string) (net.Conn, *bufio.Reader, error) {
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		conn, err := d.DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", base.TransparentPort))
		if err != nil {
			return nil, nil, err
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fail := func(err error) (net.Conn, *bufio.Reader, error) { conn.Close(); return nil, nil, err }
		if _, err = fmt.Fprintf(conn, "CONNECT %s:7 HTTP/1.1\r\nHost: %s:7\r\n\r\n", domain, domain); err != nil {
			return fail(err)
		}
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			return fail(fmt.Errorf("fixture CONNECT: %v", err))
		}
		for {
			line, err = reader.ReadString('\n')
			if err != nil {
				return fail(err)
			}
			if line == "\r\n" {
				break
			}
		}
		return conn, reader, nil
	}
	check := func(source, domain, expected string) {
		t.Helper()
		conn, reader, err := dial(source, domain)
		if err != nil {
			if expected == "" {
				return
			}
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "service-payload\n"); err != nil {
			if expected == "" {
				return
			}
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if expected == "" {
			if err == nil || len(line) != 0 {
				t.Fatal("blocked service reached an exit", line, err)
			}
			return
		}
		if err != nil || line != expected+":service-payload\n" {
			t.Fatal("service used wrong exit", source, domain, line, err)
		}
	}
	selectNode("strict", "A", a, false)
	selectNode("ordinary", "A", a, false)
	selectNode("pool-extra", "B", b, false)
	check("127.0.0.1", "service.fixture", "A")
	check("127.0.0.2", "service.fixture", "A")
	check("127.0.0.1", "pool.fixture", "B")
	check("127.0.0.2", "198.19.0.1", "B")
	check("127.0.0.1", "pool-fallback.fixture", "B")
	check("127.0.0.1", "pool-list-block.fixture", "B")
	check("127.0.0.1", "pool-list-wan.fixture", "B")
	selectNode("pool-extra", "block", "", true)
	check("127.0.0.1", "pool.fixture", "")
	check("127.0.0.2", "pool.fixture", "")
	check("127.0.0.1", "pool-fallback.fixture", "WAN")
	check("127.0.0.1", "pool-list-block.fixture", "A")
	check("127.0.0.1", "pool-list-wan.fixture", "A")
	selectNode("strict", "block", "", true)
	check("127.0.0.1", "pool-list-block.fixture", "")
	check("127.0.0.1", "pool-list-wan.fixture", "WAN")
	check("127.0.0.2", "pool-list-wan.fixture", "A")
	selectNode("strict", "A", a, false)
	check("127.0.0.1", "service.fixture", "A")
	selectNode("pool-extra", "B", b, false)
	check("127.0.0.1", "pool-list-wan.fixture", "B")
	old, reader, err := dial("127.0.0.1", "service.fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	ownedTunnelExchange(t, old, reader, "A")
	selectNode("strict", "B", b, false)
	selectNode("ordinary", "B", b, false)
	ownedTunnelExchange(t, old, reader, "A")
	check("127.0.0.1", "service.fixture", "B")
	check("127.0.0.2", "service.fixture", "B")
	check("127.0.0.1", "bank.fixture", "WAN")
	check("127.0.0.2", "bank.fixture", "WAN")
	check("127.0.0.1", "198.18.0.1", "B")
	check("127.0.0.2", "198.18.0.1", "B")
	selectNode("strict", "block", "", true)
	selectNode("ordinary", "block", "", true)
	check("127.0.0.1", "service.fixture", "")
	check("127.0.0.2", "service.fixture", "WAN")
	check("127.0.0.1", "198.18.0.1", "")
	check("127.0.0.2", "198.18.0.1", "WAN")
	check("127.0.0.1", "203.0.113.1", "WAN")
	check("127.0.0.2", "203.0.113.1", "WAN")
	check("127.0.0.1", "bank.fixture", "WAN")
	check("127.0.0.2", "bank.fixture", "WAN")
	check("127.0.0.1", "fallback.fixture", "WAN")
	selectNode("strict", "B", b, false)
	selectNode("ordinary", "B", b, false)
	check("127.0.0.1", "service.fixture", "B")
	check("127.0.0.2", "service.fixture", "B")
}

func TestServiceMediaOnlyAddsRawUDPMatches(t *testing.T) {
	for _, network := range []string{"", "tcp", "udp", "tcp,udp"} {
		t.Run(network, func(t *testing.T) {
			base := DefaultBaseConfig()
			base.Policies[0].Rules = []RouteRule{
				{ID: "voice", Action: "direct", Network: network, Ports: "50000-65535",
					ServicePacks: []string{"discord"}, ServiceDomains: []string{"domain:discord.com"},
					ServiceUDPCIDRs: []string{"66.22.192.0/18"}},
			}
			body, err := RenderBase(base)
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Routing struct {
					Rules []struct {
						Network    string
						Port       string
						IP, Domain []string
					}
				}
			}
			if err := json.Unmarshal(body, &config); err != nil {
				t.Fatal(err)
			}
			var domainMatch, mediaMatch bool
			for _, rule := range config.Routing.Rules {
				if slices.Contains(rule.Domain, "domain:discord.com") {
					domainMatch = true
					if rule.Network != network {
						t.Fatalf("UDP media changed the domain match: %+v", rule)
					}
				}
				if slices.Contains(rule.IP, "66.22.192.0/18") {
					mediaMatch = true
					if rule.Network != "udp" || rule.Port != "50000-65535" {
						t.Fatalf("media escaped the UDP or destination port scope: %+v", rule)
					}
				}
			}
			if !domainMatch || mediaMatch != (network != "tcp") {
				t.Fatalf("wrong domain/media matches: %t/%t", domainMatch, mediaMatch)
			}
		})
	}
}

func TestMetaWhatsAppMediaRoutesThroughVLESSByEndpointAndPort(t *testing.T) {
	proxy, wan := ownedTunnelOrigin(t, "VLESS"), ownedTunnelOrigin(t, "WAN")
	definition := compiledTunnelFixture(t, ownedTunnelDefinition(t, "vless", proxy), nil)
	tcpOnly := compiledTunnelFixture(t, ownedTunnelDefinition(t, "vless-no-udp", proxy), nil)
	matches, err := rulesets.ServicePortMatches([]string{"meta"})
	if err != nil {
		t.Fatal(err)
	}
	discord, err := rulesets.ServicePortMatches([]string{"discord"})
	if err != nil {
		t.Fatal(err)
	}
	marketplaces, err := rulesets.Expressions([]string{"cn-marketplaces"}, rulesets.Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	base.Policies[0].UnmatchedWAN = true
	base.Policies[0].Rules = []RouteRule{
		{ID: "meta", Action: "proxy", ServicePacks: []string{"meta"},
			ServiceDomains: []string{"domain:whatsapp.com", "domain:whatsapp.net"}, ServicePortMatches: matches},
		{ID: "discord", Action: "proxy", ServicePacks: []string{"discord"}, ServicePortMatches: discord},
		{ID: "marketplaces", Action: "proxy", ServicePacks: []string{"cn-marketplaces"}, ServiceDomains: marketplaces},
	}
	release := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	for _, entry := range config["inbounds"].([]any) {
		inbound := entry.(map[string]any)
		if inbound["tag"] == "resproxy-transparent" {
			inbound["protocol"] = "http"
			inbound["settings"] = map[string]any{"allowTransparent": false}
			delete(inbound, "streamSettings")
			delete(inbound, "sniffing")
		}
	}
	for _, entry := range config["outbounds"].([]any) {
		outbound := entry.(map[string]any)
		if outbound["tag"] == "direct-wan" {
			outbound["settings"] = ownedTunnelRedirect(wan)["settings"]
		}
	}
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
	runtime, err := NewOwnedRuntime(t.Context(), engine.APIClient, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	selectPeer := func(id string, path json.RawMessage) {
		t.Helper()
		change, err := runtime.BeginSelection(t.Context(), "resproxy-main", id, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := change.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	selectPeer("vless", definition)
	checkTCP := func(destination, want string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", base.TransparentPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", destination, destination); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT for %s: %q %v", destination, line, err)
		}
		for line != "\r\n" {
			line, err = reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
		}
		ownedTunnelExchange(t, conn, reader, want)
	}
	checkTCP("157.240.224.61:5222", "VLESS")
	checkTCP("31.13.84.49:5222", "VLESS")
	checkTCP("157.240.241.60:5222", "VLESS")
	checkTCP("[2a03:2880:f265:c6:face:b00c:0:7260]:443", "VLESS")
	checkTCP("157.240.224.61:5223", "WAN")
	checkTCP("157.240.224.62:5222", "VLESS")
	checkTCP("157.240.128.62:5222", "WAN")
	checkTCP("31.13.84.49:8080", "WAN")
	checkTCP("138.128.136.10:50000", "WAN")
	checkTCP("ae01.alicdn.com:443", "VLESS")
	checkTCP("cbu01.alicdn.com:443", "VLESS")
	checkTCP("alicdn.com.example.net:443", "WAN")
	for _, tc := range []struct {
		host string
		port uint16
		want string
	}{
		{"31.13.78.51", 3478, "VLESS"},
		{"31.13.72.52", 443, "VLESS"},
		{"157.240.241.60", 34784, "VLESS"},
		{"2a03:2880:f212:1d1:face:b00c:0:167", 49152, "VLESS"},
		{"31.13.72.52", 34779, "WAN"},
		{"31.13.84.49", 3478, "VLESS"},
		{"57.144.110.1", 3478, "VLESS"},
		{"57.144.110.1", 443, "VLESS"},
		{"185.60.216.53", 3478, "VLESS"},
		{"2a03:2880:f212:1d1:face:b00c:0:168", 443, "VLESS"},
		{"162.159.207.1", 3478, "WAN"},
		{"74.125.250.129", 3478, "WAN"},
		{"138.128.136.10", 50000, "VLESS"},
		{"138.128.136.10", 443, "WAN"},
		{"138.128.144.10", 50000, "WAN"},
		{"192.0.2.1", 3478, "WAN"},
	} {
		_, packet := ownedTunnelUDP(t, base.SocksPort)
		addr := netip.MustParseAddr(tc.host)
		addressType := byte(4)
		if addr.Is4() {
			addressType = 1
		}
		frame := append([]byte{0, 0, 0, addressType}, addr.AsSlice()...)
		frame = binary.BigEndian.AppendUint16(frame, tc.port)
		if _, err := packet.Write(append(frame, "call-fixture"...)); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 128)
		n, err := packet.Read(reply)
		if err != nil || !bytes.HasSuffix(reply[:n], []byte(tc.want+":call-fixture")) {
			t.Fatalf("UDP %s:%d did not go through %s: %x (%v)", tc.host, tc.port, tc.want, reply[:n], err)
		}
	}
	selectPeer("vless-no-udp", tcpOnly)
	checkTCP("157.240.224.61:5222", "VLESS")
	_, packet := ownedTunnelUDP(t, base.SocksPort)
	_ = packet.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	// The peer silently drops this datagram. The WAN origin would reply with
	// its marker if the matching rule fell through to the default route.
	if _, err := packet.Write(append([]byte{0, 0, 0, 1, 31, 13, 72, 52, 13, 150}, "call-fixture"...)); err != nil {
		t.Fatal(err)
	}
	if _, err := packet.Read(make([]byte, 128)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected timeout without WAN fallback through the TCP-only peer: %v", err)
	}
}

func TestRestrictedPortOnlyServiceDoesNotBecomeCatchAll(t *testing.T) {
	match := rulesets.PortMatch{Network: "udp", Ports: "3478", CIDRs: []string{"192.0.2.0/24"}}
	for _, rule := range []RouteRule{
		{ID: "wrong-network", Action: "direct", Network: "tcp", ServicePortMatches: []rulesets.PortMatch{match}},
		{ID: "wrong-port", Action: "direct", Ports: "443", ServicePortMatches: []rulesets.PortMatch{match}},
	} {
		t.Run(rule.ID, func(t *testing.T) {
			policy := BasePolicy{ID: "main", Rules: []RouteRule{rule}}
			if rules := appendPolicyExceptions(nil, policy, []string{"resproxy-transparent"}, nil); len(rules) != 0 {
				t.Fatalf("non-intersecting service rule must match nothing: %v", rules)
			}
		})
	}
}

func TestWhatsAppMediaKeepsUserPortAndNetworkRestrictions(t *testing.T) {
	matches, err := rulesets.ServicePortMatches([]string{"whatsapp"})
	if err != nil {
		t.Fatal(err)
	}
	base := DefaultBaseConfig()
	base.Policies[0].Rules = []RouteRule{{ID: "whatsapp", Action: "proxy", Network: "udp", Ports: "444,3477-3479,34779-34781",
		ServicePacks: []string{"whatsapp"}, ServicePortMatches: matches}}
	base.GraphRoutes = []GraphRouteKey{{Policy: "main", Rule: "whatsapp"}}
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Routing struct {
			Rules []struct {
				Network, Port, BalancerTag string
				IP                         []string
			}
		}
	}
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	var ports []string
	for _, rule := range config.Routing.Rules {
		if !strings.Contains(rule.BalancerTag, ":rule:whatsapp:") {
			continue
		}
		if rule.Network != "udp" || !strings.HasSuffix(rule.BalancerTag, ":udp") || len(rule.IP) == 0 {
			t.Fatalf("catalog route lost its network, selector or address scope: %+v", rule)
		}
		ports = append(ports, rule.Port)
	}
	if !slices.Equal(ports, []string{"3478", "3478,34780-34781"}) {
		t.Fatalf("unexpected allowed ports: %v", ports)
	}
}
