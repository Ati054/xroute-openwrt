package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"strconv"
)

type dnsSocketPair struct {
	udp net.PacketConn
	tcp net.Listener
}

func bindDNSPort(ctx context.Context, port int) (dnsSocketPair, error) {
	address := net.JoinHostPort("", strconv.Itoa(port))
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		return dnsSocketPair{}, err
	}
	if err := enableDNSPacketInfo(udp); err != nil {
		_ = udp.Close()
		return dnsSocketPair{}, fmt.Errorf("DNS UDP destination metadata: %w", err)
	}
	listen := dnsListenConfig()
	tcp, err := listen.Listen(ctx, "tcp", address)
	if err != nil {
		_ = udp.Close()
		return dnsSocketPair{}, err
	}
	return dnsSocketPair{udp: udp, tcp: tcp}, nil
}

func (pair dnsSocketPair) close() {
	_ = pair.udp.Close()
	_ = pair.tcp.Close()
}

func (s *server) serveDNSPair(ctx context.Context, pair dnsSocketPair) {
	s.workers.Add(2)
	go func() { defer s.workers.Done(); s.serveUDP(ctx, pair.udp) }()
	go func() { defer s.workers.Done(); s.serveTCP(ctx, pair.tcp) }()
}

type dnsProfileTopology struct {
	proxyPorts map[string]int
	scopes     map[int]string
	clients    map[string]*http.Client
}

func (s *server) currentProfileTopology() dnsProfileTopology {
	if current := s.profileTopology.Load(); current != nil {
		return *current
	}
	return dnsProfileTopology{s.config.PolicyProxyPorts, s.config.ProfilePorts, s.policyProxies}
}

func (s *server) proxyPolicyPort(policy string) int {
	return (Config{PolicyProxyPorts: s.currentProfileTopology().proxyPorts}).proxyPolicyPort(policy)
}

func (t *dnsProfileTopology) withProfiles(proxyPorts map[string]int, scopes map[int]string) (*dnsProfileTopology, []*http.Client, error) {
	for id, port := range proxyPorts {
		if port < 1024 || port > 65535 || t.proxyPorts[id] != 0 && t.proxyPorts[id] != port {
			return nil, nil, errors.New("live DNS update would change an existing device profile proxy port")
		}
	}
	for port, id := range scopes {
		if port < 1024 || port > 65535 || t.scopes[port] != "" && t.scopes[port] != id {
			return nil, nil, errors.New("live DNS update would change an existing device profile DNS listener")
		}
	}
	next := &dnsProfileTopology{make(map[string]int), make(map[int]string), make(map[string]*http.Client)}
	maps.Copy(next.proxyPorts, t.proxyPorts)
	maps.Copy(next.scopes, t.scopes)
	maps.Copy(next.clients, t.clients)
	maps.Copy(next.proxyPorts, proxyPorts)
	maps.Copy(next.scopes, scopes)
	var added []*http.Client
	for id, port := range proxyPorts {
		if _, exists := next.clients[id]; !exists {
			client := newDoHClient(proxyHTTPTransport(port))
			added = append(added, client)
			next.clients[id] = client
		}
	}
	return next, added, nil
}

// StageProfileTopology binds only new sockets. It is called by the same
// transaction that publishes the route and can restore the old topology.
func (prepared *Prepared) StageProfileTopology(ctx context.Context, proxyPorts map[string]int, scopes map[int]string) (func(), error) {
	if prepared == nil || prepared.stageProfiles == nil {
		return nil, errors.New("managed DNS is not ready for a device profile")
	}
	return prepared.stageProfiles(ctx, proxyPorts, scopes)
}

// RetireProfileTopology cancels the retired listeners and their TCP sessions
// after the new policy set has been durably published.
func (prepared *Prepared) RetireProfileTopology(proxyPorts map[string]int, scopes map[int]string) {
	prepared.retireProfiles(proxyPorts, scopes)
}
