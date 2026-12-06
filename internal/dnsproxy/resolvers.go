package dnsproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Each query pins its upstream endpoints before it reads the cache or joins an
// in-flight exchange. Per-side revisions also cover A -> B -> A changes.
type resolverSet struct {
	proxyURL, directURL        string
	proxyRevision, wanRevision string
	direct                     *http.Client
	directAddress              string
	directTCP                  *dnsTransportPreference
}

func (s *server) resolvers() resolverSet {
	if active := s.activeResolvers.Load(); active != nil {
		return *active
	}
	return resolverSet{proxyURL: s.config.ProxyURL, directURL: s.config.DirectURL,
		direct: s.direct, directAddress: s.directAddress, directTCP: &s.directTCPPreferred}
}

func newDirectResolver(endpoint Endpoint, ip string) (*http.Client, string) {
	transport := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConns: 8,
		MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second}
	var address string
	if ip != "" {
		_, port, _ := net.SplitHostPort(endpoint.Address)
		address = net.JoinHostPort(ip, port)
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
	}
	return newDoHClient(transport), address
}

// PrepareResolvers validates the next pair without changing the listener. The
// caller commits it after the routing configuration is durably acknowledged.
func (p *Prepared) PrepareResolvers(ctx context.Context, proxyURL, directURL string) (func() error, error) {
	if p == nil || p.server == nil || !p.started.Load() {
		return nil, errors.New("DNS listener is unavailable")
	}
	s := p.server
	if _, err := ParseEndpoint(proxyURL, false); err != nil {
		return nil, err
	}
	endpoint, err := ParseEndpoint(directURL, true)
	if err != nil {
		return nil, err
	}
	previous := s.activeResolvers.Load()
	next := s.resolvers()
	revision := strconv.FormatUint(s.resolverRevision.Add(1), 10) + ":"
	if next.proxyURL != proxyURL {
		next.proxyURL, next.proxyRevision = proxyURL, revision
	}
	var bootstrap DirectBootstrap
	if next.directURL != directURL {
		if endpoint.Protocol == "wan" && s.wanDNS == nil {
			return nil, errors.New("ISP DNS discovery is unavailable")
		}
		// A direct resolver must be reachable without the proxy. Pin the
		// address for custom DoH/DoT to avoid a recursive bootstrap lookup.
		bootstrap, err = PreflightDirect(ctx, directURL)
		if err != nil {
			return nil, err
		}
		next.directURL, next.wanRevision = directURL, revision
		next.direct, next.directAddress = newDirectResolver(endpoint, bootstrap.IP)
		next.directTCP = new(dnsTransportPreference)
		if bootstrap.transportKnown {
			next.directTCP.remember(bootstrap.tcpPreferred, bootstrap.transportRTT)
		}
	}
	return func() error {
		s.matcherMu.Lock()
		defer s.matcherMu.Unlock()
		current := s.activeResolvers.Load()
		if current == &next {
			return nil // repeated confirmation after an uncertain publication
		}
		if current != previous {
			return errors.New("DNS resolver configuration changed during apply")
		}
		if err := s.publishGeneration(s.generationPolicies, next); err != nil {
			return err
		}
		if bootstrap.wan != nil {
			s.wanDNS.current.Store(bootstrap.wan)
		}
		oldDirect := s.resolvers().direct
		s.activeResolvers.Store(&next)
		if oldDirect != nil && oldDirect != next.direct {
			oldDirect.CloseIdleConnections()
		}
		return nil
	}, nil
}
