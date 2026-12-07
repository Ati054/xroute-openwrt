package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// BootstrapDirect pins an independently resolved direct DNS endpoint before
// dnsmasq is pointed at this process. This prevents a recursive DoH lookup.
// It also proves the chosen WAN resolver can answer without Xray.
type DirectBootstrap struct {
	IP             string
	upstream       string
	wan            *wanDNSSnapshot
	tcpPreferred   bool
	transportKnown bool
	transportRTT   time.Duration
}

func directProbeQuery() []byte {
	return []byte{0x72, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
}

func BootstrapDirect(ctx context.Context, raw string) (string, error) {
	prepared, err := PreflightDirect(ctx, raw)
	return prepared.IP, err
}

// Preserve the tested resolver and transport through DNS ownership changes.
// Otherwise the first real requests would repeat a failed UDP preflight.
func PreflightDirect(ctx context.Context, raw string) (DirectBootstrap, error) {
	if raw == WANResolverURL {
		state := &wanDNSState{lookup: discoverWANDNS}
		if err := state.refresh(ctx); err != nil {
			return DirectBootstrap{}, err
		}
		response, err := exchangeWANDNS(ctx, state.current.Load(), directProbeQuery())
		if err != nil {
			return DirectBootstrap{}, err
		}
		if len(response) < 12 || response[3]&15 != 0 {
			return DirectBootstrap{}, errors.New("WAN DNS preflight returned no valid answer")
		}
		return DirectBootstrap{upstream: raw, wan: state.current.Load()}, nil
	}
	var preferred dnsTransportPreference
	ip, err := bootstrapDirectEndpoint(ctx, raw, &preferred)
	return DirectBootstrap{IP: ip, upstream: raw, tcpPreferred: preferred.Load(), transportKnown: preferred.Known(), transportRTT: preferred.latency()}, err
}

func bootstrapDirectEndpoint(ctx context.Context, raw string, tcpPreferred *dnsTransportPreference) (string, error) {
	endpoint, err := ParseEndpoint(raw, true)
	if err != nil {
		return "", err
	}
	address, port, err := net.SplitHostPort(endpoint.Address)
	if err != nil {
		return "", err
	}
	// /etc/resolv.conf can point straight at the ISP. Use the existing router
	// DNS before handoff, even when the new resolver only has an AAAA record.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:53")
	}}
	return probeDirectHost(ctx, resolver, address, func(attempt context.Context, ip netip.Addr) error {
		pinned := endpoint
		pinned.Address = net.JoinHostPort(ip.String(), port)
		var preference dnsTransportPreference
		err := probeDirectEndpoint(attempt, pinned, &preference)
		// Only automatic plain DNS (a numeric endpoint) records a transport.
		if err == nil && tcpPreferred != nil && preference.Known() {
			tcpPreferred.remember(preference.Load(), preference.latency())
		}
		return err
	})
}

func probeDirectHost(ctx context.Context, resolver *net.Resolver, host string, probe func(context.Context, netip.Addr) error) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return probeDirectAddresses(ctx, []netip.Addr{ip}, probe)
	}
	ctx, stop := context.WithCancel(ctx)
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var workers sync.WaitGroup
	defer func() { stop(); cancel(); workers.Wait() }()
	type result struct {
		ip  string
		err error
	}
	results := make(chan result, 2)
	var first sync.Once
	var deadline time.Time
	firstFailed := make(chan struct{})
	for _, family := range []string{"ip4", "ip6"} {
		workers.Go(func() {
			addresses, err := resolver.LookupNetIP(lookupCtx, family, host)
			if err != nil || len(addresses) == 0 {
				if err == nil {
					err = errors.New("no IP address")
				}
				results <- result{err: fmt.Errorf("resolve direct DNS endpoint %s through router DNS (%s): %w", host, family, err)}
				return
			}
			lead := false
			first.Do(func() { lead = true; deadline = time.Now().Add(6 * time.Second) })
			attempt, end := context.WithDeadline(ctx, deadline)
			defer end()
			if !lead {
				// Start promptly if the first family failed. A working endpoint
				// ordinarily completes before we need the other connection.
				timer := time.NewTimer(wanTransportSecondFamilyWait)
				defer timer.Stop()
				select {
				case <-firstFailed:
				case <-timer.C:
				case <-attempt.Done():
					results <- result{err: attempt.Err()}
					return
				}
			}
			ip, err := probeDirectAddresses(attempt, addresses, probe)
			if lead && err != nil {
				close(firstFailed)
			}
			results <- result{ip, err}
		})
	}
	var failures []error
	for range 2 {
		got := <-results
		if got.err == nil {
			return got.ip, nil
		}
		failures = append(failures, got.err)
	}
	return "", errors.Join(failures...)
}

// Keep one total probe budget. A stalled address must leave time for the
// other A/AAAA records; a successful first address needs no further probes.
func probeDirectAddresses(ctx context.Context, addresses []netip.Addr, probe func(context.Context, netip.Addr) error) (string, error) {
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	deadline, _ := ctx.Deadline()
	var lastErr error
	for index, address := range addresses {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		address = address.Unmap()
		attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-index))
		lastErr = probe(attempt, address)
		cancel()
		if lastErr == nil {
			return address.String(), nil
		}
	}
	return "", fmt.Errorf("direct DNS WAN preflight: %w", lastErr)
}

func probeDirectEndpoint(ctx context.Context, endpoint Endpoint, tcpPreferred *dnsTransportPreference) error {
	query := directProbeQuery()
	var response []byte
	var err error
	if endpoint.Protocol == "doh" {
		transport := &http.Transport{ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, endpoint.Address)
			}}
		defer transport.CloseIdleConnections()
		response, err = exchangeDoH(ctx, &http.Client{Transport: transport}, endpoint.URL, query)
	} else if endpoint.Protocol == "dns" {
		response, err = exchangeAutomaticDNS(ctx, endpoint, query, tcpPreferred)
	} else {
		response, err = exchangeWire(ctx, endpoint, query, true, 0)
	}
	if err != nil {
		return err
	}
	if !matchingQuestion(query, response) || response[3]&0x0f != 0 {
		return errors.New("resolver returned no valid answer")
	}
	return nil
}
