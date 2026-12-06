package dnsproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/capture"
)

const WANResolverURL = "wan://auto"

var errWANDNSUnavailable = errors.New("WAN connection has no usable DNS server")
var errWANDNSPending = errors.New("active WAN has not supplied a usable DNS server")

type wanDNSUnavailableReason uint8

type wanRouteFamilies uint8

const (
	wanRouteIPv4 wanRouteFamilies = 1 << iota
	wanRouteIPv6
)

const (
	wanDNSStatusUnavailable wanDNSUnavailableReason = iota
	wanDNSNoUplink
	wanDNSAwaitingServers
	wanDNSUnavailableReasonCount
)

type wanDNSSnapshot struct {
	servers      []Endpoint
	key          string
	unavailable  wanDNSUnavailableReason
	preferred    atomic.Uint32
	tcpPreferred []dnsTransportPreference
}

type wanDNSState struct {
	lookup  func(context.Context) ([]Endpoint, error)
	current atomic.Pointer[wanDNSSnapshot]
}

// Only netifd's active physical uplinks with a default route supply ISP DNS.
// Router-local DNS, VPN interfaces and /etc/resolv.conf are never fallback
// sources: they may already lead back to this listener or a different route.
func parseWANDNS(body []byte, local map[netip.Addr]bool, vpnKinds map[string]string) ([]Endpoint, error) {
	return parseWANDNSWithFallback(body, local, vpnKinds, Endpoint{})
}

func parseWANDNSWithFallback(body []byte, local map[netip.Addr]bool, vpnKinds map[string]string, fallback Endpoint) ([]Endpoint, error) {
	return parseWANUplinks(body, local, vpnKinds, fallback, nil)
}

func parseWANUplinks(body []byte, local map[netip.Addr]bool, vpnKinds map[string]string, fallback Endpoint, families *wanRouteFamilies) ([]Endpoint, error) {
	type route struct {
		Target  string `json:"target"`
		Mask    int    `json:"mask"`
		Table   int    `json:"table"`
		Metric  int    `json:"metric"`
		Nexthop string `json:"nexthop"`
		Source  string `json:"source"`
	}
	type address struct {
		Address string `json:"address"`
		Mask    int    `json:"mask"`
	}
	type iface struct {
		Up       bool      `json:"up"`
		Name     string    `json:"interface"`
		Proto    string    `json:"proto"`
		Device   string    `json:"l3_device"`
		DNS      []string  `json:"dns-server"`
		Routes   []route   `json:"route"`
		IPv4     []address `json:"ipv4-address"`
		IPv6     []address `json:"ipv6-address"`
		Inactive struct {
			DNS []string `json:"dns-server"`
		} `json:"inactive"`
	}
	var dump struct {
		Interfaces []iface `json:"interface"`
	}
	if len(body) > 256*1024 || json.Unmarshal(body, &dump) != nil || dump.Interfaces == nil {
		return nil, errors.New("invalid WAN network status")
	}
	type candidate struct {
		info   iface
		metric int
	}
	var available wanRouteFamilies
	var candidates []candidate
	for _, item := range dump.Interfaces {
		if !item.Up || item.Device == "" || vpnKinds[item.Device] != "" {
			continue
		}
		switch item.Proto {
		case "dhcp", "dhcpv6", "static", "pppoe", "ppp", "qmi", "mbim", "ncm", "wwan", "3g", "modemmanager":
		default:
			continue
		}
		best := -1
		for _, r := range item.Routes {
			if r.Mask != 0 || r.Table != 0 && r.Table != 254 {
				continue
			}
			switch r.Target {
			case "0.0.0.0":
				available |= wanRouteIPv4
			case "::":
				available |= wanRouteIPv6
			default:
				continue
			}
			if best < 0 || r.Metric < best {
				best = r.Metric
			}
		}
		if best >= 0 {
			candidates = append(candidates, candidate{item, best})
		}
	}
	if families != nil {
		*families = available
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].metric < candidates[j].metric })
	seen := map[string]bool{}
	var result []Endpoint
	var alternatives []Endpoint
	fallbackIP, fallbackErr := netip.ParseAddr(fallback.ServerName)
	fallbackIP = fallbackIP.Unmap()
	wanUsable := func(ip netip.Addr) bool {
		return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !local[ip.WithZone("")]
	}
	for _, c := range candidates {
		// Keep lease timers out of the identity. The same resolver address on
		// another WAN, a new source address or gateway must invalidate cache.
		identityBody, _ := json.Marshal(struct {
			Name, Device string
			IPv4, IPv6   []address
			Routes       []route
		}{c.info.Name, c.info.Device, c.info.IPv4, c.info.IPv6, c.info.Routes})
		identity := string(identityBody)
		if fallbackErr == nil && wanUsable(fallbackIP) && !fallbackIP.IsLinkLocalUnicast() {
			defaultTarget := "0.0.0.0"
			if fallbackIP.Is6() {
				defaultTarget = "::"
			}
			if slices.ContainsFunc(c.info.Routes, func(r route) bool {
				return r.Target == defaultTarget && r.Mask == 0 && (r.Table == 0 || r.Table == 254)
			}) {
				candidate := fallback
				candidate.Interface, candidate.WANIdentity = c.info.Device, identity+"\x00"+fallback.URL
				alternatives = append(alternatives, candidate)
			}
		}
		// peerdns=0 excludes DHCP DNS from the router's system resolver but
		// netifd still exposes it under inactive.dns-server. This code runs
		// only for an explicit ISP-DNS selection. Preserve valid active DNS;
		// otherwise use the advertised peers without editing network UCI.
		addresses := c.info.DNS
		usable := func(text string) bool {
			ip, err := netip.ParseAddr(text)
			if err != nil {
				return false
			}
			ip = ip.Unmap()
			return wanUsable(ip)
		}
		if !slices.ContainsFunc(addresses, usable) {
			addresses = c.info.Inactive.DNS
		}
		for _, text := range addresses {
			ip, err := netip.ParseAddr(text)
			if err != nil {
				continue
			}
			ip = ip.Unmap()
			if !wanUsable(ip) {
				continue
			}
			if ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
				if c.info.Device == "" {
					continue
				}
				ip = ip.WithZone(c.info.Device)
			}
			key := ip.String() + "\x00" + identity
			if !seen[key] {
				seen[key] = true
				result = append(result, Endpoint{Protocol: "udp", Address: net.JoinHostPort(ip.String(), "53"), Interface: c.info.Device, WANIdentity: identity})
			}
		}
	}
	if len(result) == 0 {
		if len(alternatives) != 0 {
			return alternatives, nil
		}
		if len(candidates) != 0 {
			return nil, errWANDNSPending
		}
		return nil, errWANDNSUnavailable
	}
	return result, nil
}

type wanStatusOutput struct{ body []byte }

func (w *wanStatusOutput) Write(p []byte) (int, error) {
	if len(w.body)+len(p) > 256*1024 {
		return 0, errors.New("WAN network status exceeds size limit")
	}
	w.body = append(w.body, p...)
	return len(p), nil
}

func discoverWANDNS(ctx context.Context) ([]Endpoint, error) {
	return discoverWANUplinks(ctx, nil, nil)
}

func discoverWANUplinks(ctx context.Context, configuredDirect func(context.Context) string, families *wanRouteFamilies) ([]Endpoint, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/bin/ubus", "call", "network.interface", "dump")
	command.WaitDelay = 200 * time.Millisecond
	var output wanStatusOutput
	command.Stdout = &output
	command.Stderr = io.Discard
	if command.Run() != nil {
		return nil, errors.New("cannot read WAN network status")
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, errors.New("cannot read local interface addresses")
	}
	local := map[netip.Addr]bool{}
	for _, raw := range addresses {
		if prefix, err := netip.ParsePrefix(raw.String()); err == nil {
			local[prefix.Addr().Unmap().WithZone("")] = true
		}
	}
	vpnKinds := capture.DiscoverVPNKinds(ctx)
	if vpnKinds == nil {
		return nil, errors.New("cannot verify WAN interface types")
	}
	servers, err := parseWANUplinks(output.body, local, vpnKinds, Endpoint{}, families)
	if configuredDirect != nil && errors.Is(err, errWANDNSPending) {
		fallback, endpointErr := ParseEndpoint(configuredDirect(ctx), true)
		if endpointErr == nil {
			return parseWANUplinks(output.body, local, vpnKinds, fallback, families)
		}
	}
	return servers, err
}

func (w *wanDNSState) refresh(ctx context.Context) error {
	servers, err := w.lookup(ctx)
	pending := errors.Is(err, errWANDNSPending)
	if err != nil && !pending && !errors.Is(err, errWANDNSUnavailable) {
		if w.current.Load() == nil {
			w.current.CompareAndSwap(nil, &wanDNSSnapshot{key: "unavailable"})
		}
		return err
	}
	next := &wanDNSSnapshot{key: "unavailable", unavailable: wanDNSNoUplink}
	if pending {
		next.unavailable = wanDNSAwaitingServers
	}
	if err == nil {
		var identity strings.Builder
		for _, endpoint := range servers {
			host, _, splitErr := net.SplitHostPort(endpoint.Address)
			ip, parseErr := netip.ParseAddr(host)
			if splitErr != nil || parseErr != nil {
				continue
			}
			if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
				continue
			}
			if endpoint.Protocol == "" {
				endpoint.Protocol = "udp"
			}
			next.servers = append(next.servers, endpoint)
			identity.WriteString(endpoint.Address + "\x00" + endpoint.Interface + "\x00" + endpoint.WANIdentity)
			identity.WriteByte('\n')
		}
		if len(next.servers) > 0 {
			next.tcpPreferred = make([]dnsTransportPreference, len(next.servers))
			sum := sha256.Sum256([]byte(identity.String()))
			next.key = hex.EncodeToString(sum[:16])
		}
	}
	if previous := w.current.Load(); previous == nil || previous.key != next.key || previous.unavailable != next.unavailable {
		w.current.Store(next)
	}
	if pending {
		// The default route is active but its DNS can arrive after the
		// interface event. Clear stale servers now and continue discovery
		// even if netifd sends no second notification.
		return err
	}
	return nil
}

func (w *wanDNSState) watch(ctx context.Context, changes <-chan struct{}, retryStartup bool) {
	for {
		if !retryStartup {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-changes:
				if !ok {
					return
				}
			}
		}
		retryStartup = false
		// Retry discovery until status can be verified. A
		// confirmed missing WAN clears DNS immediately and ends recovery;
		// stable status never needs periodic polling.
		backoff := 2 * time.Second
		for ctx.Err() == nil {
			var refreshErr error
			for _, delay := range []time.Duration{0, 50 * time.Millisecond, 200 * time.Millisecond, 750 * time.Millisecond, 2 * time.Second} {
				if delay > 0 {
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
				if refreshErr = w.refresh(ctx); refreshErr == nil {
					break
				}
			}
			if refreshErr == nil || ctx.Err() != nil {
				break
			}
			// Keep the existing fail-closed behavior after the initial
			// grace period, but do not require another hotplug event to
			// recover from an unavailable status reader.
			if !errors.Is(refreshErr, errWANDNSPending) {
				w.current.Store(&wanDNSSnapshot{key: "unavailable"})
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case _, ok := <-changes:
				timer.Stop()
				if !ok {
					return
				}
			case <-timer.C:
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}
}

func exchangeWANDNS(ctx context.Context, snapshot *wanDNSSnapshot, query []byte) ([]byte, error) {
	if len(snapshot.servers) == 0 {
		return nil, errWANDNSUnavailable
	}
	return exchangeDNSUpstreams(ctx, snapshot.servers, &snapshot.preferred, snapshot.tcpPreferred, query)
}

func exchangeDNSUpstreams(ctx context.Context, servers []Endpoint, preferred *atomic.Uint32,
	tcpPreferred []dnsTransportPreference, query []byte,
) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var last error
	start := int(preferred.Load()) % len(servers)
	attempts := len(servers)
	if !repeatableDNSQuery(query) {
		attempts = 1
	}
	for index := range attempts {
		selected := (start + index) % len(servers)
		endpoint := servers[selected]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		attempt, cancelAttempt := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(attempts-index))
		var transport *dnsTransportPreference
		if selected < len(tcpPreferred) {
			transport = &tcpPreferred[selected]
		}
		body, err := exchangeWANEndpoint(attempt, endpoint, query, transport)
		cancelAttempt()
		if err == nil {
			preferred.Store(uint32(selected))
			return body, nil
		}
		last = err
	}
	return nil, last
}

func exchangeWANEndpoint(ctx context.Context, endpoint Endpoint, query []byte, preference *dnsTransportPreference) ([]byte, error) {
	switch endpoint.Protocol {
	case "", "udp", "dns":
		return exchangeAutomaticDNS(ctx, endpoint, query, preference)
	case "tcp", "dot":
		return exchangeWire(ctx, endpoint, query, true, 0)
	case "doh":
		dialer := &net.Dialer{Control: bindWANInterface(endpoint.Interface)}
		transport := &http.Transport{ForceAttemptHTTP2: true, DialContext: dialer.DialContext}
		defer transport.CloseIdleConnections()
		return exchangeDoH(ctx, newDoHClient(transport), endpoint.URL, query)
	default:
		return nil, errors.New("invalid WAN bootstrap DNS transport")
	}
}
