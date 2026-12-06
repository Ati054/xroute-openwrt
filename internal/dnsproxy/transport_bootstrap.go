package dnsproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const wanTransportSecondFamilyWait = 150 * time.Millisecond
const wanTransportDiagnosticName = "transport host"

// WANTransportResolver supplies DNS to direct cloud transport sockets. Each
// query uses the same verified netifd uplinks and bound wire exchange as
// wan://auto. It cannot use the router's resolver, the proxy or the LAN.
type WANTransportResolver struct {
	state      wanDNSState
	mu         sync.Mutex
	validUntil time.Time
	lastErr    error
	families   wanRouteFamilies
}

func NewWANTransportResolver(configuredDirect func(context.Context) string) *WANTransportResolver {
	r := &WANTransportResolver{}
	r.state.lookup = func(ctx context.Context) ([]Endpoint, error) {
		return discoverWANUplinks(ctx, configuredDirect, &r.families)
	}
	return r
}

func (r *WANTransportResolver) snapshot(ctx context.Context) (*wanDNSSnapshot, wanRouteFamilies, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if now := time.Now(); !now.Before(r.validUntil) {
		r.lastErr = r.state.refresh(ctx)
		current := r.state.current.Load()
		ttl := 5 * time.Second
		if r.lastErr != nil || current == nil || len(current.servers) == 0 {
			ttl = 500 * time.Millisecond
		}
		r.validUntil = time.Now().Add(ttl)
	}
	if r.lastErr != nil {
		return nil, 0, r.lastErr
	}
	current := r.state.current.Load()
	if current == nil || len(current.servers) == 0 {
		return nil, 0, errWANDNSUnavailable
	}
	return current, r.families, nil
}

func (r *WANTransportResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	snapshot, families, err := r.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var types []dnsmessage.Type
	switch network {
	case "ip":
		types = []dnsmessage.Type{dnsmessage.TypeA}
		if families != wanRouteIPv4 {
			types = append(types, dnsmessage.TypeAAAA)
		}
	case "ip4":
		types = []dnsmessage.Type{dnsmessage.TypeA}
	case "ip6":
		if families == wanRouteIPv4 {
			return nil, &net.DNSError{Err: "IPv6 is unavailable on WAN", Name: wanTransportDiagnosticName, IsNotFound: true}
		}
		types = []dnsmessage.Type{dnsmessage.TypeAAAA}
	default:
		return nil, errors.New("invalid WAN bootstrap address family")
	}
	return lookupTransportIPs(ctx, types, func(ctx context.Context, typ dnsmessage.Type) ([]dnsmessage.Resource, error) {
		_, answers, err := lookupWANTransportRecords(ctx, snapshot, host, typ)
		return answers, err
	})
}

func lookupTransportIPs(ctx context.Context, types []dnsmessage.Type,
	lookup func(context.Context, dnsmessage.Type) ([]dnsmessage.Resource, error),
) ([]net.IP, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		answers []dnsmessage.Resource
		err     error
	}
	results := make(chan result, len(types))
	for _, typ := range types {
		go func() {
			answers, err := lookup(ctx, typ)
			results <- result{answers, err}
		}()
	}
	var addresses []net.IP
	var lastErr error
	collect := func(reply result) {
		var previous *net.DNSError
		if reply.err != nil && (lastErr == nil || errors.As(lastErr, &previous) && previous.IsNotFound) {
			lastErr = reply.err
		}
		for _, answer := range reply.answers {
			switch body := answer.Body.(type) {
			case *dnsmessage.AResource:
				addresses = append(addresses, net.IPv4(body.A[0], body.A[1], body.A[2], body.A[3]))
			case *dnsmessage.AAAAResource:
				addresses = append(addresses, net.IP(body.AAAA[:]))
			}
		}
	}
	var grace <-chan time.Time
receive:
	for remaining := len(types); remaining > 0; {
		select {
		case <-ctx.Done():
			break receive
		case <-grace:
			break receive
		case reply := <-results:
			remaining--
			collect(reply)
			if len(addresses) > 0 && remaining > 0 && grace == nil {
				// Leave time for the transport to dial even when the caller
				// supplied a much shorter deadline than WAN discovery.
				deadline, _ := ctx.Deadline()
				wait := min(wanTransportSecondFamilyWait, time.Until(deadline)/2)
				if wait <= 0 {
					break receive
				}
				timer := time.NewTimer(wait)
				defer timer.Stop()
				grace = timer.C
			}
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	// The companion reply can be ready in the same turn as the timer.
	for len(results) > 0 {
		collect(<-results)
	}
	if len(addresses) > 0 {
		return addresses, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, lastErr
}

func (r *WANTransportResolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	host := name
	if service != "" || proto != "" {
		host = "_" + service + "._" + proto + "." + name
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	snapshot, _, err := r.snapshot(ctx)
	if err != nil {
		return "", nil, err
	}
	canonical, answers, err := lookupWANTransportRecords(ctx, snapshot, host, dnsmessage.TypeSRV)
	var records []*net.SRV
	for _, answer := range answers {
		if item, ok := answer.Body.(*dnsmessage.SRVResource); ok {
			records = append(records, &net.SRV{Target: item.Target.String(), Port: item.Port, Priority: item.Priority, Weight: item.Weight})
		}
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Priority < records[j].Priority })
	return canonical, records, err
}

func (r *WANTransportResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	snapshot, _, err := r.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	_, answers, err := lookupWANTransportRecords(ctx, snapshot, host, dnsmessage.TypeTXT)
	var records []string
	for _, answer := range answers {
		if item, ok := answer.Body.(*dnsmessage.TXTResource); ok {
			records = append(records, strings.Join(item.TXT, ""))
		}
	}
	return records, err
}

func lookupWANTransportRecords(ctx context.Context, snapshot *wanDNSSnapshot, host string, typ dnsmessage.Type) (string, []dnsmessage.Resource, error) {
	return lookupTransportRecords(ctx, host, typ, "WAN bootstrap DNS", func(ctx context.Context, packet []byte) ([]byte, error) {
		response, err := exchangeWANDNS(ctx, snapshot, packet)
		if err != nil {
			return nil, wanTransportExchangeError(err)
		}
		return response, nil
	})
}

func lookupTransportRecords(ctx context.Context, host string, typ dnsmessage.Type, resolver string,
	exchange func(context.Context, []byte) ([]byte, error),
) (string, []dnsmessage.Resource, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil || name.String() == "." {
		return "", nil, fmt.Errorf("invalid %s name", resolver)
	}
	seen := make(map[string]bool)
	for len(seen) < 8 {
		var id [2]byte
		_, _ = rand.Read(id[:])
		query := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}},
		}
		packet, err := query.Pack()
		if err != nil {
			return "", nil, fmt.Errorf("invalid %s name", resolver)
		}
		response, err := exchange(ctx, packet)
		if err != nil {
			return "", nil, err
		}
		var message dnsmessage.Message
		if err := message.Unpack(response); err != nil {
			return "", nil, fmt.Errorf("invalid %s response", resolver)
		}
		switch message.RCode {
		case dnsmessage.RCodeSuccess:
		case dnsmessage.RCodeNameError:
			return "", nil, &net.DNSError{Err: "name does not exist in " + resolver, Name: wanTransportDiagnosticName, IsNotFound: true}
		default:
			return "", nil, fmt.Errorf("%s returned %s", resolver, message.RCode)
		}
		for len(seen) < 8 {
			key := strings.ToLower(name.String())
			if seen[key] {
				return "", nil, fmt.Errorf("%s returned a CNAME cycle", resolver)
			}
			var answers []dnsmessage.Resource
			var next dnsmessage.Name
			for _, record := range message.Answers {
				if record.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(key, record.Header.Name.String()) {
					continue
				}
				if record.Header.Type == typ && len(answers) < 32 {
					answers = append(answers, record)
				}
				if alias, ok := record.Body.(*dnsmessage.CNAMEResource); ok {
					next = alias.CNAME
				}
			}
			if len(answers) > 0 {
				return name.String(), answers, nil
			}
			if next.Length == 0 {
				if equalDNSNames(query.Questions[0].Name, name) {
					return "", nil, &net.DNSError{Err: "no matching record in " + resolver, Name: wanTransportDiagnosticName, IsNotFound: true}
				}
				// Recursors can return only the CNAME. Query its target
				// directly through the same verified WAN snapshot.
				break
			}
			seen[key] = true
			name = next
		}
	}
	return "", nil, fmt.Errorf("%s exceeded its CNAME limit", resolver)
}

// Bootstrap errors can reach the proxy log. Avoid exposing DNS questions,
// WAN peer addresses or interfaces while retaining retry classification.
func wanTransportExchangeError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	}
	var network net.Error
	if errors.As(err, &network) {
		return &net.DNSError{Err: "WAN DNS exchange failed", Name: wanTransportDiagnosticName, IsTimeout: network.Timeout(), IsTemporary: true}
	}
	return errors.New("WAN DNS exchange failed")
}
