package dnsproxy

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/xray"
	"golang.org/x/net/dns/dnsmessage"
)

type DiagnosticReply struct {
	Type      string   `json:"type"`
	RCode     int      `json:"rcode"`
	Addresses []string `json:"addresses,omitempty"`
}

// Diagnose sends ordinary A and AAAA queries through the managed listener's
// resolution path, with the same source, route authorization and cache.
func (prepared *Prepared) Diagnose(ctx context.Context, destination, client string) ([]DiagnosticReply, error) {
	domain, err := xray.NormalizeRuleDomain(destination)
	if err != nil || strings.Contains(domain, ":") {
		return nil, errors.New("invalid DNS name")
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return nil, err
	}
	var source netip.Addr
	var scope string
	if mac, macErr := capture.NormalizeSourceMAC(client); macErr == nil {
		scope = prepared.server.scopeForMAC(mac)
	} else if client != "" {
		source, err = netip.ParseAddr(client)
		if err != nil || source.Zone() != "" {
			return nil, errors.New("invalid client IP or MAC address")
		}
	}
	types := [...]dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	type outcome struct {
		index int
		reply DiagnosticReply
		err   error
	}
	results := make(chan outcome, len(types))
	for i, typ := range types {
		go func() {
			answer, err := prepared.server.diagnoseType(ctx, name, source, scope, typ)
			results <- outcome{i, answer, err}
		}()
	}
	replies := make([]DiagnosticReply, len(types))
	for range types {
		select {
		case result := <-results:
			if result.err != nil {
				return nil, result.err
			}
			replies[result.index] = result.reply
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return replies, nil
}

func (s *server) scopeForMAC(mac string) string {
	s.matcherMu.RLock()
	defer s.matcherMu.RUnlock()
	policies := s.generationPolicies
	if s.assignments == nil {
		policies = s.config.Policies
	}
	for _, policy := range policies {
		if slices.Contains(policy.SourceMACs, mac) {
			return policy.ID
		}
	}
	return ""
}

func (s *server) diagnoseType(ctx context.Context, name dnsmessage.Name, source netip.Addr, scope string, typ dnsmessage.Type) (DiagnosticReply, error) {
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}},
	}
	packet, err := message.Pack()
	if err != nil {
		return DiagnosticReply{}, err
	}
	if err := message.Unpack(s.resolvePeerForPolicy(ctx, packet, netip.AddrPortFrom(source, 0), ingressInternal, scope)); err != nil {
		return DiagnosticReply{}, err
	}
	reply := DiagnosticReply{Type: strings.TrimPrefix(typ.String(), "Type"), RCode: int(message.Header.RCode)}
	for _, record := range message.Answers {
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			if typ == dnsmessage.TypeA {
				reply.Addresses = append(reply.Addresses, netip.AddrFrom4(body.A).String())
			}
		case *dnsmessage.AAAAResource:
			if typ == dnsmessage.TypeAAAA {
				reply.Addresses = append(reply.Addresses, netip.AddrFrom16(body.AAAA).String())
			}
		}
	}
	return reply, nil
}
