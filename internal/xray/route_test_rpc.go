package xray

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	router "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
)

type RouteQuery struct {
	Destination string `json:"destination"`
	Source      string `json:"source,omitempty"`
	Network     string `json:"network"`
	Port        uint16 `json:"port"`
}

type RouteDecision struct {
	Policy   string `json:"policy,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Outbound string `json:"outbound"`
}

func (e *APIClient) TestRoute(ctx context.Context, query RouteQuery) (RouteDecision, error) {
	return e.testRoute(ctx, query, "resproxy-transparent")
}

func (e *APIClient) TestClientRoute(ctx context.Context, query RouteQuery, base BaseConfig) (RouteDecision, error) {
	if mac, err := capture.NormalizeSourceMAC(query.Source); err == nil {
		query.Source = ""
		for _, policy := range base.Policies {
			for _, candidate := range policy.SourceMACs {
				if candidate == mac {
					return e.testRoute(ctx, query, "resproxy-transparent-scope-0-"+policy.ID)
				}
			}
		}
		decision, err := e.TestRoute(ctx, query)
		if err == nil && base.Policies != nil {
			for _, policy := range base.Policies {
				if !policy.EgressPool && !policy.Scoped() {
					return decision, nil
				}
			}
			return RouteDecision{Outbound: "direct-wan"}, nil
		}
		return decision, err
	}
	return e.TestRoute(ctx, query)
}

func (e *APIClient) testRoute(ctx context.Context, query RouteQuery, inbound string) (RouteDecision, error) {
	var routing router.RoutingContext
	switch query.Network {
	case "tcp":
		routing.Network = xnet.Network_TCP
	case "udp":
		routing.Network = xnet.Network_UDP
	default:
		return RouteDecision{}, errors.New("choose TCP or UDP")
	}
	if query.Port == 0 {
		return RouteDecision{}, errors.New("enter a destination port")
	}
	routing.TargetPort = uint32(query.Port)
	routing.InboundTag = inbound
	if query.Source != "" {
		source, err := netip.ParseAddr(query.Source)
		if err != nil || source.Zone() != "" {
			return RouteDecision{}, errors.New("invalid client IP or MAC address")
		}
		routing.SourceIPs = [][]byte{source.Unmap().AsSlice()}
	}
	if ip, err := netip.ParseAddr(query.Destination); err == nil && ip.Zone() == "" {
		routing.TargetIPs = [][]byte{ip.Unmap().AsSlice()}
	} else {
		domain, err := NormalizeRuleDomain(query.Destination)
		if err != nil || strings.Contains(domain, ":") {
			return RouteDecision{}, errors.New("enter a domain name or IP address")
		}
		routing.TargetDomain = domain
	}
	reply, err := router.NewRoutingServiceClient(e.conn).TestRoute(ctx, &router.TestRouteRequest{RoutingContext: &routing})
	if err != nil {
		return RouteDecision{}, errors.New("could not read a route from the running core")
	}
	decision := RouteDecision{Outbound: reply.OutboundTag}
	parts := strings.Split(reply.Attributes["xroute.rule"], "/")
	if len(parts) == 4 && parts[0] == "xroute" {
		decision.Policy, decision.Rule = parts[1], parts[2]
	}
	return decision, nil
}
