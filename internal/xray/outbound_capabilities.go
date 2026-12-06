package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var errTransportAdmission = errors.New("outbound transport admission failed")

func AdmitNodeOutbound(ctx context.Context, node catalog.Node) (connectiongraph.Transport, error) {
	if node.Record != nil {
		var err error
		node, err = node.Materialize(ctx)
		if err != nil {
			return connectiongraph.Transport{}, errTransportAdmission
		}
	}
	body, err := RenderOutbound(node)
	if err != nil {
		return connectiongraph.Transport{}, errTransportAdmission
	}
	return AdmitOwnOutbound(ctx, body)
}

// AdmitOwnOutbound is the catalog admission boundary: compile with the pinned
// core, then inspect its compiled transport/proxy settings. It opens no network
// sockets. The importer must already reject external file references and other
// router-owned resources; credentials never enter returned errors or summaries.
func AdmitOwnOutbound(ctx context.Context, body json.RawMessage) (connectiongraph.Transport, error) {
	var zero connectiongraph.Transport
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	plugin, usesHelper, err := inspectOwnedDefinition(body)
	if err != nil {
		return zero, err
	}
	protocolName, built, err := compileOutbound(body)
	if err != nil {
		return zero, errTransportAdmission
	}
	return compiledCapabilities(ctx, protocolName, built, plugin, usesHelper)
}

func inspectOwnedDefinition(body json.RawMessage) (sip003.Outbound, bool, error) {
	m, err := outbounddefinition.Decode(body)
	if err != nil {
		return sip003.Outbound{}, false, errTransportAdmission
	}
	refs, err := outbounddefinition.References(m)
	if err != nil || len(refs) != 0 || m["tag"] != nil {
		return sip003.Outbound{}, false, errTransportAdmission
	}
	plugin, usesHelper, err := sip003.DescribeOutbound(m)
	if err != nil {
		return sip003.Outbound{}, false, errTransportAdmission
	}
	if unsafeOwnedResources(m) || outbounddefinition.UsesLocalXDrive(m) {
		return sip003.Outbound{}, false, errTransportAdmission
	}
	return plugin, usesHelper, nil
}

func compiledCapabilities(ctx context.Context, protocolName string, built *core.OutboundHandlerConfig, plugin sip003.Outbound, usesHelper bool) (connectiongraph.Transport, error) {
	var zero connectiongraph.Transport
	proxy, err := built.ProxySettings.GetInstance()
	if err != nil {
		return zero, errTransportAdmission
	}
	senderValue, err := built.SenderSettings.GetInstance()
	if err != nil {
		return zero, errTransportAdmission
	}
	sender, ok := senderValue.(*proxyman.SenderConfig)
	if !ok {
		return zero, errTransportAdmission
	}
	result := connectiongraph.Transport{TCP: true, UDP: !usesHelper}
	switch protocolName {
	case "http":
		result.UDP = false
	case "socks", "vless", "vmess", "trojan", "shadowsocks", "wireguard", "hysteria", "masque":
	default:
		return zero, errTransportAdmission
	}
	var server *protocol.ServerEndpoint
	var endpointAddresses []string
	switch p := proxy.(type) {
	case interface {
		GetServer() *protocol.ServerEndpoint
	}:
		server = p.GetServer()
	case interface {
		GetVnext() *protocol.ServerEndpoint
	}:
		server = p.GetVnext()
	case interface {
		GetReceiver() *protocol.ServerEndpoint
	}:
		server = p.GetReceiver()
	case interface {
		GetAddress() *xnet.IPOrDomain
		GetPort() uint32
	}:
		server = &protocol.ServerEndpoint{Address: p.GetAddress(), Port: p.GetPort()}
	case *wireguard.DeviceConfig:
		if len(p.Peers) == 0 || !p.NoKernelTun {
			return zero, errTransportAdmission
		}
		result.OuterUDP = true
		result.Requirements = &connectiongraph.FlowRequirements{}
		for i, peer := range p.Peers {
			endpointAddresses = append(endpointAddresses, peer.Endpoint)
			_, port, err := net.SplitHostPort(peer.Endpoint)
			n, e := strconv.ParseUint(port, 10, 16)
			if err != nil || e != nil || n == 0 {
				return zero, errTransportAdmission
			}
			result.Requirements.TCP = append(result.Requirements.TCP, connectiongraph.Requirement{Network: "udp", Port: uint16(n)})
			if i == 0 {
				result.OuterPort = uint16(n)
			} else if result.OuterPort != uint16(n) {
				// Current capability restrictions distinguish UDP/443. A mixed
				// port set containing 443 must retain that stricter requirement.
				if result.OuterPort == 443 || n == 443 {
					result.OuterPort = 443
				} else {
					result.OuterPort = 0
				}
			}
		}
		result.Requirements.UDP = append([]connectiongraph.Requirement(nil), result.Requirements.TCP...)
	default:
		return zero, errTransportAdmission
	}
	if server != nil {
		endpointAddresses = append(endpointAddresses, server.Address.String())
		if server.Port == 0 || server.Port > 65535 {
			return zero, errTransportAdmission
		}
		result.OuterPort = uint16(server.Port)
		if protocolName == "vless" && server.User != nil && server.User.Account != nil {
			account, err := server.User.Account.GetInstance()
			if err != nil {
				return zero, errTransportAdmission
			}
			if a, ok := account.(*vless.Account); ok {
				result.DenyUDP443 = a.Flow == "xtls-rprx-vision"
			}
		}
	}
	if mux := sender.MultiplexSettings; mux != nil && mux.Enabled {
		switch mux.XudpProxyUDP443 {
		case "", "reject":
			result.DenyUDP443 = true
		case "skip":
		case "allow":
			if mux.XudpConcurrency > 0 || mux.XudpConcurrency == 0 && mux.Concurrency >= 0 {
				result.DenyUDP443 = false
			}
		default:
			return zero, errTransportAdmission
		}
	}
	if protocolName != "wireguard" {
		transport, err := compiledOuterTransport(sender.StreamSettings, result.OuterPort)
		if err != nil {
			return zero, err
		}
		result.OuterUDP, result.OuterTCP, result.OuterPort = transport.OuterUDP, transport.OuterTCP, transport.OuterPort
		result.Requirements, result.UnresolvedDetour = transport.Requirements, transport.UnresolvedDetour
		if result.UDP {
			nativeUDP := append([]connectiongraph.Requirement(nil), result.Requirements.UDP...)
			switch protocolName {
			case "socks":
				nativeUDP = append(append([]connectiongraph.Requirement(nil), result.Requirements.TCP...), connectiongraph.Requirement{Network: "udp", Port: 0})
			case "shadowsocks":
				nativeUDP = []connectiongraph.Requirement{{Network: "udp", Port: uint16(server.Port)}}
			}
			mux := sender.MultiplexSettings
			muxUDP := mux != nil && mux.Enabled && (mux.XudpConcurrency > 0 || mux.XudpConcurrency == 0 && mux.Concurrency >= 0)
			result.Requirements.UDP = nativeUDP
			if muxUDP {
				result.Requirements.UDP = append([]connectiongraph.Requirement(nil), result.Requirements.TCP...)
			}
			if mux != nil && mux.Enabled && mux.XudpProxyUDP443 == "skip" {
				result.Requirements.UDP443 = nativeUDP
			}
		}
	}
	if protocolName == "wireguard" && sender.StreamSettings != nil &&
		(len(sender.StreamSettings.Udpmasks) > 0 || len(sender.StreamSettings.Tcpmasks) > 0) {
		result.UnresolvedDetour = true
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if sender.StreamSettings != nil && sender.StreamSettings.Address != nil {
		endpointAddresses = append(endpointAddresses, sender.StreamSettings.Address.String())
	}
	network := sender.StreamSettings.GetEffectiveProtocol()
	if usesHelper {
		result.OuterUDP = plugin.OuterUDP()
		result.OuterTCP = false
		result.UnresolvedDetour = true
		wire := "tcp"
		if result.OuterUDP {
			wire = "udp"
		}
		result.Requirements = &connectiongraph.FlowRequirements{
			TCP: []connectiongraph.Requirement{{Network: wire, Port: uint16(plugin.Port)}},
		}
		network = plugin.Config.Name + ":" + wire
	}
	identity, _ := json.Marshal(struct {
		Protocol, Network string
		Addresses         []string
		Port              uint16
	}{protocolName, network, endpointAddresses, result.OuterPort})
	h := sha256.Sum256(identity)
	result.Endpoint = hex.EncodeToString(h[:])
	if result.UnresolvedDetour && !usesHelper {
		result.Endpoint = ""
	}
	return result, nil
}

func compiledOuterTransport(stream *internet.StreamConfig, port uint16) (connectiongraph.Transport, error) {
	result := connectiongraph.Transport{OuterPort: port}
	result.Requirements = &connectiongraph.FlowRequirements{}
	type leg struct {
		s    *internet.StreamConfig
		port uint16
	}
	queue := []leg{{stream, port}}
	var tcp, udp bool
	firstPort := true
	for len(queue) > 0 {
		item := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		s := item.s
		p := item.port
		if s != nil && s.Port != 0 {
			if s.Port > 65535 {
				return result, errTransportAdmission
			}
			p = uint16(s.Port)
		}
		if p == 0 {
			return result, errTransportAdmission
		}
		if firstPort {
			result.OuterPort = p
			firstPort = false
		} else if p != result.OuterPort {
			if p == 443 || result.OuterPort == 443 {
				result.OuterPort = 443
			} else {
				result.OuterPort = 0
			}
		}
		var alpn []string
		if s != nil && s.HasSecuritySettings() {
			security, err := s.GetEffectiveSecuritySettings()
			if err != nil {
				return result, errTransportAdmission
			}
			if t, ok := security.(*tls.Config); ok {
				alpn = t.NextProtocol
			}
		}
		outerUDP := false
		switch s.GetEffectiveProtocol() {
		case "tcp", "websocket", "httpupgrade", "grpc":
		case "mkcp", "hysteria":
			outerUDP = true
		case "masque":
			outerUDP = !(slices.Contains(alpn, "h2") && !slices.Contains(alpn, "h3"))
		case "splithttp":
			outerUDP = len(alpn) == 1 && alpn[0] == "h3"
			settings, err := s.GetEffectiveTransportSettings()
			if err != nil {
				return result, errTransportAdmission
			}
			x, ok := settings.(*splithttp.Config)
			if !ok {
				return result, errTransportAdmission
			}
			if x.DownloadSettings != nil {
				if x.DownloadSettings.Address == nil || x.DownloadSettings.Port == 0 {
					return result, errTransportAdmission
				}
				queue = append(queue, leg{x.DownloadSettings, uint16(x.DownloadSettings.Port)})
			}
		case "xdrive":
			// URLs/fronting, not the nominal VLESS endpoint, determine actual
			// cloud dials. Until all service/template legs are modeled, retain
			// standalone support but do not admit a guessed detour requirement.
			outerUDP = len(alpn) == 1 && alpn[0] == "h3"
			result.UnresolvedDetour = true
		default:
			return result, errTransportAdmission
		}
		if s != nil && (len(s.Udpmasks) > 0 || len(s.Tcpmasks) > 0) && !masqueTCPFragmentFollowsDetour(s, outerUDP) {
			result.UnresolvedDetour = true
		}
		udp = udp || outerUDP
		tcp = tcp || !outerUDP
		network := "tcp"
		if outerUDP {
			network = "udp"
		}
		result.Requirements.TCP = append(result.Requirements.TCP, connectiongraph.Requirement{Network: network, Port: p})
	}
	result.Requirements.UDP = append([]connectiongraph.Requirement(nil), result.Requirements.TCP...)
	result.OuterUDP = udp
	result.OuterTCP = udp && tcp
	return result, nil
}

// MASQUE HTTP/2 opens its TCP connection with the configured dialerProxy
// before the fragment mask wraps it. It never has to resolve another socket
// or a different destination port to apply this mask.
func masqueTCPFragmentFollowsDetour(s *internet.StreamConfig, outerUDP bool) bool {
	if s.GetEffectiveProtocol() != "masque" || outerUDP || len(s.Udpmasks) != 0 || len(s.Tcpmasks) != 1 {
		return false
	}
	mask, err := s.Tcpmasks[0].GetInstance()
	_, fragmentMask := mask.(*fragment.Config)
	return err == nil && fragmentMask
}

func unsafeOwnedResources(value any) bool {
	switch m := value.(type) {
	case map[string]any:
		for name, item := range m {
			switch strings.ToLower(name) {
			case "certificatefile", "keyfile", "privatekeyfile", "publickeyfile", "masterkeylog", "script", "interface", "interfacedns", "mark", "tproxy", "customsockopt", "sendthrough", "reverse":
				return true
			}
			if unsafeOwnedResources(item) {
				return true
			}
		}
	case []any:
		for _, item := range m {
			if unsafeOwnedResources(item) {
				return true
			}
		}
	}
	return false
}
