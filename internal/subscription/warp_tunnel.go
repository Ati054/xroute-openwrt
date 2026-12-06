package subscription

import (
	"net/netip"
	"strconv"
	"strings"
)

// WARPTunnelOptions affects only the enrolled tunnel. Cloudflare registration
// still uses the selected registration route and verifies its own HTTPS peer.
type WARPTunnelOptions struct {
	Endpoint   string
	Transport  string
	ServerName string
	Fragment   bool
	UDPNoise   bool
	UDPPorts   string
}

func (options *WARPTunnelOptions) validate(mode string) (netip.AddrPort, error) {
	var endpoint netip.AddrPort
	if options.Endpoint != "" {
		var err error
		endpoint, err = netip.ParseAddrPort(options.Endpoint)
		ip := endpoint.Addr()
		if err != nil || endpoint.Port() == 0 || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() {
			return netip.AddrPort{}, errWarpOptions
		}
	}
	if mode == "masque" {
		if options.Transport != "" && options.Transport != "h3" && options.Transport != "h2" {
			return netip.AddrPort{}, errWarpTunnelOptions
		}
		if name := options.ServerName; name != "" {
			if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 || !reserveHostPattern.MatchString(name) {
				return netip.AddrPort{}, errWarpTunnelOptions
			}
		}
	} else if options.Transport != "" || options.ServerName != "" {
		return netip.AddrPort{}, errWarpTunnelOptions
	}
	if options.Transport == "h2" {
		if options.UDPNoise || options.UDPPorts != "" {
			return netip.AddrPort{}, errWarpTunnelOptions
		}
		// Consumer registration returns QUIC endpoints. Use the consumer
		// HTTP/2 default documented by usque for an empty override.
		if !endpoint.IsValid() {
			endpoint = netip.MustParseAddrPort("162.159.198.2:443")
		}
	} else if options.Fragment {
		return netip.AddrPort{}, errWarpTunnelOptions
	}
	if options.UDPPorts != "" {
		var err error
		options.UDPPorts, err = warpUDPPorts(options.UDPPorts)
		if err != nil {
			return netip.AddrPort{}, err
		}
	}
	return endpoint, nil
}

func warpUDPPorts(value string) (string, error) {
	if len(value) > 64 {
		return "", errWarpTunnelOptions
	}
	parts := strings.Split(value, ",")
	if len(parts) < 2 || len(parts) > 8 {
		return "", errWarpTunnelOptions
	}
	seen := make(map[uint64]bool, len(parts))
	for index, part := range parts {
		port, err := strconv.ParseUint(strings.TrimSpace(part), 10, 16)
		if err != nil || port == 0 || seen[port] {
			return "", errWarpTunnelOptions
		}
		seen[port] = true
		parts[index] = strconv.FormatUint(port, 10)
	}
	return strings.Join(parts, ","), nil
}

func (options WARPTunnelOptions) apply(profile map[string]any, endpoint netip.AddrPort) {
	stream := object(profile["streamSettings"])
	if profile["protocol"] == "masque" {
		if endpoint.IsValid() {
			settings := object(profile["settings"])
			settings["address"] = endpoint.Addr().String()
			settings["port"] = endpoint.Port()
		}
		tls := object(stream["tlsSettings"])
		if options.Transport == "h2" {
			tls["alpn"] = []string{"h2"}
		}
		if options.ServerName != "" {
			tls["serverName"] = options.ServerName
		}
		if options.Fragment {
			tls["fingerprint"] = "chrome"
			stream["finalmask"] = map[string]any{"tcp": []map[string]any{{
				"type": "fragment", "settings": map[string]any{
					"packets": "tlshello", "length": "16-32", "delay": "0-2",
				},
			}}}
		}
	}
	var masks []map[string]any
	if options.UDPNoise {
		masks = append(masks, map[string]any{"type": "noise", "settings": map[string]any{
			"reset": "300-600", "noise": []map[string]any{
				{"rand": "40-90", "delay": "0-3"},
				{"rand": "60-120", "delay": "0-3"},
			},
		}})
	}
	if options.UDPPorts != "" {
		// Xray applies this list in reverse. The dial mask must open the socket
		// before the noise wrapper writes to it.
		masks = append(masks, map[string]any{"type": "udphop", "settings": map[string]any{
			"mode": "perConnRemote", "remotePorts": options.UDPPorts,
		}})
	}
	if len(masks) > 0 {
		if stream == nil {
			stream = make(map[string]any)
			profile["streamSettings"] = stream
		}
		stream["finalmask"] = map[string]any{"udp": masks}
	}
}
