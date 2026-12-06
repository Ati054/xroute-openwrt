package subscription

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

// WARPSettings is the display projection of a single WARP MASQUE outbound.
type WARPSettings struct {
	Transport string `json:"transport"`
	Endpoint  string `json:"endpoint"`
	SNI       string `json:"sni"`
	Fragment  bool   `json:"fragment,omitempty"`
	UDPNoise  bool   `json:"noise,omitempty"`
	UDPPorts  string `json:"ports,omitempty"`
}

func ReadWARPSettings(ctx context.Context, root string, ref InputRef) (WARPSettings, bool) {
	body, err := readInput(ctx, root, ref, 16<<10)
	if err != nil {
		return WARPSettings{}, false
	}
	return warpSettings(body)
}

func warpSettings(body []byte) (WARPSettings, bool) {
	type mask struct {
		Type     string `json:"type"`
		Settings struct {
			Mode        string `json:"mode"`
			RemotePorts string `json:"remotePorts"`
		} `json:"settings"`
	}
	type outbound struct {
		Protocol string `json:"protocol"`
		Settings struct {
			Address string `json:"address"`
			Port    uint16 `json:"port"`
		} `json:"settings"`
		Stream struct {
			Network  string `json:"network"`
			Security string `json:"security"`
			TLS      struct {
				SNI  string   `json:"serverName"`
				ALPN []string `json:"alpn"`
			} `json:"tlsSettings"`
			MASQUE struct {
				Host string          `json:"host"`
				WARP json.RawMessage `json:"warp"`
			} `json:"masqueSettings"`
			Masks struct {
				TCP []mask `json:"tcp"`
				UDP []mask `json:"udp"`
			} `json:"finalmask"`
		} `json:"streamSettings"`
	}
	var none WARPSettings
	var rows []outbound
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		if json.Unmarshal(body, &rows) != nil {
			return none, false
		}
	} else {
		var document struct {
			Outbound []outbound `json:"outbounds"`
		}
		if json.Unmarshal(body, &document) != nil {
			return none, false
		}
		rows = document.Outbound
	}
	if len(rows) != 1 {
		return none, false
	}
	row := rows[0]
	if row.Protocol != "masque" || row.Stream.Network != "masque" || row.Stream.Security != "tls" ||
		row.Stream.MASQUE.Host != "cloudflareaccess.com" || !bytes.HasPrefix(row.Stream.MASQUE.WARP, []byte("{")) || len(row.Stream.TLS.ALPN) != 1 {
		return none, false
	}
	options := WARPTunnelOptions{
		Transport: row.Stream.TLS.ALPN[0], ServerName: strings.ToLower(row.Stream.TLS.SNI),
		Endpoint: net.JoinHostPort(row.Settings.Address, strconv.Itoa(int(row.Settings.Port))),
	}
	for _, item := range row.Stream.Masks.TCP {
		if item.Type != "fragment" || options.Fragment {
			return none, false
		}
		options.Fragment = true
	}
	for _, item := range row.Stream.Masks.UDP {
		switch {
		case item.Type == "noise" && !options.UDPNoise:
			options.UDPNoise = true
		case item.Type == "udphop" && item.Settings.Mode == "perConnRemote" && options.UDPPorts == "" && item.Settings.RemotePorts != "":
			options.UDPPorts = item.Settings.RemotePorts
		default:
			return none, false
		}
	}
	endpoint, err := options.validate("masque")
	if err != nil {
		return none, false
	}
	return WARPSettings{Transport: options.Transport, Endpoint: endpoint.String(), SNI: options.ServerName,
		Fragment: options.Fragment, UDPNoise: options.UDPNoise, UDPPorts: options.UDPPorts}, true
}
