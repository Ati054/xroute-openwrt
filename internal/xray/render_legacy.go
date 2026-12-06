package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
)

// RenderOutbound returns the legacy Xray configuration form required by
// `xray api ado`. Adapted from SB Gateway 1.6.21 xray_outbound.go and
// xray_inbound.go. Manager.Switch adds a versioned tag before sending it.
func RenderOutbound(node catalog.Node) (json.RawMessage, error) {
	if node.Record != nil {
		var err error
		node, err = node.Materialize(context.Background())
		if err != nil {
			return nil, err
		}
	}
	if definition := node.Credentials["native_outbound"]; definition != "" {
		return renderNativeOutbound(node, definition)
	}
	source, err := renderSourceOutbound(node)
	if err != nil {
		return nil, err
	}
	var value map[string]any
	if err := json.Unmarshal(source, &value); err != nil {
		return nil, err
	}
	var outbound map[string]any
	switch node.Protocol {
	case "http", "socks":
		settings := map[string]any{"address": node.Server, "port": node.Port}
		if node.Credentials["username"] != "" {
			settings["user"], settings["pass"] = node.Credentials["username"], node.Credentials["password"]
		}
		stream, err := outbounddefinition.ClientStream(value)
		if err != nil {
			return nil, err
		}
		outbound = map[string]any{"protocol": node.Protocol, "settings": settings, "streamSettings": stream}
	case "vless":
		settings := map[string]any{
			"address": node.Server, "port": node.Port,
			"id": node.Credentials["uuid"], "encryption": "none",
		}
		if flow, _ := value["flow"].(string); flow != "" {
			settings["flow"] = flow
		}
		stream, err := outbounddefinition.ClientStream(value)
		if err != nil {
			return nil, err
		}
		outbound = map[string]any{"protocol": "vless", "settings": settings, "streamSettings": stream}
	case "vmess", "trojan", "shadowsocks":
		settings := map[string]any{"address": node.Server, "port": node.Port}
		if node.Protocol == "vmess" {
			settings["id"] = node.Credentials["uuid"]
			settings["security"] = value["security"]
		} else {
			settings["password"] = node.Credentials["password"]
		}
		if node.Protocol == "shadowsocks" {
			settings["method"] = value["method"]
		}
		stream, err := outbounddefinition.ClientStream(value)
		if err != nil {
			return nil, err
		}
		outbound = map[string]any{"protocol": node.Protocol, "settings": settings, "streamSettings": stream}
	case "hysteria2":
		finalMask := map[string]any{}
		quic := map[string]any{}
		for source, target := range map[string]string{"up_mbps": "brutalUp", "down_mbps": "brutalDown"} {
			if raw, exists := value[source]; exists {
				mbps, ok := nonnegativeInteger(raw)
				// Xray's bandwidth parser uses float64 and binary multipliers
				// for "mbps". Send exact decimal bits/s, without losing units.
				if !ok || uint64(mbps) > (1<<53-1)/1_000_000 {
					return nil, fmt.Errorf("invalid %s setting", source)
				}
				if mbps > 0 {
					quic[target] = fmt.Sprintf("%dbps", uint64(mbps)*1_000_000)
				}
			}
		}
		if len(quic) > 0 {
			finalMask["quicParams"] = quic
		}
		stream := map[string]any{
			"network": "hysteria", "security": "tls",
			"sockopt":          map[string]any{"domainStrategy": "UseIPv4"},
			"hysteriaSettings": map[string]any{"version": 2, "auth": node.Credentials["password"], "udpIdleTimeout": 60},
		}
		if tls := object(value["tls"]); len(tls) > 0 {
			settings, err := outbounddefinition.ClientTLS(tls)
			if err != nil {
				return nil, err
			}
			stream["tlsSettings"] = settings
		}
		var masks []any
		if obfs := object(value["obfs"]); obfs["type"] == "salamander" {
			masks = append(masks, map[string]any{
				"type": "salamander", "settings": map[string]any{"password": node.Credentials["obfs_password"]},
			})
		}
		if hop := object(value["udp_hop"]); len(hop) > 0 {
			// Xray's hopping dialer must be the outermost UDP mask.
			hop["mode"] = "intervallocal,intervalremote"
			masks = append(masks, map[string]any{"type": "udphop", "settings": hop})
		}
		if len(masks) > 0 {
			finalMask["udp"] = masks
		}
		if len(finalMask) > 0 {
			stream["finalmask"] = finalMask
		}
		outbound = map[string]any{
			"protocol": "hysteria", "settings": map[string]any{"version": 2, "address": node.Server, "port": node.Port},
			"streamSettings": stream,
		}
	default:
		return nil, errors.New("unsupported Xray protocol")
	}
	if node.Protocol == "shadowsocks" {
		if plugin, ok := node.Settings["plugin"]; ok {
			outbound[sip003.Metadata] = plugin
			if _, _, err := sip003.DescribeOutbound(outbound); err != nil {
				return nil, err
			}
		}
	}
	return json.Marshal(outbound)
}

func object(value any) map[string]any {
	result, _ := value.(map[string]any)
	return result
}
