package subscription

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
)

// Advanced native connections must not make a lossy round trip through a URI.
// The definition is private; only its digest enters public catalog settings.
func nativeStructuredNode(raw map[string]any) (map[string]any, bool, error) {
	if sip003.ContainsMetadata(raw) {
		return nil, true, errStructuredUnsupported
	}
	kind := strings.ToLower(value(raw, "protocol"))
	if kind == "" && strings.EqualFold(value(raw, "type"), "wireguard") {
		if hasStructuredDependency(raw) {
			return nil, true, graphFailure("unresolved-transit")
		}
		converted, err := translateWireGuardProfile(raw)
		if err != nil {
			return nil, true, err
		}
		return nativeStructuredNode(converted)
	}
	if kind == "" {
		return nil, false, nil
	}
	checked, err := canonicalJSON(raw)
	if err != nil {
		return nil, true, invalidProtocol("Native Xray")
	}
	guarded, err := outbounddefinition.Decode(checked)
	if err != nil {
		return nil, true, invalidProtocol("Native Xray")
	}
	if refs, err := outbounddefinition.References(guarded); err != nil || len(refs) != 0 {
		return nil, true, graphFailure("unresolved-transit")
	}
	stream := object(raw["streamSettings"])
	// The typed core gives the method alias priority and folds the value.
	network := strings.ToLower(value(stream, "method", "network"))
	switch kind {
	case "vless", "vmess", "trojan", "shadowsocks", "http", "socks", "wireguard", "masque", "hysteria":
	default:
		return nil, false, nil
	}
	for _, field := range []string{"streamSettings", "mux"} {
		if supplied, exists := raw[field]; exists && supplied != nil && object(supplied) == nil {
			return nil, true, invalidProtocol("Native Xray")
		}
	}
	if raw["proxySettings"] != nil {
		return nil, true, graphFailure("legacy-proxy-settings-removed")
	}
	if hasStructuredDependency(raw) {
		return nil, true, graphFailure("unresolved-transit")
	}
	settings := object(raw["settings"])
	if settings == nil || unsafeNativeValue(raw) || outbounddefinition.UsesLocalXDrive(guarded) {
		return nil, true, errStructuredUnsupported
	}
	// Older feeds may pack multiple independent endpoints/accounts into one
	// entry. The existing adapter splits these rather than dropping siblings.
	for _, key := range []string{"servers", "vnext"} {
		if servers, ok := settings[key].([]any); ok {
			if len(servers) != 1 {
				if network == "xdrive" {
					return nil, true, errStructuredUnsupported
				}
				return nil, false, nil
			}
			if users, ok := object(servers[0])["users"].([]any); ok && len(users) > 1 {
				if network == "xdrive" {
					return nil, true, errStructuredUnsupported
				}
				return nil, false, nil
			}
		}
	}
	// Network ownership belongs to the compiled path, not an imported feed.
	if value(raw, "sendThrough") != "" {
		return nil, true, errStructuredUnsupported
	}
	for _, key := range []string{"interface", "mark", "tproxy"} {
		if object(stream["sockopt"])[key] != nil {
			return nil, true, errStructuredUnsupported
		}
	}
	definition := map[string]any{"protocol": kind, "settings": cloneJSONObject(settings)}
	if strategy, exists := raw["targetStrategy"]; exists {
		if _, ok := strategy.(string); !ok {
			return nil, true, invalidProtocol("Native Xray")
		}
		definition["targetStrategy"] = strategy
	}
	if len(stream) > 0 {
		nativeStream := cloneJSONObject(stream)
		if err := normalizeLegacyKCP(nativeStream); err != nil {
			return nil, true, err
		}
		definition["streamSettings"] = nativeStream
		if err := normalizeNativePins(definition["streamSettings"]); err != nil {
			return nil, true, invalidProtocol("Native Xray TLS")
		}
	}
	if mux := object(raw["mux"]); len(mux) > 0 {
		definition["mux"] = cloneJSONObject(mux)
	}
	settings = object(definition["settings"])
	host, port := value(settings, "address"), value(settings, "port")
	if host == "" {
		key := "servers"
		if kind == "vless" || kind == "vmess" {
			key = "vnext"
		}
		if servers, ok := settings[key].([]any); ok && len(servers) == 1 {
			server := object(servers[0])
			host, port = value(server, "address"), value(server, "port")
		}
	}
	if kind == "wireguard" {
		// Imported native WireGuard runs in Xray's userspace stack. Existing
		// system WireGuard/AmneziaWG interfaces are separate explicit exits.
		settings["noKernelTun"] = true
		peers, ok := settings["peers"].([]any)
		if !ok || len(peers) != 1 {
			return nil, true, errStructuredUnsupported
		}
		var err error
		host, port, err = net.SplitHostPort(value(object(peers[0]), "endpoint"))
		if err != nil {
			return nil, true, invalidProtocol("WireGuard")
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || !validReserveHost(host) {
		return nil, true, invalidProtocol("Native Xray")
	}
	if kind != "wireguard" {
		if settings["address"] != nil {
			settings["port"] = p
		} else {
			for _, key := range []string{"servers", "vnext"} {
				if servers, ok := settings[key].([]any); ok && len(servers) == 1 {
					object(servers[0])["port"] = p
				}
			}
		}
	}
	if kind == "vless" {
		if settings["address"] != nil {
			if value(settings, "encryption") == "" {
				settings["encryption"] = "none"
			}
		} else if servers, ok := settings["vnext"].([]any); ok {
			for _, server := range servers {
				users, _ := object(server)["users"].([]any)
				for _, u := range users {
					if account := object(u); account != nil && value(account, "encryption") == "" {
						account["encryption"] = "none"
					}
				}
			}
		}
	}
	data, err := canonicalJSON(definition)
	if err != nil || len(data) > 64<<10 {
		return nil, true, invalidProtocol("Native Xray")
	}
	sum := sha256.Sum256(data)
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "raw":
		network = "tcp"
	case "websocket":
		network = "ws"
	case "splithttp":
		network = "xhttp"
	case "kcp":
		network = "mkcp"
	}
	publicProtocol := kind
	if kind == "hysteria" {
		publicProtocol = "hysteria2"
	}
	node := map[string]any{"protocol": publicProtocol, "server": host, "server_port": p, "label": value(raw, "tag"), "transport": map[string]any{"type": network}, "_native_outbound": string(data), "native_outbound_sha256": hex.EncodeToString(sum[:])}
	account := settings
	for _, key := range []string{"servers", "vnext"} {
		if servers, ok := settings[key].([]any); ok && len(servers) == 1 {
			account = object(servers[0])
			if users, ok := account["users"].([]any); ok && len(users) == 1 {
				account = object(users[0])
			}
		}
	}
	if kind == "vless" || kind == "vmess" {
		node["_uuid"] = value(account, "id")
	}
	if password := value(account, "password", "pass"); password != "" {
		node["_password"] = password
	}
	if username := value(account, "user"); username != "" {
		node["_username"] = username
	}
	label := value(raw, "_display_name", "tag")
	if label == "" {
		label = host
	}
	node["label"] = label
	link := url.URL{Scheme: "xray", Host: net.JoinHostPort(host, port), Fragment: label}
	decorateSubscriptionNode(node, link.String(), 0)
	return node, true, nil
}

// The core removed allowInsecure. A legacy flag accompanied by a valid
// certificate pin can be represented securely using the pin alone, as in the
// URI adapter. Never discard the flag without preserving certificate checks.
func normalizeNativePins(raw any) error {
	switch typed := raw.(type) {
	case map[string]any:
		for key, item := range typed {
			if strings.EqualFold(key, "allowInsecure") && on(item) {
				pin, err := normalizeCertificatePins(listValue(typed["pinnedPeerCertSha256"]))
				if err != nil || pin == "" {
					return invalidProtocol("Native Xray TLS")
				}
				typed["pinnedPeerCertSha256"] = pin
				delete(typed, key)
				continue
			}
			if err := normalizeNativePins(item); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := normalizeNativePins(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func unsafeNativeValue(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			switch strings.ToLower(key) {
			case "certificatefile", "keyfile", "privatekeyfile", "publickeyfile", "masterkeylog", "script", "interface", "mark", "tproxy", "customsockopt":
				return true
			}
			if strings.EqualFold(key, "allowInsecure") && on(item) && listValue(typed["pinnedPeerCertSha256"]) == "" {
				return true
			}
			if unsafeNativeValue(item) {
				return true
			}
		}
	case []any:
		for _, item := range typed {
			if unsafeNativeValue(item) {
				return true
			}
		}
	}
	return false
}
