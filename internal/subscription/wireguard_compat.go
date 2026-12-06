package subscription

import (
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func parseWireGuardLink(link string, index int) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil || u.User == nil || u.Path != "" && u.Path != "/" {
		return nil, invalidProtocol("WireGuard")
	}
	if _, hasPassword := u.User.Password(); hasPassword {
		return nil, invalidProtocol("WireGuard")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, invalidProtocol("WireGuard")
	}
	for key, values := range query {
		switch key {
		case "publickey", "address", "mtu", "reserved", "allowinsecure":
			if len(values) == 1 {
				continue
			}
		}
		return nil, errStructuredUnsupported
	}
	privateKey, privateErr := decodeSubscriptionBase64(u.User.Username())
	publicKey, publicErr := decodeSubscriptionBase64(query.Get("publickey"))
	if privateErr != nil || publicErr != nil || len(privateKey) != 32 || len(publicKey) != 32 {
		return nil, invalidProtocol("WireGuard")
	}
	name, _, _ := strings.Cut(u.Fragment, "?")
	profile := map[string]any{
		"type": "wireguard", "tag": name, "server": u.Hostname(), "server_port": u.Port(),
		"private_key": base64.StdEncoding.EncodeToString(privateKey), "peer_public_key": base64.StdEncoding.EncodeToString(publicKey),
		"local_address": query.Get("address"), "mtu": firstNonEmpty(query.Get("mtu"), "1500"),
	}
	if reserved := query.Get("reserved"); reserved != "" {
		var values []any
		for _, part := range strings.Split(reserved, ",") {
			n, err := strconv.ParseUint(part, 10, 8)
			if err != nil {
				return nil, invalidProtocol("WireGuard")
			}
			values = append(values, int(n))
		}
		profile["reserved"] = values
	}
	node, _, err := nativeStructuredNode(profile)
	if err != nil {
		return nil, err
	}
	setSubscriptionNodeID(node, index)
	return node, nil
}

// Translate userspace profiles without borrowing router interfaces, changing
// their allowed networks, or silently enabling a disabled transport.
func translateWireGuardProfile(raw map[string]any) (map[string]any, error) {
	mihomo := raw["private-key"] != nil
	privateField, addressField, hostField, portField := "private_key", "local_address", "server", "server_port"
	publicField, presharedField, allowedField, keepaliveField := "peer_public_key", "pre_shared_key", "allowed_ips", "persistent_keepalive_interval"
	baseFields := "type tag name _display_name private_key local_address address server server_port peer_public_key pre_shared_key allowed_ips peers reserved mtu network system system_interface"
	peerFields := "server server_port public_key pre_shared_key allowed_ips reserved persistent_keepalive_interval"
	if mihomo {
		privateField, hostField, portField = "private-key", "server", "port"
		publicField, presharedField, allowedField, keepaliveField = "public-key", "pre-shared-key", "allowed-ips", "persistent-keepalive"
		baseFields = "type tag name _display_name private-key ip ipv6 server port public-key pre-shared-key allowed-ips persistent-keepalive mtu reserved udp peers dns remote-dns-resolve"
		peerFields = "server port public-key pre-shared-key allowed-ips reserved persistent-keepalive"
		if udp, supplied := raw["udp"]; supplied && udp != true {
			return nil, errStructuredUnsupported
		}
	} else if raw["network"] != nil && raw["network"] != "" || raw["system"] != nil && raw["system"] != false || raw["system_interface"] != nil && raw["system_interface"] != false {
		return nil, errStructuredUnsupported
	}
	if !wireGuardProfileFields(raw, baseFields) {
		return nil, errStructuredUnsupported
	}
	peer := raw
	if raw["peers"] != nil {
		peers, ok := raw["peers"].([]any)
		if !ok || len(peers) != 1 {
			return nil, errStructuredUnsupported
		}
		peer = object(peers[0])
		if !mihomo {
			publicField = "public_key"
			if raw["address"] != nil {
				hostField, portField, addressField = "address", "port", "address"
				peerFields = "address port public_key pre_shared_key allowed_ips reserved persistent_keepalive_interval"
			}
		}
		if len(peer) == 0 || !wireGuardProfileFields(peer, peerFields) {
			return nil, errStructuredUnsupported
		}
	}
	address := strings.Split(listValue(raw[addressField]), ",")
	if mihomo {
		address = nil
		for _, key := range []string{"ip", "ipv6"} {
			if addr := value(raw, key); addr != "" {
				address = append(address, addr)
			}
		}
	}
	for _, local := range address {
		if _, err := netip.ParseAddr(local); err != nil {
			if _, err := netip.ParsePrefix(local); err != nil {
				return nil, invalidProtocol("WireGuard")
			}
		}
	}
	port, err := strconv.ParseUint(value(peer, portField), 10, 16)
	if len(address) == 0 || value(raw, privateField) == "" || value(peer, publicField) == "" || err != nil || port == 0 || !validReserveHost(value(peer, hostField)) {
		return nil, invalidProtocol("WireGuard")
	}
	convertedPeer := map[string]any{"endpoint": net.JoinHostPort(value(peer, hostField), strconv.FormatUint(port, 10)), "publicKey": value(peer, publicField)}
	if key := value(peer, presharedField); key != "" {
		convertedPeer["preSharedKey"] = key
	}
	if rawAllowed := peer[allowedField]; rawAllowed != nil {
		allowed := strings.Split(listValue(rawAllowed), ",")
		for _, network := range allowed {
			if _, err := netip.ParsePrefix(network); err != nil {
				return nil, invalidProtocol("WireGuard")
			}
		}
		convertedPeer["allowedIPs"] = allowed
	}
	if keepalive := value(peer, keepaliveField); keepalive != "" {
		seconds, err := strconv.ParseUint(keepalive, 10, 16)
		if err != nil {
			return nil, invalidProtocol("WireGuard")
		}
		convertedPeer["keepAlive"] = seconds
	}
	mtu := int64(1408)
	if value(raw, "mtu") != "" {
		mtu, err = strconv.ParseInt(value(raw, "mtu"), 10, 32)
		if err != nil || mtu < 0 {
			return nil, invalidProtocol("WireGuard")
		}
		if mtu == 0 {
			mtu = 1408
		}
	}
	settings := map[string]any{"secretKey": value(raw, privateField), "address": address, "mtu": mtu, "peers": []any{convertedPeer}}
	reserved := peer["reserved"]
	if reserved == nil {
		reserved = raw["reserved"]
	}
	if reserved != nil {
		if encoded, ok := reserved.(string); ok {
			b, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil || len(b) != 3 {
				return nil, invalidProtocol("WireGuard")
			}
		} else {
			values, ok := reserved.([]any)
			if !ok || len(values) != 3 {
				return nil, invalidProtocol("WireGuard")
			}
			for _, item := range values {
				if _, isString := item.(string); isString {
					return nil, invalidProtocol("WireGuard")
				}
				if _, err := strconv.ParseUint(textValue(item), 10, 8); err != nil {
					return nil, invalidProtocol("WireGuard")
				}
			}
		}
		settings["reserved"] = reserved
	}
	if raw["remote-dns-resolve"] == true {
		dns := strings.Split(listValue(raw["dns"]), ",")
		for _, resolver := range dns {
			if _, err := netip.ParseAddr(resolver); err != nil {
				return nil, errStructuredUnsupported
			}
		}
		settings["remoteDNS"] = dns
	} else if raw["dns"] != nil || raw["remote-dns-resolve"] != nil && raw["remote-dns-resolve"] != false {
		return nil, errStructuredUnsupported
	}
	return map[string]any{"protocol": "wireguard", "tag": value(raw, "tag", "name"), "_display_name": value(raw, "_display_name"), "settings": settings}, nil
}

func wireGuardProfileFields(raw map[string]any, fields string) bool {
	allowed := strings.Fields(fields)
	for name := range raw {
		if !slices.Contains(allowed, name) {
			return false
		}
	}
	return true
}
