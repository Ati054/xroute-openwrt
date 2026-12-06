package subscription

import (
	"bytes"
	"net/netip"
	"strconv"
	"strings"
)

// A client .conf is a connection, not permission to run wg-quick or change
// router interfaces. Import only the fields represented by the pinned core.
func wireGuardQuickNative(body []byte) (map[string]any, bool, error) {
	var first []byte
	for len(body) != 0 && len(first) == 0 {
		first, body = cutGraphLine(body)
		first, _, _ = bytes.Cut(first, []byte("#"))
		first = bytes.TrimSpace(first)
	}
	if !bytes.EqualFold(first, []byte("[Interface]")) {
		return nil, false, nil
	}
	failure := func() (map[string]any, bool, error) {
		return nil, true, &subscriptionParseError{
			code:    "wireguard_profile_settings",
			message: "WireGuard client profile is invalid or uses settings unavailable in this runtime.",
		}
	}
	settings := map[string]any{}
	peer := map[string]any{}
	seen := map[string]bool{}
	inPeer := false
	for len(body) != 0 {
		var row []byte
		row, body = cutGraphLine(body)
		row, _, _ = bytes.Cut(row, []byte("#"))
		line := strings.TrimSpace(string(row))
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "[Peer]") && !inPeer {
			inPeer = true
			continue
		}
		key, raw, valid := strings.Cut(line, "=")
		key, raw = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(raw)
		if !valid || raw == "" || (seen[key] && key != "address" && key != "dns" && key != "allowedips") {
			return failure()
		}
		seen[key] = true
		if inPeer {
			switch key {
			case "publickey":
				peer["publicKey"] = raw
			case "presharedkey":
				peer["preSharedKey"] = raw
			case "endpoint":
				peer["endpoint"] = raw
			case "allowedips":
				if !appendWGQuickAddresses(peer, "allowedIPs", raw) {
					return failure()
				}
			case "persistentkeepalive":
				if strings.EqualFold(raw, "off") {
					raw = "0"
				}
				seconds, err := strconv.ParseUint(raw, 10, 16)
				if err != nil {
					return failure()
				}
				peer["keepAlive"] = seconds
			default:
				return failure()
			}
			continue
		}
		switch key {
		case "privatekey":
			settings["secretKey"] = raw
		case "address", "dns":
			field := key
			if field == "dns" {
				field = "remoteDNS"
			}
			if !appendWGQuickAddresses(settings, field, raw) {
				return failure()
			}
		case "mtu":
			mtu, err := strconv.ParseUint(raw, 10, 16)
			if err != nil || mtu == 0 {
				return failure()
			}
			settings["mtu"] = mtu
		case "listenport":
			if raw != "0" {
				return failure()
			}
		default:
			return failure()
		}
	}
	if settings["secretKey"] == nil || settings["address"] == nil || peer["publicKey"] == nil || peer["endpoint"] == nil || peer["allowedIPs"] == nil {
		return failure()
	}
	settings["peers"] = []any{peer}
	return map[string]any{"protocol": "wireguard", "settings": settings}, true, nil
}

func appendWGQuickAddresses(config map[string]any, field, raw string) bool {
	var values []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		addr, addrErr := netip.ParseAddr(item)
		_, prefixErr := netip.ParsePrefix(item)
		validAddr := addrErr == nil && addr.Zone() == ""
		if field == "remoteDNS" && !validAddr ||
			field == "address" && !validAddr && prefixErr != nil ||
			field == "allowedIPs" && prefixErr != nil {
			return false
		}
		values = append(values, item)
	}
	previous, _ := config[field].([]string)
	config[field] = append(previous, values...)
	return true
}
