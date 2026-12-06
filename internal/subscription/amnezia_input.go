package subscription

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
)

// Amnezia client shares wrap a native connection profile in Qt qCompress.
// Import it through the same validation as an unwrapped profile.
func amneziaShareInput(text []byte) ([]byte, error) {
	const scheme = "vpn://"
	if len(text) < len(scheme) || !strings.EqualFold(string(text[:len(scheme)]), scheme) {
		return text, nil
	}
	compressed, err := decodeSubscriptionBase64(string(text[len(scheme):]))
	if err != nil || len(compressed) < 5 {
		return nil, invalidProtocol("Amnezia")
	}
	length := binary.BigEndian.Uint32(compressed[:4])
	if length == 0 || length > MaxFeedBytes {
		return nil, invalidProtocol("Amnezia")
	}
	stream := bytes.NewReader(compressed[4:])
	reader, err := zlib.NewReader(stream)
	if err != nil {
		return nil, invalidProtocol("Amnezia")
	}
	plain, readErr := io.ReadAll(io.LimitReader(reader, int64(length)+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || len(plain) != int(length) || stream.Len() != 0 {
		return nil, invalidProtocol("Amnezia")
	}
	root, err := outbounddefinition.Decode(plain)
	if err != nil {
		return nil, invalidProtocol("Amnezia")
	}
	selected := value(root, "defaultContainer")
	var protocol string
	switch selected {
	case "amnezia-xray":
		protocol = "xray"
	case "amnezia-wireguard":
		protocol = "wireguard"
	default:
		return nil, errStructuredUnsupported
	}
	containers, _ := root["containers"].([]any)
	var settings map[string]any
	for _, entry := range containers {
		container := object(entry)
		if value(container, "container") != selected {
			continue
		}
		if settings != nil || protocol == "wireguard" && (container["awg"] != nil || container["xray"] != nil) {
			return nil, invalidProtocol("Amnezia")
		}
		settings = object(container[protocol])
		if settings == nil {
			return nil, invalidProtocol("Amnezia")
		}
	}
	lastConfig, _ := settings["last_config"].(string)
	if protocol == "wireguard" {
		return amneziaWireGuardProfile(root, settings, lastConfig)
	}
	profile := connectionJSON([]byte(lastConfig))
	config, err := outbounddefinition.Decode(profile)
	if err != nil || config["outbounds"] == nil {
		return nil, invalidProtocol("Amnezia Xray")
	}
	return profile, nil
}

func amneziaWireGuardProfile(root, server map[string]any, lastConfig string) ([]byte, error) {
	failure := invalidProtocol("Amnezia WireGuard")
	for key := range server {
		switch key {
		case "last_config", "port", "cascade_endpoint", "cascade_port", "transport_proto", "subnet_address", "subnet_mask", "subnet_cidr", "isThirdPartyConfig":
		default:
			return nil, failure
		}
	}
	client, err := outbounddefinition.Decode([]byte(lastConfig))
	if err != nil {
		return nil, failure
	}
	// Older app versions stored AmneziaWG parameters in the same WireGuard
	// object. Allow only standard fields so a transformed profile cannot lose
	// the settings that distinguish it from plain WireGuard.
	for key := range client {
		switch key {
		case "config", "hostName", "port", "cascade_endpoint", "cascade_port", "client_ip", "client_priv_key", "client_pub_key", "server_pub_key", "psk_key", "clientId", "allowed_ips", "persistent_keep_alive", "mtu", "transport_proto":
		case "isObfuscationEnabled":
			if client[key] != false {
				return nil, failure
			}
		default:
			return nil, failure
		}
	}
	profile, _ := client["config"].(string)
	profile, valid := amneziaWireGuardDNS(profile, root)
	if !valid {
		return nil, failure
	}
	native, recognized, err := wireGuardQuickNative([]byte(profile))
	if !recognized || err != nil {
		return nil, failure
	}
	settings := object(native["settings"])
	peer := object(settings["peers"].([]any)[0])
	if !amneziaWireGuardEndpoint(server, client, subscriptionText(peer["endpoint"])) {
		return nil, failure
	}
	for key, expected := range map[string]any{
		"client_priv_key": settings["secretKey"],
		"server_pub_key":  peer["publicKey"],
		"psk_key":         peer["preSharedKey"],
	} {
		if raw, exists := client[key]; exists {
			secret, valid := raw.(string)
			if !valid || strings.TrimSpace(secret) != subscriptionText(expected) {
				return nil, failure
			}
		}
	}
	if !amneziaAllowedIPsMatch(client["allowed_ips"], peer["allowedIPs"].([]string)) {
		return nil, failure
	}
	for _, field := range []struct {
		name     string
		settings map[string]any
		key      string
	}{
		{"mtu", settings, "mtu"},
		{"persistent_keep_alive", peer, "keepAlive"},
	} {
		if _, exists := client[field.name]; !exists {
			continue
		}
		raw := value(client, field.name)
		if field.name == "persistent_keep_alive" && strings.EqualFold(raw, "off") {
			raw = "0"
		}
		number, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || field.name == "mtu" && number == 0 || field.settings[field.key] != nil && field.settings[field.key] != number {
			return nil, failure
		}
		field.settings[field.key] = number
	}
	if label := subscriptionText(root["description"]); label != "" {
		native["_display_name"] = label
	}
	return canonicalJSON(native)
}

// Connection shares can carry the template's DNS placeholders with the real
// addresses in the envelope. Only resolve placeholders in an INI DNS value.
func amneziaWireGuardDNS(profile string, root map[string]any) (string, bool) {
	if !strings.Contains(profile, "$PRIMARY_DNS") && !strings.Contains(profile, "$SECONDARY_DNS") {
		return profile, true
	}
	lines := strings.Split(profile, "\n")
	for index, line := range lines {
		line, _, _ = strings.Cut(line, "#")
		key, values, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "DNS") {
			continue
		}
		addresses := strings.Split(values, ",")
		resolved := addresses[:0]
		for _, address := range addresses {
			address = strings.TrimSpace(address)
			switch address {
			case "$PRIMARY_DNS":
				address = subscriptionText(root["dns1"])
			case "$SECONDARY_DNS":
				address = subscriptionText(root["dns2"])
				if root["dns2"] == nil || root["dns2"] == "" {
					continue
				}
			}
			parsed, err := netip.ParseAddr(address)
			if err != nil || parsed.Zone() != "" {
				return "", false
			}
			resolved = append(resolved, parsed.String())
		}
		lines[index] = "DNS = " + strings.Join(resolved, ", ")
	}
	return strings.Join(lines, "\n"), true
}

func amneziaWireGuardEndpoint(server, client map[string]any, endpoint string) bool {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return false
	}
	actualPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || actualPort == 0 {
		return false
	}
	matchPort := func(expected string) bool {
		number, err := strconv.ParseUint(expected, 10, 16)
		return err == nil && number == actualPort
	}
	matchHost := func(expected string) bool {
		expected = strings.TrimPrefix(strings.TrimSuffix(expected, "]"), "[")
		if addr, err := netip.ParseAddr(expected); err == nil {
			actual, err := netip.ParseAddr(host)
			return err == nil && addr == actual
		}
		return strings.EqualFold(strings.TrimSuffix(expected, "."), strings.TrimSuffix(host, "."))
	}
	// The official export writes the cascade as the effective Endpoint in the
	// INI. Verify both metadata copies before discarding their representation.
	var cascadeHost, cascadePort bool
	for _, profile := range []map[string]any{server, client} {
		if transport := value(profile, "transport_proto"); transport != "" && !strings.EqualFold(transport, "udp") {
			return false
		}
		if expected := value(profile, "cascade_endpoint"); expected != "" {
			if !matchHost(expected) {
				return false
			}
			cascadeHost = true
		}
		if expected := value(profile, "cascade_port"); expected != "" {
			if !matchPort(expected) {
				return false
			}
			cascadePort = true
		}
	}
	return (cascadeHost || value(client, "hostName") == "" || matchHost(value(client, "hostName"))) &&
		(cascadePort || value(client, "port") == "" || matchPort(value(client, "port")))
}

func amneziaAllowedIPsMatch(raw any, actual []string) bool {
	var items []string
	switch allowed := raw.(type) {
	case nil:
		return true
	case string: // Older exported profiles stored a comma-separated list.
		items = strings.Split(allowed, ",")
	case []any:
		for _, item := range allowed {
			items = append(items, subscriptionText(item))
		}
	default:
		return false
	}
	prefixes := make(map[netip.Prefix]bool, len(actual))
	for _, item := range actual {
		prefix, _ := netip.ParsePrefix(item) // Validated by wireGuardQuickNative.
		prefixes[prefix.Masked()] = true
	}
	for _, item := range items {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil || !prefixes[prefix.Masked()] {
			return false
		}
		delete(prefixes, prefix.Masked())
	}
	return len(prefixes) == 0
}
