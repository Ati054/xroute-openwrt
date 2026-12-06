package sip003

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var pluginHost = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
var errOutbound = errors.New("invalid Shadowsocks plugin outbound")

// ParseFields validates a plugin name provided separately from its options.
func ParseFields(name, options string) (Config, error) {
	switch name {
	case "v2ray-plugin", "obfs-local", "simple-obfs":
		return Parse(name + ";" + options)
	default:
		return Config{}, errOutbound
	}
}

type Outbound struct {
	Config Config
	Host   string
	Port   int
}

func (p Outbound) OuterUDP() bool {
	parts, _ := splitOptions(p.Config.Options)
	return p.Config.Name == "v2ray-plugin" && slices.Contains(parts, "mode=quic")
}

// ContainsMetadata discovers private plugin markers, including markers nested
// in an untrusted native document. Such documents cannot invoke helpers.
func ContainsMetadata(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if strings.EqualFold(key, Metadata) || ContainsMetadata(item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if ContainsMetadata(item) {
				return true
			}
		}
	}
	return false
}

// DescribeOutbound checks the exact private envelope accepted by the manager.
// The helper forwards the Shadowsocks TCP byte stream; independent stream
// wrappers and Xray detours cannot be attached to its outbound socket.
func DescribeOutbound(out map[string]any) (Outbound, bool, error) {
	var result Outbound
	raw, exists := out[Metadata]
	if !exists {
		if ContainsMetadata(out) {
			return result, true, errOutbound
		}
		return result, false, nil
	}
	if out["protocol"] != "shadowsocks" || !onlyKeys(out, "tag", "protocol", "settings", "streamSettings", Metadata) {
		return result, true, errOutbound
	}
	meta, ok := raw.(map[string]any)
	if !ok || !onlyKeys(meta, "name", "options") {
		return result, true, errOutbound
	}
	name, ok := meta["name"].(string)
	options, optionsOK := meta["options"].(string)
	if !ok || !optionsOK {
		return result, true, errOutbound
	}
	config, err := ParseFields(name, options)
	if err != nil {
		return result, true, errOutbound
	}
	settings, ok := out["settings"].(map[string]any)
	if !ok || !onlyKeys(settings, "address", "port", "method", "password") {
		return result, true, errOutbound
	}
	host, _ := settings["address"].(string)
	port := endpointPort(settings["port"])
	address, ipErr := netip.ParseAddr(host)
	if port == 0 || (ipErr == nil && address.Zone() != "") ||
		(ipErr != nil && (len(host) > 253 || !pluginHost.MatchString(host))) {
		return result, true, errOutbound
	}
	if raw, exists := out["streamSettings"]; exists {
		stream, ok := raw.(map[string]any)
		if !ok || !onlyKeys(stream, "network", "sockopt") || (stream["network"] != "tcp" && stream["network"] != "raw") {
			return result, true, errOutbound
		}
		if raw, exists := stream["sockopt"]; exists {
			socket, ok := raw.(map[string]any)
			if !ok || !onlyKeys(socket, "domainStrategy") || socket["domainStrategy"] != "UseIPv4" {
				return result, true, errOutbound
			}
		}
	}
	return Outbound{Config: config, Host: host, Port: port}, true, nil
}

func onlyKeys(values map[string]any, keys ...string) bool {
	for key := range values {
		if !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

func endpointPort(value any) int {
	switch v := value.(type) {
	case int:
		if v >= 1 && v <= 65535 {
			return v
		}
	case float64:
		if v >= 1 && v <= 65535 && v == float64(int(v)) {
			return int(v)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 1 && n <= 65535 {
			return int(n)
		}
	}
	return 0
}

// PreparedEndpoint accepts only the private helper socket and no marker.
func PreparedEndpoint(out map[string]any) bool {
	settings, _ := out["settings"].(map[string]any)
	return !ContainsMetadata(out) && settings["address"] == "127.0.0.1" && endpointPort(settings["port"]) != 0
}
