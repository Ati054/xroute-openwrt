package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
)

// Only feeds that might contain a local Freedom reference need a look-ahead.
// This also allows a fresh router to load a compatible feed with Xray stopped.
func normalizeLegacyFragmentFeed(text []byte) ([]byte, error) {
	if !bytes.Contains(text, []byte(`"proxySettings"`)) && !bytes.Contains(text, []byte(`\u00`)) &&
		!(bytes.Contains(text, []byte(`"dialerProxy"`)) && bytes.Contains(text, []byte(`"freedom"`))) {
		return text, nil
	}
	root, err := outbounddefinition.DecodeValue(text)
	if err != nil {
		return nil, graphFailure("invalid-json")
	}
	items, ok := root.([]any)
	if !ok {
		items, ok = object(root)["outbounds"].([]any)
		if !ok {
			return text, nil
		}
	}
	budget := MaxFeedBytes
	normalized, changed, err := normalizeLegacyXrayOutbounds(items, &budget)
	if err != nil {
		return nil, err
	}
	for _, item := range normalized {
		profile := object(item)
		profileOutbounds, ok := profile["outbounds"].([]any)
		if !ok || value(profile, "protocol", "type") != "" {
			continue
		}
		converted, profileChanged, err := normalizeLegacyXrayProfile(profile, profileOutbounds, &budget)
		if err != nil {
			return nil, err
		}
		if profileChanged {
			profile["outbounds"] = converted
			changed = true
		}
	}
	if !changed {
		return text, nil
	}
	if top := object(root); top != nil {
		top["outbounds"] = normalized
		return canonicalJSON(top)
	}
	return canonicalJSON(normalized)
}

func normalizeLegacyXrayProfile(profile map[string]any, outbounds []any, budget *int) ([]any, bool, error) {
	converted, changed, err := normalizeLegacyXrayOutbounds(outbounds, budget)
	if err != nil {
		return nil, false, err
	}
	if changed {
		for _, key := range []string{"proxy-groups", "proxy-providers", "proxies", "endpoints"} {
			if profile[key] != nil {
				return nil, false, graphFailure("unsupported-legacy-profile")
			}
		}
	}
	return converted, changed, nil
}

// Fold private Freedom masks into every connection that uses them. Chains
// of real connections retain their local transit reference.
func normalizeLegacyXrayOutbounds(items []any, budget *int) ([]any, bool, error) {
	tagIndexes := make(map[string]int, len(items))
	for i, item := range items {
		if tag, _ := object(item)["tag"].(string); tag != "" {
			if _, exists := tagIndexes[tag]; exists {
				tagIndexes[tag] = -1
			} else {
				tagIndexes[tag] = i
			}
		}
	}
	var updated []any
	consumed := make(map[int]freedomMasks)
	for i, item := range items {
		out := object(item)
		link := object(out["proxySettings"])
		legacy := out["proxySettings"] != nil
		socket := object(object(out["streamSettings"])["sockopt"])
		tag, validTag := socket["dialerProxy"].(string)
		transportLayer := true
		if legacy {
			tag, validTag = link["tag"].(string)
			transportLayer = false
			if val, exists := link["transportLayer"]; exists {
				var ok bool
				transportLayer, ok = val.(bool)
				if !ok {
					return nil, false, graphFailure("unsupported-legacy-proxy-settings")
				}
			}
			if !onlyLegacyFragmentKeys(link, "tag", "transportLayer") || socket["dialerProxy"] != nil {
				return nil, false, graphFailure("unsupported-legacy-proxy-settings")
			}
		}
		index, exists := tagIndexes[tag]
		if !validTag || !exists || index < 0 || index == i {
			if legacy {
				return nil, false, graphFailure("legacy-proxy-settings-removed")
			}
			continue // Graph validation reports unresolved native references.
		}
		helper := object(items[index])
		var migrated map[string]any
		if isFreedomMaskHelper(helper) {
			masks, ok := consumed[index]
			if !ok {
				masks, ok = readFreedomMasks(helper)
				if !ok {
					return nil, false, graphFailure("unsupported-legacy-fragment")
				}
				consumed[index] = masks
			}
			*budget -= masks.size
			if *budget < 0 {
				return nil, false, graphFailure("fragment-expansion-limit")
			}
			migrated, ok = applyFreedomMasks(out, masks, legacy, transportLayer)
			if !ok {
				return nil, false, graphFailure("unsupported-legacy-fragment")
			}
		} else if legacy {
			var ok bool
			migrated, ok = applyLegacyDetour(out, helper, tag, transportLayer)
			if !ok {
				return nil, false, graphFailure("unsupported-legacy-proxy-settings")
			}
		} else {
			continue
		}
		if updated == nil {
			updated = append([]any(nil), items...)
		}
		updated[i] = migrated
	}
	if updated == nil {
		return items, false, nil
	}
	active := make([]any, 0, len(updated)-len(consumed))
	for i, item := range updated {
		if _, folded := consumed[i]; !folded {
			active = append(active, item)
		}
	}
	return active, true, nil
}

type freedomMasks struct {
	mask, socket map[string]any
	size         int
}

func isFreedomMaskHelper(helper map[string]any) bool {
	config := object(helper["settings"])
	return helper["protocol"] == "freedom" && (config["fragment"] != nil || config["noises"] != nil ||
		object(helper["streamSettings"])["finalmask"] != nil)
}

func readFreedomMasks(helper map[string]any) (freedomMasks, bool) {
	var result freedomMasks
	if !onlyLegacyFragmentKeys(helper, "tag", "protocol", "settings", "streamSettings", "targetStrategy", "domainStrategy") || unsafeNativeValue(helper) {
		return result, false
	}
	config, ok := legacyFragmentObject(helper, "settings")
	if !ok || !onlyLegacyFragmentKeys(config, "fragment", "noises", "domainStrategy", "targetStrategy") {
		return result, false
	}
	stream, ok := legacyFragmentObject(helper, "streamSettings")
	if !ok || !onlyLegacyFragmentKeys(stream, "sockopt", "finalmask", "network", "method", "security", "rawSettings", "tcpSettings") ||
		!plainLegacyRawSettings(stream, "rawSettings") || !plainLegacyRawSettings(stream, "tcpSettings") {
		return result, false
	}
	for _, key := range []string{"network", "method", "security"} {
		if v, present := stream[key]; present {
			name, ok := v.(string)
			if !ok || name != "" && (key == "security" && !strings.EqualFold(name, "none") ||
				key != "security" && !slices.Contains([]string{"raw", "tcp"}, strings.ToLower(name))) {
				return result, false
			}
		}
	}
	socket, ok := legacyFragmentObject(stream, "sockopt")
	if !ok || !onlyLegacyFragmentKeys(socket, "domainStrategy", "tcpKeepAliveIdle", "tcpKeepAliveInterval", "tcpNoDelay", "TcpNoDelay", "tcpFastOpen") {
		return result, false
	}
	result.socket = make(map[string]any, len(socket)+1)
	for key, val := range socket {
		switch key {
		case "tcpNoDelay", "TcpNoDelay":
			// The pinned core has no TCP_NODELAY socket option.
			if _, ok := val.(bool); !ok {
				return result, false
			}
			continue
		case "tcpFastOpen":
			switch n := val.(type) {
			case bool:
			case json.Number:
				if _, err := strconv.ParseInt(string(n), 10, 32); err != nil {
					return result, false
				}
			default:
				return result, false
			}
		}
		result.socket[key] = val
	}
	strategy, ok := freedomSocketStrategy(helper, config, socket)
	if !ok {
		return result, false
	}
	if strategy != "" {
		result.socket["domainStrategy"] = strategy
	}
	native, ok := legacyFragmentObject(stream, "finalmask")
	if !ok || !onlyLegacyFragmentKeys(native, "tcp", "udp") {
		return result, false
	}
	result.mask = make(map[string]any, 2)
	for key, val := range native {
		entries, ok := val.([]any)
		if !ok {
			return result, false
		}
		for _, entry := range entries {
			mask := object(entry)
			if value(mask, "type") == "" || !onlyLegacyFragmentKeys(mask, "type", "settings") {
				return result, false
			}
		}
		if len(entries) > 0 {
			result.mask[key] = entries
		}
	}
	if config["fragment"] != nil {
		settings, ok := legacyFragmentMask(object(config["fragment"]))
		if !ok || result.mask["tcp"] != nil {
			return result, false
		}
		result.mask["tcp"] = []any{map[string]any{"type": "fragment", "settings": settings}}
	}
	if config["noises"] != nil {
		noises, ok := legacyNoiseItems(config["noises"])
		if !ok || len(noises) != 0 && result.mask["udp"] != nil {
			return result, false
		}
		if len(noises) != 0 {
			result.mask["udp"] = []any{map[string]any{"type": "noise", "settings": map[string]any{"noise": noises}}}
		}
	}
	body, err := canonicalJSON([]any{result.socket, result.mask})
	result.size = len(body)
	return result, err == nil && len(result.mask) != 0
}

func freedomSocketStrategy(helper, config, socket map[string]any) (string, bool) {
	for _, params := range []map[string]any{helper, config, socket} {
		for _, key := range []string{"targetStrategy", "domainStrategy"} {
			if v, exists := params[key]; exists {
				strategy, ok := v.(string)
				if !ok || !slices.Contains([]string{"", "asis", "useip", "useipv4", "useipv6", "useipv4v6", "useipv6v4",
					"forceip", "forceipv4", "forceipv6", "forceipv4v6", "forceipv6v4"}, strings.ToLower(strategy)) {
					return "", false
				}
			}
		}
	}
	for _, strategy := range []string{value(helper, "targetStrategy"), value(config, "targetStrategy", "domainStrategy"),
		value(socket, "domainStrategy"), value(helper, "domainStrategy")} {
		if strategy != "" && !strings.EqualFold(strategy, "AsIs") {
			return strategy, true
		}
	}
	return "", true
}

func applyFreedomMasks(out map[string]any, masks freedomMasks, legacy, transportLayer bool) (map[string]any, bool) {
	if !legacyTransitProtocol(value(out, "protocol")) || !transportLayer && value(out, "protocol") != "vless" {
		return nil, false
	}
	stream, ok := legacyFragmentObject(out, "streamSettings")
	if !ok {
		return nil, false
	}
	network := strings.ToLower(value(stream, "method", "network"))
	security := strings.ToLower(value(stream, "security"))
	if !transportLayer && (!slices.Contains([]string{"", "raw", "tcp"}, network) || (security != "tls" && security != "reality") ||
		!plainLegacyRawSettings(stream, "rawSettings") || !plainLegacyRawSettings(stream, "tcpSettings")) {
		return nil, false
	}
	via, hasVia := out["sendThrough"]
	if out["dialer-proxy"] != nil || out["detour"] != nil || (hasVia && via != "") {
		return nil, false
	}
	sockopt, ok := legacyFragmentObject(stream, "sockopt")
	if !ok || !transportLayer && len(sockopt) != 0 {
		return nil, false
	}
	mask, ok := legacyFragmentObject(stream, "finalmask")
	if !ok || !transportLayer && len(mask) != 0 {
		return nil, false
	}
	socket := cloneJSONObject(sockopt)
	if !legacy {
		// DialSystem redirects before configuring the socket. Only the helper's
		// socket receives the TCP tuning. Address selection precedes redirect.
		if !onlyLegacyFragmentKeys(socket, "dialerProxy", "domainStrategy", "tcpKeepAliveIdle", "tcpKeepAliveInterval",
			"tcpNoDelay", "TcpNoDelay", "tcpFastOpen") {
			return nil, false
		}
		for _, key := range []string{"dialerProxy", "tcpKeepAliveIdle", "tcpKeepAliveInterval", "tcpNoDelay", "TcpNoDelay", "tcpFastOpen"} {
			delete(socket, key)
		}
	}
	for key, val := range masks.socket {
		if existing, present := socket[key]; present {
			if key == "domainStrategy" {
				mode, ok := existing.(string)
				if !ok || mode != "" && !strings.EqualFold(mode, "AsIs") && !strings.EqualFold(mode, val.(string)) {
					return nil, false
				}
			} else if !sameLegacySocketValue(existing, val) {
				return nil, false
			}
		}
		socket[key] = val
	}
	newMask := cloneJSONObject(mask)
	for key, entries := range masks.mask {
		if newMask[key] != nil {
			return nil, false
		}
		newMask[key] = entries
	}
	converted := maps.Clone(out)
	newStream := cloneJSONObject(stream)
	if !transportLayer {
		// Old application-layer TLS used Go's tls.Client. REALITY uses its
		// own configuration and must keep the exported fingerprint.
		if !normalizeLegacyRawStream(newStream) {
			return nil, false
		}
	}
	newStream["finalmask"] = newMask
	if len(socket) > 0 {
		newStream["sockopt"] = socket
	} else {
		delete(newStream, "sockopt")
	}
	converted["streamSettings"] = newStream
	delete(converted, "proxySettings")
	return converted, true
}

func sameLegacySocketValue(left, right any) bool {
	switch v := right.(type) {
	case bool:
		return left == v
	case json.Number:
		return left == v
	default:
		return false
	}
}

func applyLegacyDetour(out, transit map[string]any, tag string, transportLayer bool) (map[string]any, bool) {
	if !legacyTransitProtocol(value(out, "protocol")) || !legacyTransitProtocol(value(transit, "protocol")) {
		return nil, false
	}
	stream, ok := legacyFragmentObject(out, "streamSettings")
	if !ok || out["detour"] != nil || out["dialer-proxy"] != nil {
		return nil, false
	}
	socket, ok := legacyFragmentObject(stream, "sockopt")
	if !ok || socket["dialerProxy"] != nil {
		return nil, false
	}
	converted := cloneJSONObject(out)
	newStream := cloneJSONObject(object(converted["streamSettings"]))
	if !transportLayer {
		// Only the raw stream has the same framing as a legacy dispatch.
		// Other transports used to be skipped entirely by that branch.
		if !plainLegacyDetour(out, stream, socket) || !normalizeLegacyRawStream(newStream) {
			return nil, false
		}
	}
	newSocket := cloneJSONObject(socket)
	newSocket["dialerProxy"] = tag
	newStream["sockopt"] = newSocket
	converted["streamSettings"] = newStream
	delete(converted, "proxySettings")
	return converted, true
}

func legacyTransitProtocol(protocol string) bool {
	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "masque", "hysteria":
		return true
	default:
		return false
	}
}

func plainLegacyDetour(out, stream, socket map[string]any) bool {
	switch value(out, "protocol") {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
	default:
		return false
	}
	return slices.Contains([]string{"", "raw", "tcp"}, strings.ToLower(value(stream, "method", "network"))) &&
		slices.Contains([]string{"", "none", "tls", "reality"}, strings.ToLower(value(stream, "security"))) &&
		len(socket) == 0 && stream["finalmask"] == nil &&
		plainLegacyRawSettings(stream, "rawSettings") && plainLegacyRawSettings(stream, "tcpSettings")
}

func normalizeLegacyRawStream(stream map[string]any) bool {
	if tls := object(stream["tlsSettings"]); tls != nil {
		if fingerprint, exists := tls["fingerprint"]; exists {
			if _, ok := fingerprint.(string); !ok {
				return false
			}
			delete(tls, "fingerprint")
		}
	}
	delete(stream, "tcpSettings")
	delete(stream, "rawSettings")
	return true
}

func plainLegacyRawSettings(stream map[string]any, key string) bool {
	settings, ok := legacyFragmentObject(stream, key)
	if !ok || !onlyLegacyFragmentKeys(settings, "header", "acceptProxyProtocol") {
		return false
	}
	if enable, exists := settings["acceptProxyProtocol"]; exists && enable != false {
		return false
	}
	header, exists := settings["header"]
	return !exists || (object(header)["type"] == "none" && len(object(header)) == 1)
}

func legacyFragmentObject(parent map[string]any, key string) (map[string]any, bool) {
	if item, exists := parent[key]; exists {
		result := object(item)
		return result, result != nil
	}
	return nil, true
}

func onlyLegacyFragmentKeys(fields map[string]any, names ...string) bool {
	for key := range fields {
		if !slices.Contains(names, key) {
			return false
		}
	}
	return true
}

func legacyFragmentMask(fragment map[string]any) (map[string]any, bool) {
	if fragment == nil || !onlyLegacyFragmentKeys(fragment, "packets", "length", "interval", "maxSplit") {
		return nil, false
	}
	packets := ""
	if raw, exists := fragment["packets"]; exists {
		var ok bool
		packets, ok = raw.(string)
		if !ok {
			return nil, false
		}
		packets = strings.ToLower(packets)
		if packets != "" && packets != "tlshello" {
			if _, ok := legacyFragmentRange(packets, true); !ok {
				return nil, false
			}
		}
	}
	settings := map[string]any{"packets": packets}
	for _, field := range []struct {
		legacy, current string
		positive        bool
	}{{"length", "length", true}, {"interval", "delay", false}, {"maxSplit", "maxSplit", false}} {
		raw, exists := fragment[field.legacy]
		if !exists && field.legacy == "maxSplit" {
			continue
		}
		text, ok := legacyFragmentRange(raw, field.positive)
		if !ok {
			return nil, false
		}
		settings[field.current] = text
	}
	return settings, true
}

func legacyNoiseItems(raw any) ([]any, bool) {
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	items := make([]any, 0, len(list))
	for _, raw := range list {
		old := object(raw)
		kind, packet := value(old, "type"), value(old, "packet")
		applyTo, ok := old["applyTo"].(string)
		if !onlyLegacyFragmentKeys(old, "type", "packet", "delay", "applyTo") ||
			old["applyTo"] != nil && (!ok || !slices.Contains([]string{"", "ip", "all"}, strings.ToLower(applyTo))) {
			return nil, false // Native declarative noise has no address-family filter.
		}
		if _, ok := old["packet"].(string); !ok {
			return nil, false
		}
		packet = strings.TrimSpace(packet)
		item := make(map[string]any, 3)
		switch kind {
		case "rand":
			rangeText, ok := legacyFragmentRange(packet, true)
			if !ok {
				return nil, false
			}
			item["rand"] = rangeText
		case "base64":
			decoded, err := base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(packet))
			if err != nil {
				return nil, false
			}
			item["type"], item["packet"] = kind, base64.StdEncoding.EncodeToString(decoded)
		case "str", "hex":
			item["type"], item["packet"] = kind, packet
		default:
			return nil, false
		}
		if delay, present := old["delay"]; present && delay != nil {
			var ok bool
			item["delay"], ok = legacyFragmentRange(delay, false)
			if !ok {
				return nil, false
			}
		}
		items = append(items, item)
	}
	return items, true
}

func legacyFragmentRange(raw any, positive bool) (string, bool) {
	var text string
	switch v := raw.(type) {
	case string:
		text = v
	case json.Number:
		text = string(v)
	default:
		return "", false
	}
	left, right, ranged := strings.Cut(text, "-")
	if !ranged {
		right = left
	}
	for _, part := range []string{left, right} {
		n, err := strconv.ParseUint(part, 10, 31)
		if err != nil || (positive && n == 0) {
			return "", false
		}
	}
	return text, true
}
