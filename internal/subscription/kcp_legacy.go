package subscription

import "strings"

// Legacy Xray applied packet security first and then the optional header.
// Xray 26 reproduces those wire formats as separate ordered UDP masks.
func normalizeLegacyKCP(stream map[string]any) error {
	network := strings.ToLower(value(stream, "method", "network"))
	if network != "kcp" && network != "mkcp" {
		return nil
	}
	var settings map[string]any
	var settingsSeen bool
	for name, candidate := range stream {
		if !strings.EqualFold(name, "kcpSettings") {
			continue
		}
		if settingsSeen || candidate != nil && object(candidate) == nil {
			return invalidProtocol("mKCP")
		}
		settings = object(candidate)
		settingsSeen = true
	}
	seed, seedField, err := legacyKCPField(settings, "seed")
	if err != nil {
		return err
	}
	header, headerField, err := legacyKCPField(settings, "header")
	if err != nil {
		return err
	}
	if seed == nil && header == nil {
		return nil
	}
	securityMask := map[string]any{}
	if seed != nil {
		text, ok := seed.(string)
		// Old Xray used AES even with a non-null empty seed. The new mask
		// gives an empty value XOR semantics, so that case cannot migrate.
		if !ok || text == "" {
			return invalidProtocol("mKCP seed")
		}
		securityMask["value"] = text
	}
	masks := []any{legacyKCPMask(securityMask)}
	if header != nil {
		parsed, err := legacyKCPHeader(header)
		if err != nil {
			return err
		}
		if parsed != nil {
			masks = append(masks, legacyKCPMask(parsed))
		}
	}
	finalMask := object(stream["finalmask"])
	if finalMask == nil {
		if stream["finalmask"] != nil {
			return invalidProtocol("mKCP FinalMask")
		}
		finalMask = map[string]any{}
	}
	if raw := finalMask["udp"]; raw != nil {
		current, ok := raw.([]any)
		if !ok || len(current) != 0 {
			// Legacy fields and explicit UDP masks do not describe one
			// unambiguous layer order.
			return invalidProtocol("mKCP FinalMask")
		}
	}
	finalMask["udp"] = masks
	stream["finalmask"] = finalMask
	delete(settings, seedField)
	delete(settings, headerField)
	return nil
}

func legacyKCPField(settings map[string]any, field string) (any, string, error) {
	var value any
	var key string
	for name, item := range settings {
		if strings.EqualFold(name, field) {
			if key != "" {
				return nil, "", invalidProtocol("mKCP")
			}
			value, key = item, name
		}
	}
	return value, key, nil
}

func legacyKCPHeader(raw any) (map[string]any, error) {
	options := object(raw)
	kind, ok := options["type"].(string)
	if !ok {
		return nil, invalidProtocol("mKCP header")
	}
	kind = strings.ToLower(kind)
	if kind == "wechat-video" {
		kind = "wechat"
	}
	for field := range options {
		if field != "type" && (kind != "dns" || field != "domain") {
			return nil, invalidProtocol("mKCP header")
		}
	}
	switch kind {
	case "none":
		return nil, nil
	case "dns":
		mask := map[string]any{"header": kind}
		if domain := options["domain"]; domain != nil {
			name, ok := domain.(string)
			if !ok || name != "" && (len(name) > 253 || !reserveHostPattern.MatchString(name)) {
				return nil, invalidProtocol("mKCP DNS header")
			}
			if name != "" {
				mask["value"] = name
			}
		}
		return mask, nil
	case "dtls", "srtp", "utp", "wechat", "wireguard":
		return map[string]any{"header": kind}, nil
	default:
		return nil, invalidProtocol("mKCP header")
	}
}

func legacyKCPMask(settings map[string]any) map[string]any {
	return map[string]any{"type": "mkcp-legacy", "settings": settings}
}
