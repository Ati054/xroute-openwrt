package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"strings"
)

// Translate the explicit config list only. DNS discovery and filesystem-based
// ECH settings depend on the source client's resolver and local files.
func structuredECH(kind string, raw, tls map[string]any) (string, error) {
	mihomo := object(raw["ech-opts"])
	singbox := object(tls["ech"])
	if len(mihomo) != 0 && len(singbox) != 0 {
		return "", errStructuredUnsupported
	}
	var config []byte
	switch {
	case on(mihomo["enable"]):
		for field := range mihomo {
			if field != "enable" && field != "config" {
				return "", errStructuredUnsupported
			}
		}
		var err error
		config, err = base64.StdEncoding.DecodeString(value(mihomo, "config"))
		if err != nil {
			return "", errStructuredUnsupported
		}
	case on(singbox["enabled"]):
		for field := range singbox {
			if field != "enabled" && field != "config" {
				return "", errStructuredUnsupported
			}
		}
		var text string
		switch v := singbox["config"].(type) {
		case string:
			text = v
		case []any:
			var lines []string
			for _, line := range v {
				s, ok := line.(string)
				if !ok {
					return "", errStructuredUnsupported
				}
				lines = append(lines, s)
			}
			text = strings.Join(lines, "\n")
		}
		block, tail := pem.Decode([]byte(strings.TrimSpace(text)))
		if block == nil || block.Type != "ECH CONFIGS" || len(bytes.TrimSpace(tail)) != 0 {
			return "", errStructuredUnsupported
		}
		config = block.Bytes
	default:
		return "", nil
	}
	if kind != "vless" || !validECHConfigList(config) {
		return "", errStructuredUnsupported
	}
	return base64.StdEncoding.EncodeToString(config), nil
}

func validECHConfigList(config []byte) bool {
	return len(config) >= 6 && int(binary.BigEndian.Uint16(config)) == len(config)-2
}
