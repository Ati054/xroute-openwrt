package outbounddefinition

import (
	"encoding/base64"
	"strconv"
	"strings"
)

func validVLESSSettings(value any) bool {
	settings := streamObject(value)
	if !validVLESSAccount(settings) {
		return false
	}
	servers, _ := settings["vnext"].([]any)
	for _, server := range servers {
		users, _ := streamObject(server)["users"].([]any)
		for _, user := range users {
			if !validVLESSAccount(streamObject(user)) {
				return false
			}
		}
	}
	return true
}

func validVLESSAccount(account map[string]any) bool {
	raw, exists := account["encryption"]
	if !exists || raw == nil {
		return true
	}
	text, ok := raw.(string)
	if !ok {
		return false
	}
	if text == "" || text == "none" {
		return true
	}
	parts := strings.Split(text, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return false
	}
	if (parts[1] != "native" && parts[1] != "xorpub" && parts[1] != "random") || (parts[2] != "0rtt" && parts[2] != "1rtt") {
		return false
	}
	// The pinned core splits leading padding from the key material. Require
	// valid padding before the first key and at least one complete public key.
	keys := 0
	for _, part := range parts[3:] {
		if len(part) < 20 {
			segments := strings.Split(part, "-")
			if keys != 0 || len(segments) != 3 {
				return false
			}
			for _, segment := range segments {
				if _, err := strconv.ParseUint(segment, 10, 31); err != nil {
					return false
				}
			}
			continue
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || len(decoded) != 32 && len(decoded) != 1184 {
			return false
		}
		keys++
	}
	return keys != 0
}
