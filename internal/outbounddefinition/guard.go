// Package outbounddefinition checks the JSON boundary shared by private
// catalog definitions and executable Xray paths. It does not dial the network.
package outbounddefinition

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

var ErrInvalid = errors.New("outbound definition: invalid or ambiguous data")

// These fields are interpreted by typed Xray structs or by path admission.
// encoding/json accepts their case aliases; a map-based admission check must
// not silently see a different configuration from the typed core decoder.
var canonicalKeys = func() map[string]string {
	m := map[string]string{}
	for _, s := range []string{"tag", "protocol", "settings", "streamSettings", "sockopt", "dialerProxy", "proxySettings", "downloadSettings", "xhttpSettings", "splithttpSettings", "extra", "mux", "flow", "port", "address", "network", "method", "enabled", "xudpConcurrency", "xudpProxyUDP443", "concurrency", "tlsSettings", "alpn", "peers", "endpoint", "vnext", "users", "servers", "finalmask", "interface", "mark", "sendThrough", "encryption", "_xroute_path", "root", "dependencies", "definition"} {
		m[strings.ToLower(s)] = s
	}
	return m
}()

// Decode rejects duplicate keys before a map can overwrite them. The depth
// bound protects this parser's stack; callers separately bound document bytes.
func Decode(body []byte) (map[string]any, error) {
	v, err := DecodeValue(body)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, ErrInvalid
	}
	if protocol, _ := m["protocol"].(string); strings.EqualFold(protocol, "vless") && !validVLESSSettings(m["settings"]) {
		return nil, ErrInvalid
	}
	return m, nil
}

func DecodeValue(body []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	v, err := read(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return v, nil
}

func read(d *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, ErrInvalid
	}
	t, err := d.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	if delimiter, ok := t.(json.Delim); ok {
		switch delimiter {
		case '{':
			m := map[string]any{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return nil, ErrInvalid
				}
				name, ok := key.(string)
				if !ok {
					return nil, ErrInvalid
				}
				if _, duplicate := m[name]; duplicate {
					return nil, ErrInvalid
				}
				if canonical, known := canonicalKeys[strings.ToLower(name)]; known && canonical != name {
					return nil, ErrInvalid
				}
				value, err := read(d, depth+1)
				if err != nil {
					return nil, err
				}
				m[name] = value
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return nil, ErrInvalid
			}
			return m, nil
		case '[':
			var a []any
			for d.More() {
				v, err := read(d, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return nil, ErrInvalid
			}
			return a, nil
		default:
			return nil, ErrInvalid
		}
	}
	return t, nil
}

// References covers nested StreamConfig values too (XHTTP downloadSettings,
// including extra.downloadSettings). Removed proxySettings is never translated
// into a socket detour with different semantics.
func References(value any) ([]string, error) {
	var refs []string
	queue := []any{value}
	for len(queue) > 0 {
		v := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		switch m := v.(type) {
		case map[string]any:
			for key, item := range m {
				if key == "proxySettings" {
					return nil, ErrInvalid
				}
				if key == "dialerProxy" {
					s, ok := item.(string)
					if !ok {
						return nil, ErrInvalid
					}
					if s != "" {
						refs = append(refs, s)
					}
				}
				queue = append(queue, item)
			}
		case []any:
			queue = append(queue, m...)
		}
	}
	return refs, nil
}

// UsesLocalXDrive checks the storage configuration independently of which
// transport alias selects it. Xray also accepts XDRIVE inside nested streams.
func UsesLocalXDrive(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			if strings.EqualFold(key, "xdriveSettings") {
				settings, _ := item.(map[string]any)
				for name, option := range settings {
					service, _ := option.(string)
					if strings.EqualFold(name, "service") && service == "local" {
						return true
					}
				}
			}
			if UsesLocalXDrive(item) {
				return true
			}
		}
	case []any:
		for _, item := range typed {
			if UsesLocalXDrive(item) {
				return true
			}
		}
	}
	return false
}
