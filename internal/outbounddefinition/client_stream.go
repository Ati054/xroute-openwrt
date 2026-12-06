package outbounddefinition

import (
	"errors"
	"fmt"
	"strings"
)

// ClientStream converts normalized client transport and TLS settings to Xray configuration.
func ClientStream(value map[string]any) (map[string]any, error) {
	stream := map[string]any{"network": "tcp", "sockopt": map[string]any{"domainStrategy": "UseIPv4"}}
	transport := streamObject(value["transport"])
	kind, _ := transport["type"].(string)
	switch kind {
	case "", "tcp":
		if transport["header_type"] == "http" {
			request := map[string]any{"path": []string{fallbackText(transport["path"], "/")}}
			if host := transportHost(transport); host != "" {
				request["headers"] = map[string]any{"Host": strings.Split(host, ",")}
			}
			stream["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": request}}
		}
	case "ws":
		settings := map[string]any{"path": fallbackText(transport["path"], "/")}
		if host := transportHost(transport); host != "" {
			settings["host"] = host
		}
		if headers := transportHeaders(transport); len(headers) > 0 {
			settings["headers"] = headers
		}
		stream["network"], stream["wsSettings"] = "ws", settings
	case "grpc":
		stream["network"], stream["grpcSettings"] = "grpc", map[string]any{"serviceName": fallbackText(transport["service_name"], "")}
	case "httpupgrade":
		settings := map[string]any{"path": fallbackText(transport["path"], "/")}
		if host := transportHost(transport); host != "" {
			settings["host"] = host
		}
		if headers := transportHeaders(transport); len(headers) > 0 {
			settings["headers"] = headers
		}
		stream["network"], stream["httpupgradeSettings"] = "httpupgrade", settings
	case "xhttp":
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{
			"mode": fallbackText(transport["mode"], "auto"), "host": fallbackText(transport["host"], ""),
			"path":  fallbackText(transport["path"], "/"),
			"extra": map[string]any{"xPaddingBytes": fallbackText(transport["x_padding_bytes"], "100-1000")},
		}
	default:
		return nil, fmt.Errorf("unsupported Xray transport %q", kind)
	}
	tls := streamObject(value["tls"])
	if tls["enabled"] != true {
		return stream, nil
	}
	if reality := streamObject(tls["reality"]); reality["enabled"] == true {
		fingerprint := fallbackText(streamObject(tls["utls"])["fingerprint"], "chrome")
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{
			"serverName": fallbackText(tls["server_name"], ""), "fingerprint": fingerprint,
			"password": fallbackText(reality["public_key"], ""), "shortId": fallbackText(reality["short_id"], ""),
		}
		return stream, nil
	}
	settings, err := ClientTLS(tls)
	if err != nil {
		return nil, err
	}
	stream["security"], stream["tlsSettings"] = "tls", settings
	return stream, nil
}

// ClientTLS converts normalized client TLS settings to Xray configuration.
func ClientTLS(tls map[string]any) (map[string]any, error) {
	if tls["insecure"] == true {
		return nil, errors.New("Xray TLS cannot disable certificate verification")
	}
	settings := map[string]any{"serverName": fallbackText(tls["server_name"], "")}
	for source, target := range map[string]string{
		"pinned_peer_cert_sha256":  "pinnedPeerCertSha256",
		"verify_peer_cert_by_name": "verifyPeerCertByName",
	} {
		if text := fallbackText(tls[source], ""); text != "" {
			settings[target] = text
		}
	}
	if fingerprint := fallbackText(streamObject(tls["utls"])["fingerprint"], ""); fingerprint != "" {
		settings["fingerprint"] = fingerprint
	}
	if alpn, ok := tls["alpn"].([]any); ok {
		settings["alpn"] = alpn
	}
	return settings, nil
}

func streamObject(value any) map[string]any {
	result, _ := value.(map[string]any)
	return result
}

func fallbackText(value any, fallback string) string {
	text, _ := value.(string)
	if text == "" {
		return fallback
	}
	return text
}

func transportHost(transport map[string]any) string {
	if host := fallbackText(transport["host"], ""); host != "" {
		return host
	}
	for key, value := range streamObject(transport["headers"]) {
		if strings.EqualFold(key, "host") {
			return fallbackText(value, "")
		}
	}
	return ""
}

func transportHeaders(transport map[string]any) map[string]any {
	headers := make(map[string]any)
	for key, value := range streamObject(transport["headers"]) {
		if !strings.EqualFold(key, "host") {
			headers[key] = value
		}
	}
	return headers
}
