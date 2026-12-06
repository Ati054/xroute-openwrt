package subscription

import (
	"bytes"
	"encoding/json"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

func canonicalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func cloneJSONObject(value map[string]any) map[string]any {
	result := make(map[string]any, len(value))
	for key, item := range value {
		result[key] = cloneJSONValue(item)
	}
	return result
}

func cloneJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneJSONObject(typed)
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = cloneJSONValue(item)
		}
		return result
	default:
		return value
	}
}

func subscriptionText(value any) string {
	text, _ := value.(string)
	return text
}

func subscriptionNodeProtocol(node map[string]any) string {
	protocol := subscriptionText(node["protocol"])
	if protocol == "" {
		protocol = "vless"
	}
	tls, _ := node["tls"].(map[string]any)
	reality, _ := tls["reality"].(map[string]any)
	if protocol == "vless" && reality != nil && reality["enabled"] != false {
		return "reality"
	}
	return protocol
}

func subscriptionTransport(node map[string]any) string {
	transport, _ := node["transport"].(map[string]any)
	kind := subscriptionText(transport["type"])
	if kind == "" {
		return "tcp"
	}
	return kind
}

// Parse uses the SB Gateway link parser and converts its normalized nodes into
// the OpenWrt client catalog. Credentials remain in memory for the later
// dedicated secret store; callers must never serialize them into public files.
func Parse(providerID string, body []byte, maxNodes int) ([]catalog.Node, error) {
	nodes, _, err := ParseWithStats(providerID, body, maxNodes)
	return nodes, err
}

func ParseWithStats(providerID string, body []byte, maxNodes int) ([]catalog.Node, ParseStats, error) {
	return ParseValidated(providerID, body, maxNodes, nil)
}

// ParseValidated checks each accepted connection before it consumes a catalog
// slot. A rejected core configuration cannot invalidate the other entries.
func ParseValidated(providerID string, body []byte, maxNodes int, validate func(catalog.Node) error) ([]catalog.Node, ParseStats, error) {
	var check func(map[string]any) error
	if validate != nil {
		check = func(raw map[string]any) error { return validate(catalogNode(providerID, raw)) }
	}
	normalized, stats, err := parseProxySubscriptionValidated(body, maxNodes, check)
	if err != nil {
		return nil, stats, err
	}
	result := make([]catalog.Node, 0, len(normalized))
	for _, raw := range normalized {
		result = append(result, catalogNode(providerID, raw))
	}
	return result, stats, nil
}

func catalogNode(providerID string, raw map[string]any) catalog.Node {
	settings := make(map[string]any)
	for _, key := range []string{"flow", "tls", "transport", "up_mbps", "down_mbps", "udp_hop", "obfs", "method", "security", "plugin", "native_outbound_sha256"} {
		if value, exists := raw[key]; exists {
			settings[key] = cloneJSONValue(value)
		}
	}
	credentials := make(map[string]string)
	for _, pair := range [][2]string{{"_uuid", "uuid"}, {"_password", "password"}, {"_obfs_password", "obfs_password"}, {"_username", "username"}, {"_native_outbound", "native_outbound"}} {
		if value := subscriptionText(raw[pair[0]]); value != "" {
			credentials[pair[1]] = value
		}
	}
	port, _ := raw["server_port"].(int)
	key := subscriptionText(raw[sip008ProviderKey])
	var providerIdentity, selectionIdentity string
	if key != "" {
		providerIdentity = sip008Identity(providerID, key)
		selectionIdentity = providerIdentity[:24]
	}
	return catalog.Node{
		ProviderID: providerID, ProviderIdentity: providerIdentity,
		CascadeExitUnsupported: settings["plugin"] != nil,
		SelectionIdentity:      selectionIdentity, Label: cleanLabel(subscriptionText(raw["label"])),
		Country: subscriptionText(raw["country"]), City: cleanLabel(subscriptionText(raw["city"])),
		Protocol: subscriptionText(raw["protocol"]), Transport: subscriptionTransport(raw),
		Server: subscriptionText(raw["server"]), Port: port, Settings: settings, Credentials: credentials,
	}
}
