package subscription

import (
	"context"

	yaml "go.yaml.in/yaml/v3"
)

func boundedGraphYAMLField(node *yaml.Node) bool {
	entries := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		entries = node.Content
	}
	for _, entry := range entries {
		count := 0
		if !boundedYAMLNode(entry, 0, &count, map[*yaml.Node]bool{}) {
			return false
		}
	}
	return true
}

// Treat a written inline payload like the top-level proxy list. An alias of
// a whole provider or payload keeps the ordinary bound on alias expansion.
func boundedInlineProviderYAML(node *yaml.Node) bool {
	if node.Kind != yaml.MappingNode {
		count := 0
		return boundedYAMLNode(node, 0, &count, map[*yaml.Node]bool{})
	}
	for i := 1; i < len(node.Content); i += 2 {
		provider := node.Content[i]
		metadataNodes := 0
		if !boundedYAMLNode(node.Content[i-1], 0, &metadataNodes, map[*yaml.Node]bool{}) {
			return false
		}
		if provider.Kind != yaml.MappingNode {
			if !boundedYAMLNode(provider, 0, &metadataNodes, map[*yaml.Node]bool{}) {
				return false
			}
			continue
		}
		for j := 1; j < len(provider.Content); j += 2 {
			field, value := provider.Content[j-1], provider.Content[j]
			if !boundedYAMLNode(field, 0, &metadataNodes, map[*yaml.Node]bool{}) {
				return false
			}
			if field.Kind == yaml.ScalarNode && field.Value == "payload" && value.Kind == yaml.SequenceNode {
				if !boundedGraphYAMLField(value) {
					return false
				}
				continue
			}
			if !boundedYAMLNode(value, 0, &metadataNodes, map[*yaml.Node]bool{}) {
				return false
			}
		}
	}
	return true
}

// Inline providers carry all private definitions in the source document.
// Remote and file providers need a separate download, trust and size scope.
func graphInlineProviders(ctx context.Context, value any) (map[string][]any, error) {
	if value == nil {
		return nil, nil
	}
	providers := object(value)
	if providers == nil {
		return nil, graphFailure("invalid-providers")
	}
	result := make(map[string][]any, len(providers))
	for name, item := range providers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := object(item)
		if name == "" || p == nil {
			return nil, graphFailure("invalid-provider")
		}
		if p["type"] != "inline" {
			return nil, graphFailure("nested-provider-resolution-required")
		}
		for k := range p {
			if k != "type" && k != "payload" && k != "override" {
				return nil, graphFailure("unrepresented-provider-option")
			}
		}
		overrides := object(p["override"])
		if p["override"] != nil && overrides == nil {
			return nil, graphFailure("invalid-provider-override")
		}
		for k, v := range overrides {
			switch k {
			case "dialer-proxy":
				if _, ok := v.(string); !ok {
					return nil, graphFailure("invalid-provider-override")
				}
			case "udp":
				if _, ok := v.(bool); !ok {
					return nil, graphFailure("invalid-provider-override")
				}
			default:
				return nil, graphFailure("unrepresented-provider-override")
			}
		}
		payload, ok := p["payload"].([]any)
		if !ok || len(payload) == 0 {
			return nil, graphFailure("empty-inline-provider")
		}
		modified := make([]any, 0, len(payload))
		for _, item := range payload {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			proxy := object(item)
			proxyName, _ := proxy["name"].(string)
			if proxyName == "" || proxy["tag"] != nil || proxy["protocol"] != nil || proxy["detour"] != nil {
				return nil, graphFailure("invalid-inline-provider-node")
			}
			for _, name := range []string{"interface-name", "routing-mark", "udp-over-tcp"} {
				if _, exists := proxy[name]; exists {
					return nil, graphFailure("unrepresented-inline-provider-node-option")
				}
			}
			proxy = cloneJSONObject(proxy)
			for key, value := range overrides {
				proxy[key] = value
			}
			modified = append(modified, proxy)
		}
		result[name] = modified
	}
	return result, nil
}
