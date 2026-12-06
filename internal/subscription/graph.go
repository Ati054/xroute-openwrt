package subscription

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	yaml "go.yaml.in/yaml/v3"
)

// ImportedConnection keeps the base connection separate from its path. It is
// never serialized into public status: Base contains private credentials.
type ImportedConnection struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Transit  string       `json:"transit,omitempty"`
	Base     catalog.Node `json:"-"`
	AllowUDP bool         `json:"-"`
}

type ImportedPool struct {
	ID      string                        `json:"id"`
	Name    string                        `json:"name"`
	Mode    string                        `json:"mode"`
	Members []string                      `json:"members"`
	Options connectioncatalog.PoolOptions `json:"options"`
	Hidden  bool                          `json:"hidden,omitempty"`
	Icon    string                        `json:"icon,omitempty"`
}

type ImportedGraph struct {
	Connections []ImportedConnection       `json:"connections"`
	Pools       []ImportedPool             `json:"pools,omitempty"`
	Stats       ParseStats                 `json:"stats"`
	Validated   *connectiongraph.Validated `json:"-"`
}

type graphEntry struct {
	raw               map[string]any
	name, transit, id string
	group             bool
}

func graphFailure(code string) error {
	return &subscriptionParseError{code: code, message: "Subscription connection graph: " + code + "."}
}

func graphID(source, name string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + name))
	return "source-" + hex.EncodeToString(sum[:])[:32]
}

// ParseConnectionGraph resolves forward references in one provider document.
// Routing, DNS, inbounds and scripts from that document are not executed.
// The returned graph is a draft until its caller stages every dependency and
// atomically publishes the same generation to routing, DNS and health.
func ParseConnectionGraph(ctx context.Context, source string, body []byte, validate func(catalog.Node) error) (ImportedGraph, error) {
	return parseConnectionGraph(ctx, source, body, validate, nil, false)
}

// ParseConnectionGraphAdmitted derives path requirements before graph
// validation, so preliminary legacy heuristics cannot discard a usable flow.
func ParseConnectionGraphAdmitted(ctx context.Context, source string, body []byte, validate func(catalog.Node) error, admit func(context.Context, catalog.Node) (connectiongraph.Transport, error)) (ImportedGraph, error) {
	if admit == nil {
		return ImportedGraph{}, graphFailure("graph-admission-required")
	}
	return parseConnectionGraph(ctx, source, body, validate, admit, false)
}

// ParseSubscriptionGraph accepts usable entries in a provider feed. A skipped
// entry must never lose a transit, select a different explicit default or
// promote a direct route in place of an unavailable proxy.
func ParseSubscriptionGraph(ctx context.Context, source string, body []byte, validate func(catalog.Node) error, admit func(context.Context, catalog.Node) (connectiongraph.Transport, error)) (ImportedGraph, error) {
	if admit == nil {
		return ImportedGraph{}, graphFailure("graph-admission-required")
	}
	return parseConnectionGraph(ctx, source, body, validate, admit, true)
}

func parseConnectionGraph(ctx context.Context, source string, body []byte, validate func(catalog.Node) error, admit func(context.Context, catalog.Node) (connectiongraph.Transport, error), partial bool) (ImportedGraph, error) {
	var result ImportedGraph
	if source == "" || len(body) > MaxFeedBytes {
		return result, graphFailure("invalid-source-or-size")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	body, err := amneziaShareInput(graphInputBody(body))
	if err != nil {
		return result, err
	}
	if beginsWithProxyLink(body) || partial && beginsWithAnyLink(body) {
		return parseLinkGraph(ctx, source, body, validate, admit, partial)
	}
	if servers, matched, err := sip008Servers(body); matched {
		if err != nil {
			return result, err
		}
		return parseSIP008Graph(ctx, source, servers, validate, admit, partial)
	}
	root, profile, err := wireGuardQuickNative(body)
	if !profile {
		root, err = decodeGraphDocument(body)
	}
	if err != nil {
		return result, err
	}
	if outbound, usque, err := usqueOutbound(root); usque {
		if err != nil {
			return result, err
		}
		root = outbound
	}
	if root["outbounds"] == nil && root["proxies"] == nil && root["endpoints"] == nil && value(root, "protocol", "type") != "" {
		root = map[string]any{"outbounds": []any{root}}
	}
	entries := []graphEntry{}
	providerMembers := make(map[string][]string)
	appendEntries := func(raw any, provider string) error {
		if raw == nil {
			return nil
		}
		items, ok := raw.([]any)
		if !ok {
			return graphFailure("entries-not-array")
		}
		for _, item := range items {
			raw := object(item)
			if raw == nil {
				return graphFailure("invalid-entry")
			}
			if name := value(root, "remarks", "remark"); name != "" && value(raw, "_display_name") == "" {
				raw = cloneJSONObject(raw)
				raw["_display_name"] = name
			}
			name := value(raw, "tag", "name")
			if name == "" {
				data, _ := canonicalJSON(raw)
				sum := sha256.Sum256(data)
				name = "unnamed-" + hex.EncodeToString(sum[:])
			}
			kind := value(raw, "type")
			// Current Xray removed proxySettings. Its former application-layer
			// semantics must not silently become a socket-level dialerProxy.
			if raw["proxySettings"] != nil {
				return graphFailure("legacy-proxy-settings-removed")
			}
			entry := graphEntry{raw: raw, name: name, group: kind == "select" || kind == "selector" || kind == "url-test" || kind == "urltest" || kind == "fallback"}
			if provider != "" {
				if entry.group {
					return graphFailure("invalid-inline-provider-node")
				}
				entry.id = graphID(graphID(source, "inline:"+provider), entry.name)
				providerMembers[provider] = append(providerMembers[provider], entry.id)
			}
			socket := object(object(raw["streamSettings"])["sockopt"])
			for _, field := range []struct {
				obj map[string]any
				key string
			}{{raw, "dialer-proxy"}, {raw, "detour"}, {socket, "dialerProxy"}} {
				v, exists := field.obj[field.key]
				if !exists {
					continue
				}
				ref, ok := v.(string)
				if !ok {
					return graphFailure("invalid-transit-reference")
				}
				if ref != "" {
					if entry.transit != "" && entry.transit != ref {
						return graphFailure("conflicting-transit")
					}
					entry.transit = ref
				}
			}
			for _, socket := range graphStreamSockets(raw)[1:] {
				if value, exists := socket["dialerProxy"]; exists {
					ref, ok := value.(string)
					if !ok {
						return graphFailure("invalid-transit-reference")
					}
					if ref != entry.transit {
						return graphFailure("conflicting-transit")
					}
				}
			}
			entries = append(entries, entry)
		}
		return nil
	}
	if root["proxies"] != nil && (root["outbounds"] != nil || root["endpoints"] != nil) {
		return result, graphFailure("ambiguous-format")
	}
	if err := appendEntries(root["proxies"], ""); err != nil {
		return result, err
	}
	if err := appendEntries(root["outbounds"], ""); err != nil {
		return result, err
	}
	if err := appendEntries(root["endpoints"], ""); err != nil {
		return result, err
	}
	if err := appendEntries(root["proxy-groups"], ""); err != nil {
		return result, err
	}
	providers, err := graphInlineProviders(ctx, root["proxy-providers"])
	if err != nil {
		return result, err
	}
	if len(providers) > 0 && (root["outbounds"] != nil || root["endpoints"] != nil) {
		return result, graphFailure("ambiguous-format")
	}
	for _, provider := range slices.Sorted(maps.Keys(providers)) {
		if err := appendEntries(providers[provider], provider); err != nil {
			return result, err
		}
	}
	aliases := make(map[string]string, len(entries))
	wanID, blockID := graphID(source, "builtin:wan"), graphID(source, "builtin:block")
	for i := range entries {
		entry := &entries[i]
		if entry.name == "DIRECT" || entry.name == "REJECT" {
			return result, graphFailure("reserved-name")
		}
		if entry.id != "" {
			continue // Provider names resolve only through the group's use list.
		}
		if entry.group && providers[entry.name] != nil {
			return result, graphFailure("ambiguous-provider-name")
		}
		if _, exists := aliases[entry.name]; exists {
			return result, graphFailure("ambiguous-name")
		}
		entry.id = graphID(source, entry.name)
		if plainPolicyBuiltin(entry.raw) {
			switch value(entry.raw, "protocol", "type") {
			case "direct", "freedom":
				entry.id = wanID
			case "block", "blackhole":
				entry.id = blockID
			}
		}
		aliases[entry.name] = entry.id
	}
	resolve := func(ref string) (string, error) {
		if ref == "DIRECT" {
			return wanID, nil
		}
		if ref == "REJECT" {
			return blockID, nil
		}
		if id := aliases[ref]; id != "" {
			return id, nil
		}
		return "", graphFailure("missing-reference")
	}
	graph := connectiongraph.Graph{}
	skipped := make(map[string]bool)
	var expandedProviderMembers int
	const maxExpandedProviderMembers = 32768
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return ImportedGraph{}, err
		}
		id := entry.id
		if id == wanID || id == blockID {
			continue
		}
		if entry.group {
			if entry.transit != "" {
				return result, graphFailure("unresolved-group-dependency")
			}
			pool := ImportedPool{ID: id, Name: entry.name, Mode: value(entry.raw, "type")}
			if pool.Mode == "selector" {
				pool.Mode = "select"
			}
			if pool.Mode == "urltest" {
				pool.Mode = "url-test"
			}
			members := entry.raw["proxies"]
			if members == nil {
				members = entry.raw["outbounds"]
			}
			list, ok := members.([]any)
			if members != nil && !ok {
				return result, graphFailure("empty-pool")
			}
			for _, name := range list {
				ref, ok := name.(string)
				if !ok {
					return result, graphFailure("invalid-reference")
				}
				member, err := resolve(ref)
				if err != nil {
					return result, err
				}
				pool.Members = append(pool.Members, member)
			}
			if uses, exists := entry.raw["use"]; exists {
				names, ok := uses.([]any)
				if !ok || value(entry.raw, "type") == "selector" || value(entry.raw, "type") == "urltest" {
					return result, graphFailure("unresolved-group-dependency")
				}
				for _, name := range names {
					provider, stringName := name.(string)
					members := providerMembers[provider]
					if !stringName || len(members) == 0 {
						return result, graphFailure("unresolved-group-dependency")
					}
					if len(members) > maxExpandedProviderMembers-expandedProviderMembers {
						return result, graphFailure("provider-member-limit")
					}
					expandedProviderMembers += len(members)
					pool.Members = append(pool.Members, members...)
				}
			}
			if len(pool.Members) == 0 {
				return result, graphFailure("empty-pool")
			}
			pool.Options, err = importedPoolOptions(entry.raw, pool.Mode, resolve)
			if err != nil {
				return ImportedGraph{}, err
			}
			if hidden, exists := entry.raw["hidden"]; exists {
				var ok bool
				pool.Hidden, ok = hidden.(bool)
				if !ok {
					return ImportedGraph{}, graphFailure("invalid-pool-option")
				}
			}
			if icon, exists := entry.raw["icon"]; exists {
				var ok bool
				pool.Icon, ok = icon.(string)
				if !ok {
					return ImportedGraph{}, graphFailure("invalid-pool-option")
				}
			}
			// Member aliases are snapshot references, not runtime parameters.
			// The graph adds their ordered semantic fingerprints separately.
			revision, err := pool.Options.Revision(pool.Members)
			if err != nil {
				return ImportedGraph{}, graphFailure("pool-default-not-member")
			}
			graph.Targets = append(graph.Targets, connectiongraph.Target{ID: id, Kind: connectiongraph.Pool, Revision: revision, Members: pool.Members, DisableUDP: pool.Options.DisableUDP})
			result.Pools = append(result.Pools, pool)
			continue
		}
		raw := cloneJSONObject(entry.raw)
		if raw["udp_over_tcp"] != nil {
			return ImportedGraph{}, graphFailure("udp-over-tcp-framing-not-represented")
		}
		delete(raw, "dialer-proxy")
		delete(raw, "detour")
		delete(raw, "proxySettings")
		for _, socket := range graphStreamSockets(raw) {
			delete(socket, "dialerProxy")
		}
		profile := raw
		if strings.EqualFold(value(raw, "type"), "wireguard") && raw["udp"] == false {
			// This flag limits the traffic inside the WireGuard tunnel. The
			// graph applies it below while the outer transport still uses UDP.
			profile = cloneJSONObject(raw)
			delete(profile, "udp")
		}
		var connectionBody []byte
		if _, handled, err := nativeStructuredNode(profile); handled {
			if err != nil {
				if partial && entry.transit == "" {
					skipped[id] = true
					if errors.Is(err, errStructuredUnsupported) {
						result.Stats.Unsupported++
					} else {
						result.Stats.Invalid++
					}
					continue
				}
				return ImportedGraph{}, graphFailure("unrepresentable-connection")
			}
			connectionBody, err = canonicalJSON(map[string]any{"outbounds": []any{profile}})
			if err != nil {
				return ImportedGraph{}, graphFailure("unrepresentable-connection")
			}
		} else {
			links, err := structuredLinks(profile)
			if err != nil || len(links) != 1 {
				if partial && entry.transit == "" {
					skipped[id] = true
					if errors.Is(err, errStructuredUnsupported) {
						result.Stats.Unsupported++
					} else {
						result.Stats.Invalid++
					}
					continue
				}
				return ImportedGraph{}, graphFailure("unrepresentable-connection")
			}
			connectionBody = []byte(links[0])
		}
		base, stats, err := ParseValidated(source, connectionBody, 1, validate)
		if err != nil || len(base) != 1 || stats.Skipped() != 0 {
			if partial && entry.transit == "" {
				skipped[id] = true
				result.Stats.Invalid++
				continue
			}
			return ImportedGraph{}, graphFailure("invalid-connection")
		}
		var transit string
		if entry.transit != "" {
			transit, err = resolve(entry.transit)
			if err != nil {
				return ImportedGraph{}, err
			}
		}
		connection, target, err := importGraphConnection(ctx, id, transit, base[0], raw, admit)
		if err != nil {
			if partial && entry.transit == "" && ctx.Err() == nil && isInvalidGraphConnection(err) {
				skipped[id] = true
				result.Stats.Invalid++
				continue
			}
			return ImportedGraph{}, err
		}
		graph.Targets = append(graph.Targets, target)
		result.Connections = append(result.Connections, connection)
	}
	if len(result.Connections) == 0 {
		return ImportedGraph{Stats: result.Stats}, graphFailure("no-connections")
	}
	if len(skipped) > 0 {
		if err := omitSkippedConnections(result.Pools, graph.Targets, skipped, wanID); err != nil {
			return ImportedGraph{Stats: result.Stats}, err
		}
	}
	return validateImportedGraph(result, graph, wanID, blockID)
}

func graphInputBody(body []byte) []byte {
	text := trimSubscriptionText(body)
	// Structured input keeps its own validation path. In particular, do not
	// fall back to flattening a broken provider graph that contains valid URIs.
	if len(text) == 0 || text[0] == '{' || text[0] == '[' || bytes.ContainsAny(text, ":#") {
		return text
	}
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, string(text))
	decoded, err := decodeSubscriptionBase64(compact)
	if err == nil && utf8.Valid(decoded) {
		return trimSubscriptionText(decoded)
	}
	return text
}

func trimSubscriptionText(body []byte) []byte {
	return bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(body), []byte("\xef\xbb\xbf")))
}

func beginsWithProxyLink(body []byte) bool {
	for len(body) > 0 {
		line, rest := cutGraphLine(body)
		if len(line) != 0 && line[0] != '#' {
			return supportedProxyLink(strings.ToLower(string(line)))
		}
		body = rest
	}
	return false
}

func beginsWithAnyLink(body []byte) bool {
	for len(body) > 0 {
		line, rest := cutGraphLine(body)
		if len(line) > 0 && line[0] != '#' {
			scheme, _, ok := bytes.Cut(line, []byte("://"))
			return ok && len(scheme) > 0 && !bytes.ContainsAny(scheme, " \t:[]{}")
		}
		body = rest
	}
	return false
}

func cutGraphLine(body []byte) (line, rest []byte) {
	if end := bytes.IndexAny(body, "\r\n"); end >= 0 {
		return bytes.TrimSpace(body[:end]), body[end+1:]
	}
	return bytes.TrimSpace(body), nil
}

func parseLinkGraph(ctx context.Context, source string, body []byte, validate func(catalog.Node) error, admit func(context.Context, catalog.Node) (connectiongraph.Transport, error), partial bool) (ImportedGraph, error) {
	var links, supported int
	for remaining := body; len(remaining) > 0; {
		var line []byte
		line, remaining = cutGraphLine(remaining)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if !bytes.Contains(line, []byte("://")) {
			return ImportedGraph{}, graphFailure("mixed-link-document")
		}
		links++
		if supportedProxyLink(strings.ToLower(string(line))) {
			supported++
		}
	}
	if partial && supported == 0 && links > 0 {
		return ImportedGraph{Stats: ParseStats{Unsupported: links}}, graphFailure("no-connections")
	}
	var result ImportedGraph
	var graph connectiongraph.Graph
	var invalidAdmission int
	occurrences := map[string]int{}
	stats, err := StreamValidated(ctx, source, body, 0, validate, func(base catalog.Node) error {
		runtime := catalog.Describe(base).Runtime
		occurrences[runtime]++
		id := graphID(source, "uri:"+runtime+":"+strconv.Itoa(occurrences[runtime]))
		connection, target, err := importGraphConnection(ctx, id, "", base, nil, admit)
		if err != nil {
			if partial && ctx.Err() == nil && isInvalidGraphConnection(err) {
				invalidAdmission++
				return nil
			}
			return err
		}
		result.Connections = append(result.Connections, connection)
		graph.Targets = append(graph.Targets, target)
		return nil
	})
	stats.Invalid += invalidAdmission
	if err != nil || len(result.Connections) == 0 || !partial && stats.Skipped() != 0 {
		if ctx.Err() != nil {
			return ImportedGraph{}, ctx.Err()
		}
		if partial && len(result.Connections) == 0 && stats.Skipped() > 0 {
			return ImportedGraph{Stats: stats}, graphFailure("no-connections")
		}
		return ImportedGraph{}, graphFailure("invalid-connection")
	}
	result.Stats = stats
	return validateImportedGraph(result, graph, graphID(source, "builtin:wan"), graphID(source, "builtin:block"))
}

func validateImportedGraph(result ImportedGraph, graph connectiongraph.Graph, wanID, blockID string) (ImportedGraph, error) {
	builtinSum := sha256.Sum256([]byte("xroute-builtins-v1"))
	revision := hex.EncodeToString(builtinSum[:])
	graph.Targets = append(graph.Targets,
		connectiongraph.Target{ID: wanID, Kind: connectiongraph.WAN, Revision: revision, TCP: true, UDP: true},
		connectiongraph.Target{ID: blockID, Kind: connectiongraph.Block, Revision: revision},
	)
	validated, err := graph.Validate()
	if err != nil {
		return ImportedGraph{}, err
	}
	result.Validated = validated
	return result, nil
}

func importGraphConnection(ctx context.Context, id, transit string, base catalog.Node, raw map[string]any, admit func(context.Context, catalog.Node) (connectiongraph.Transport, error)) (ImportedConnection, connectiongraph.Target, error) {
	var target connectiongraph.Target
	var connection ImportedConnection
	outerUDP := base.Protocol == "hysteria2" || base.Protocol == "wireguard" || base.Protocol == "masque"
	switch base.Transport {
	case "mkcp", "kcp", "quic", "hysteria":
		outerUDP = true
	}
	if base.Protocol == "masque" || base.Transport == "masque" {
		alpn := strings.Split(listValue(object(object(raw["streamSettings"])["tlsSettings"])["alpn"]), ",")
		// Match pinned MASQUE usesHTTP2 exactly. [h2,h3] selects H3.
		outerUDP = !(slices.Contains(alpn, "h2") && !slices.Contains(alpn, "h3"))
	}
	udp := base.Protocol != "http" && base.Settings["plugin"] == nil
	if declared, exists := raw["udp"]; exists {
		allowed, ok := declared.(bool)
		if !ok {
			return connection, target, graphFailure("invalid-udp-capability")
		}
		udp = udp && allowed
	}
	target = connectiongraph.Target{ID: id, Kind: connectiongraph.Node, Revision: catalog.Describe(base).Runtime, Transit: transit, TCP: true, UDP: udp, OuterUDP: outerUDP, OuterPort: uint16(base.Port), DenyUDP443: graphDeniesUDP443(base)}
	if admit != nil {
		caps, err := admit(ctx, base)
		if err != nil {
			return connection, target, graphFailure("invalid-connection")
		}
		if caps.UnresolvedDetour && transit != "" {
			return connection, target, graphFailure("unrepresented-detour-transport")
		}
		target.TCP, target.UDP = caps.TCP, udp && caps.UDP
		target.OuterUDP, target.OuterTCP, target.OuterPort = caps.OuterUDP, caps.OuterTCP, caps.OuterPort
		target.DenyUDP443, target.Requirements = caps.DenyUDP443, caps.Requirements
	}
	return ImportedConnection{ID: id, Name: base.Label, Base: base, Transit: transit, AllowUDP: udp}, target, nil
}

func decodeGraphDocument(body []byte) (map[string]any, error) {
	text := connectionJSON(bytes.TrimPrefix(bytes.TrimSpace(body), []byte("\xef\xbb\xbf")))
	if len(text) == 0 {
		return nil, graphFailure("empty-document")
	}
	var root map[string]any
	if text[0] == '{' || text[0] == '[' {
		value, decodeErr := outbounddefinition.DecodeValue(text)
		if decodeErr != nil {
			return nil, graphFailure("invalid-json")
		}
		if list, ok := value.([]any); ok {
			root = map[string]any{"outbounds": list}
		} else {
			root = object(value)
		}
	} else {
		if len(body) > 2<<20 {
			return nil, graphFailure("yaml-size-limit")
		}
		var document yaml.Node
		decoder := yaml.NewDecoder(bytes.NewReader(text))
		if decoder.Decode(&document) != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return nil, graphFailure("invalid-yaml")
		}
		var extra yaml.Node
		if decoder.Decode(&extra) != io.EOF {
			return nil, graphFailure("trailing-yaml")
		}
		mapping := document.Content[0]
		// Bound alias expansion per source entry before decoding the mapping.
		for i := 1; i < len(mapping.Content); i += 2 {
			key, value := mapping.Content[i-1], mapping.Content[i]
			bound := boundedGraphYAMLField
			if key.Kind == yaml.ScalarNode && key.Value == "proxy-providers" {
				bound = boundedInlineProviderYAML
			}
			if !bound(value) {
				return nil, graphFailure("yaml-expansion-limit")
			}
		}
		if document.Decode(&root) != nil {
			return nil, graphFailure("invalid-yaml")
		}
	}
	if root == nil {
		return nil, errors.New("Subscription connection graph: invalid root.")
	}
	return expandXrayProfileGraphs(root)
}
