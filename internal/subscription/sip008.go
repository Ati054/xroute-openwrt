package subscription

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
)

const sip008ProviderKey = "_sip008_provider_key"

// sip008Servers detects a JSON root containing servers. Other formats can
// also have nested servers (for example, an Xray outbound).
func sip008Servers(text []byte) (json.RawMessage, bool, error) {
	if !bytes.HasPrefix(text, []byte("{")) ||
		!bytes.Contains(text, []byte(`"servers"`)) && !bytes.Contains(text, []byte(`\u`)) {
		return nil, false, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	if _, err := decoder.Token(); err != nil {
		return nil, false, nil
	}
	var servers json.RawMessage
	var version json.RawMessage
	matched, ambiguous := false, false
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, matched, graphFailure("sip008-invalid-json")
		}
		key, ok := token.(string)
		if !ok {
			return nil, matched, graphFailure("sip008-invalid-json")
		}
		matched = matched || key == "servers"
		ambiguous = ambiguous || seen[key]
		seen[key] = true
		var field json.RawMessage
		if err := decoder.Decode(&field); err != nil {
			return nil, matched, graphFailure("sip008-invalid-json")
		}
		switch key {
		case "version":
			version = field
		case "servers":
			servers = field
		case "outbounds", "proxies", "endpoints", "proxy-groups", "proxy-providers":
			ambiguous = true
		}
	}
	if !matched {
		return nil, false, nil
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, true, graphFailure("sip008-invalid-json")
	}
	if _, err := decoder.Token(); err != io.EOF || ambiguous || !utf8.Valid(text) {
		return nil, true, graphFailure("sip008-invalid-json")
	}
	if !bytes.Equal(version, []byte("1")) {
		return nil, true, graphFailure("sip008-unsupported-version")
	}
	if !bytes.HasPrefix(servers, []byte("[")) {
		return nil, true, graphFailure("sip008-invalid-servers")
	}
	return servers, true, nil
}

type sip008Server struct {
	Key, Label, Host, Method, Password, Plugin, PluginOptions string
	Port                                                      int
}

func decodeSIP008Server(raw json.RawMessage) (sip008Server, bool) {
	var s sip008Server
	if len(raw) > 64<<10 {
		return s, false
	}
	decoded, err := outbounddefinition.DecodeValue(raw)
	doc := object(decoded)
	if err != nil || doc == nil {
		return s, false
	}
	var ok bool
	s.Label, ok = doc["remarks"].(string)
	if !ok {
		return s, false
	}
	s.Host, ok = doc["server"].(string)
	if !ok || !validReserveHost(s.Host) {
		return s, false
	}
	port, ok := doc["server_port"].(json.Number)
	if !ok {
		return s, false
	}
	s.Port, err = strconv.Atoi(string(port))
	if err != nil || s.Port < 1 || s.Port > 65535 {
		return s, false
	}
	s.Method, ok = doc["method"].(string)
	if !ok || s.Method == "" {
		return s, false
	}
	s.Method = strings.ToLower(s.Method)
	s.Password, ok = doc["password"].(string)
	if !ok || !validPassword(s.Password) || !validSSMethod(s.Method, s.Password) {
		return s, false
	}
	for key, target := range map[string]*string{"plugin": &s.Plugin, "plugin_opts": &s.PluginOptions} {
		if field, exists := doc[key]; exists {
			*target, ok = field.(string)
			if !ok {
				return s, false
			}
		}
	}
	s.Label = firstNonEmpty(cleanLabel(s.Label), s.Host)
	s.Key, ok = sip008ServerKey(doc["id"], s)
	return s, ok
}

func sip008ServerKey(id any, server sip008Server) (string, bool) {
	var key string
	switch v := id.(type) {
	case nil:
	case string:
		if utf8.RuneCountInString(v) > 128 || strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return "", false
		}
		key = strings.TrimSpace(v)
	case json.Number:
		key = string(v)
		digits := strings.TrimPrefix(key, "-")
		if len(digits) == 0 || len(key) > 128 || strings.ContainsFunc(digits, func(r rune) bool { return r < '0' || r > '9' }) {
			return "", false
		}
	default:
		return "", false
	}
	if reserveUUIDPattern.MatchString(key) {
		// Keep IDs created by the original UUID-only SIP008 importer.
		return strings.ToLower(key), true
	}
	if key != "" {
		return "id:" + key, true
	}
	host := strings.ToLower(server.Host)
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.String()
	}
	body, _ := json.Marshal([]string{host, strconv.Itoa(server.Port), server.Method, server.Label})
	digest := sha256.Sum256(body)
	return "fallback:" + hex.EncodeToString(digest[:]), true
}

// Conflicting rows cannot establish a stable source identity, regardless of
// input order or a configured limit.
func readSIP008(servers json.RawMessage, maxNodes int, validate, emit func(map[string]any) error) (ParseStats, error) {
	var stats ParseStats
	decoder := json.NewDecoder(bytes.NewReader(servers))
	if _, err := decoder.Token(); err != nil {
		return stats, graphFailure("sip008-invalid-servers")
	}
	seen := make(map[string]sip008Server)
	accepted := 0
	for decoder.More() {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return stats, graphFailure("sip008-invalid-servers")
		}
		server, valid := decodeSIP008Server(raw)
		if !valid {
			stats.Invalid++
			continue
		}
		if previous, exists := seen[server.Key]; exists {
			if previous != server {
				return stats, graphFailure("sip008-conflicting-id")
			}
			continue
		}
		seen[server.Key] = server
		var plugin sip003.Config
		if server.Plugin != "" || server.PluginOptions != "" {
			var err error
			plugin, err = sip003.ParseFields(server.Plugin, server.PluginOptions)
			if err != nil {
				stats.Unsupported++
				continue
			}
		}
		if maxNodes > 0 && accepted >= maxNodes {
			stats.Limited++
			continue
		}
		node := map[string]any{
			"protocol": "shadowsocks", "server": server.Host, "server_port": server.Port,
			"label": server.Label, "country": countryFromLabel(server.Label),
			"city": cleanSubscriptionLocation(server.Label), "method": server.Method,
			"_password": server.Password, sip008ProviderKey: server.Key,
		}
		if plugin.Name != "" {
			node["plugin"] = map[string]any{"name": plugin.Name, "options": plugin.Options}
		}
		if validate != nil && validate(node) != nil {
			stats.Invalid++
			continue
		}
		if err := emit(node); err != nil {
			return stats, err
		}
		accepted++
	}
	if accepted == 0 {
		if stats.Unsupported > 0 {
			return stats, graphFailure("sip008-unsupported-plugin")
		}
		return stats, graphFailure("sip008-no-connections")
	}
	return stats, nil
}

func sip008Identity(source, key string) string {
	sum := sha256.Sum256([]byte("sip008\x00" + source + "\x00" + key))
	return hex.EncodeToString(sum[:])
}

func parseSIP008Graph(ctx context.Context, source string, servers json.RawMessage, validate func(catalog.Node) error, admit func(context.Context, catalog.Node) (connectiongraph.Transport, error), partial bool) (ImportedGraph, error) {
	var result ImportedGraph
	var graph connectiongraph.Graph
	var rejected int
	stats, err := readSIP008(servers, 0, nil, func(raw map[string]any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		base := catalogNode(source, raw)
		if validate != nil && validate(base) != nil {
			rejected++
			return nil
		}
		key := subscriptionText(raw[sip008ProviderKey])
		connection, target, err := importGraphConnection(ctx, graphID(source, "sip008:"+key), "", base, nil, admit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isInvalidGraphConnection(err) {
			rejected++
			return nil
		}
		if err != nil {
			return err
		}
		result.Connections = append(result.Connections, connection)
		graph.Targets = append(graph.Targets, target)
		return nil
	})
	stats.Invalid += rejected
	if err == nil {
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case stats.Unsupported != 0 && !partial:
			err = graphFailure("sip008-unsupported-plugin")
		case len(result.Connections) == 0:
			err = graphFailure("sip008-no-connections")
		case stats.Invalid != 0 && !partial:
			err = graphFailure("sip008-invalid-server")
		}
	}
	if err != nil {
		return ImportedGraph{Stats: stats}, err
	}
	result.Stats = stats
	return validateImportedGraph(result, graph, graphID(source, "builtin:wan"), graphID(source, "builtin:block"))
}
