package xray

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/xtls/xray-core/proxy/freedom"
)

var errResolvedPath = errors.New("resolved connection path is invalid or unsupported")

const systemVPNIndexField = "_xroute_system_vpn_index"
const systemVPNNetworkField = "_xroute_system_vpn_network"

// CompileResolvedPath only assembles a verified private definition. It does
// not activate a selector, publish settings, mutate the source catalog or
// acquire core ownership. CoreScope/OwnedRuntime performs that next boundary.
func CompileResolvedPath(ctx context.Context, p connectioncatalog.ResolvedPlan) (json.RawMessage, error) {
	return compileResolvedPath(ctx, p, capture.ResolveSystemVPN)
}

// NewResolvedPathCompiler reuses the same device and DNS observations when
// a single transaction stages TCP, UDP and DNS selectors for the same path.
func NewResolvedPathCompiler() func(context.Context, connectioncatalog.ResolvedPlan) (json.RawMessage, error) {
	type binding struct {
		value capture.SystemVPNBinding
		err   error
	}
	cache := map[string]binding{}
	return func(ctx context.Context, plan connectioncatalog.ResolvedPlan) (json.RawMessage, error) {
		return compileResolvedPath(ctx, plan, func(ctx context.Context, name string, configured []string) (capture.SystemVPNBinding, error) {
			key := name + "\x00" + strings.Join(configured, "\x00")
			result, found := cache[key]
			if !found {
				result.value, result.err = capture.ResolveSystemVPN(ctx, name, configured)
				cache[key] = result
			}
			return result.value, result.err
		})
	}
}

func compileResolvedPath(ctx context.Context, p connectioncatalog.ResolvedPlan,
	resolveVPN func(context.Context, string, []string) (capture.SystemVPNBinding, error),
) (json.RawMessage, error) {
	if p.Validate() != nil {
		return nil, errResolvedPath
	}
	bases := map[string]connectioncatalog.Base{}
	for _, b := range p.Bases {
		if _, duplicate := bases[b.ID]; duplicate {
			return nil, errResolvedPath
		}
		bases[b.ID] = b
	}
	used := map[string]bool{}
	tags := map[string]string{}
	definitions := map[string]json.RawMessage{}
	var ordered []PathHandler
	for _, t := range p.Targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var body json.RawMessage
		switch t.Graph.Kind {
		case connectiongraph.Pool:
			selected := p.Choices[t.Graph.ID]
			tag, ok := tags[selected]
			if !ok {
				return nil, errResolvedPath
			}
			tags[t.Graph.ID] = tag
			continue
		case connectiongraph.Node:
			base, ok := bases[t.Base]
			if !ok || base.Source != t.DefinitionSource() {
				return nil, errResolvedPath
			}
			own, revision, err := connectioncatalog.CanonicalOwnDefinition(base.Definition)
			if err != nil || revision != t.Graph.Revision {
				return nil, errResolvedPath
			}
			caps, err := AdmitOwnOutbound(ctx, own)
			if err != nil || !caps.Allows(t.Graph) {
				return nil, errResolvedPath
			}
			used[t.Base] = true
			out, err := outbounddefinition.Decode(own)
			if err != nil {
				return nil, errResolvedPath
			}
			if t.Graph.Transit != "" {
				parent, ok := tags[t.Graph.Transit]
				if !ok || parent == "" {
					return nil, errResolvedPath
				}
				stream, ok := out["streamSettings"].(map[string]any)
				if !ok {
					if out["streamSettings"] != nil {
						return nil, errResolvedPath
					}
					stream = map[string]any{}
					out["streamSettings"] = stream
				}
				if bindTransitStreams(stream, parent) != nil {
					return nil, errResolvedPath
				}
			}
			body, err = json.Marshal(out)
			if err != nil {
				return nil, errResolvedPath
			}
		case connectiongraph.Interface:
			vpn, err := resolveVPN(ctx, t.Interface, t.InterfaceDNS)
			if err != nil {
				return nil, err
			}
			if len(vpn.DNS) == 0 {
				vpn.DNS = []string{freedom.XRouteInterfaceDNS}
			}
			body, err = json.Marshal(map[string]any{
				"protocol":            "freedom",
				"settings":            map[string]any{"interfaceDns": vpn.DNS},
				"streamSettings":      map[string]any{"sockopt": map[string]any{"interface": vpn.Device}},
				systemVPNIndexField:   vpn.Index,
				systemVPNNetworkField: t.Interface,
			})
			if err != nil {
				return nil, errResolvedPath
			}
		default:
			// Static WAN and block are installed by the route coordinator.
			return nil, errResolvedPath
		}
		tag, err := PathTag(body)
		if err != nil {
			return nil, errResolvedPath
		}
		tags[t.Graph.ID] = tag
		if _, exists := definitions[tag]; !exists {
			definitions[tag] = body
			ordered = append(ordered, PathHandler{Tag: tag, Definition: body})
		}
	}
	if len(used) != len(bases) {
		return nil, errResolvedPath
	}
	root := tags[p.Root]
	if root == "" || len(ordered) == 0 || ordered[len(ordered)-1].Tag != root {
		return nil, errResolvedPath
	}
	return EncodePath(definitions[root], ordered[:len(ordered)-1])
}

// Every XHTTP download StreamConfig gets the same pinned transit. Setting
// only the upload sockopt would let an independent download leg dial directly.
func bindTransitStreams(stream map[string]any, parent string) error {
	queue := []map[string]any{stream}
	for len(queue) > 0 {
		s := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		socket, ok := s["sockopt"].(map[string]any)
		if !ok {
			if s["sockopt"] != nil {
				return errResolvedPath
			}
			socket = map[string]any{}
			s["sockopt"] = socket
		}
		if existing, ok := socket["dialerProxy"]; ok && existing != "" {
			return errResolvedPath
		}
		socket["dialerProxy"] = parent
		for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
			x, ok := s[key].(map[string]any)
			if !ok {
				continue
			}
			for _, container := range []map[string]any{x, objectMap(x["extra"])} {
				if raw, exists := container["downloadSettings"]; exists && raw != nil {
					download, ok := raw.(map[string]any)
					if !ok {
						return errResolvedPath
					}
					queue = append(queue, download)
				}
			}
		}
	}
	return nil
}

func objectMap(value any) map[string]any { m, _ := value.(map[string]any); return m }
