package subscription

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

type GraphAdmitter func(context.Context, json.RawMessage) (connectiongraph.Transport, error)

// LegacyCatalogDraft admits previously published standalone nodes without
// downloading a new version of the source or resetting saved selections.
func LegacyCatalogDraft(ctx context.Context, source string, nodes []catalog.Node, render func(catalog.Node) (json.RawMessage, error), admit GraphAdmitter) (connectioncatalog.Draft, error) {
	var imported ImportedGraph
	var graph connectiongraph.Graph
	for position, node := range nodes {
		if node.ProviderID != source || node.HasTransit {
			return connectioncatalog.Draft{}, graphFailure("invalid-legacy-connection")
		}
		base, err := node.Materialize(ctx)
		if err != nil {
			return connectioncatalog.Draft{}, err
		}
		id := graphID(source, "legacy:"+node.ID+":"+strconv.Itoa(position))
		connection, target, err := importGraphConnection(ctx, id, "", base, nil, nil)
		if err != nil {
			return connectioncatalog.Draft{}, err
		}
		imported.Connections = append(imported.Connections, connection)
		graph.Targets = append(graph.Targets, target)
	}
	imported, err := validateImportedGraph(imported, graph, graphID(source, "builtin:wan"), graphID(source, "builtin:block"))
	if err != nil {
		return connectioncatalog.Draft{}, err
	}
	return imported.CatalogDraft(ctx, source, render, admit)
}

// CatalogDraft keeps imported references and interned own connections apart.
// The returned IDs are source-scoped draft aliases, not reconciled user
// selections. Its caller must reconcile and stage the complete generation;
// this method never publishes settings or activates a handler.
func (g ImportedGraph) CatalogDraft(ctx context.Context, source string, render func(catalog.Node) (json.RawMessage, error), admit GraphAdmitter) (connectioncatalog.Draft, error) {
	var draft connectioncatalog.Draft
	if g.Validated == nil || render == nil || admit == nil {
		return draft, graphFailure("graph-admission-required")
	}
	connections := map[string]ImportedConnection{}
	positions := make(map[string]int, len(g.Connections))
	nodes := make([]catalog.Node, len(g.Connections))
	pools := map[string]ImportedPool{}
	for position, c := range g.Connections {
		if _, duplicate := connections[c.ID]; duplicate {
			return draft, graphFailure("duplicate-connection")
		}
		connections[c.ID] = c
		positions[c.ID] = position
		nodes[position] = c.Base
	}
	selectionIDs := catalog.InitialSelectionIdentities(source, nodes)
	for position, node := range nodes {
		if node.SelectionIdentity != "" {
			selectionIDs[position] = node.SelectionIdentity
		}
	}
	for _, p := range g.Pools {
		if _, duplicate := pools[p.ID]; duplicate {
			return draft, graphFailure("duplicate-pool")
		}
		pools[p.ID] = p
	}
	knownBases := map[string]bool{}
	for _, id := range g.Validated.Order() {
		if err := ctx.Err(); err != nil {
			return connectioncatalog.Draft{}, err
		}
		t, _ := g.Validated.Target(id)
		// The typed catalog derives its own revision for every kind from the
		// canonical definition/options. Parser revisions are inspection data.
		t.Revision = ""
		target := connectioncatalog.Target{Source: source, Graph: t}
		switch t.Kind {
		case connectiongraph.Node:
			c, ok := connections[id]
			if !ok {
				return connectioncatalog.Draft{}, graphFailure("missing-connection")
			}
			body, err := render(c.Base)
			if err != nil {
				return connectioncatalog.Draft{}, graphFailure("unrepresentable-connection")
			}
			definition, revision, err := connectioncatalog.CanonicalOwnDefinition(body)
			if err != nil {
				return connectioncatalog.Draft{}, graphFailure("unrepresentable-connection")
			}
			caps, err := admit(ctx, definition)
			if err != nil {
				return connectioncatalog.Draft{}, graphFailure("invalid-connection")
			}
			if caps.UnresolvedDetour && target.Graph.Transit != "" {
				return connectioncatalog.Draft{}, graphFailure("unrepresented-detour-transport")
			}
			h := sha256.Sum256([]byte(source + "\x00" + revision))
			baseID := "base-" + hex.EncodeToString(h[:])
			if !knownBases[baseID] {
				draft.Bases = append(draft.Bases, connectioncatalog.Base{ID: baseID, Source: source, Definition: definition})
				knownBases[baseID] = true
			}
			target.Base, target.Label = baseID, c.Name
			target.LogicalIdentity = c.Base.ProviderIdentity
			target.Node = &connectioncatalog.NodeClassification{
				Protocol: c.Base.Protocol, Transport: c.Base.Transport, Country: strings.ToUpper(c.Base.Country),
				City: c.Base.City, Position: positions[id], SelectionIdentity: selectionIDs[positions[id]],
			}
			target.Graph.TCP = caps.TCP
			target.Graph.UDP = c.AllowUDP && caps.UDP
			target.Graph.UDP443 = nil
			target.Graph.OuterUDP, target.Graph.OuterTCP, target.Graph.OuterPort = caps.OuterUDP, caps.OuterTCP, caps.OuterPort
			target.Graph.DenyUDP443 = caps.DenyUDP443
			target.Graph.Requirements = caps.Requirements
		case connectiongraph.Pool:
			p, ok := pools[id]
			if !ok {
				return connectioncatalog.Draft{}, graphFailure("missing-pool")
			}
			options := p.Options
			target.Pool, target.Label = &options, p.Name
			target.Graph.TCP, target.Graph.UDP = false, false
			target.Graph.UDP443 = nil
			target.Graph.DenyUDP443 = false
		case connectiongraph.WAN, connectiongraph.Block:
		default:
			return connectioncatalog.Draft{}, graphFailure("unrepresented-target")
		}
		draft.Targets = append(draft.Targets, target)
	}
	return draft, nil
}
