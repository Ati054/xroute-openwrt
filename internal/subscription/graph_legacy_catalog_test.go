package subscription

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

func TestLegacyCatalogDraftRetainsSavedSelectionIdentity(t *testing.T) {
	const provider = "existing-source"
	const identity = "0123456789abcdef01234567"
	nodes := []catalog.Node{{
		ID: "saved-node", ProviderID: provider, SelectionIdentity: identity,
		Label: "Saved proxy", Protocol: "socks", Server: "198.51.100.5", Port: 1080,
	}}
	render := func(catalog.Node) (json.RawMessage, error) {
		return json.RawMessage(`{"protocol":"socks","settings":{"address":"198.51.100.5","port":1080}}`), nil
	}
	admit := func(context.Context, json.RawMessage) (connectiongraph.Transport, error) {
		return connectiongraph.Transport{TCP: true, UDP: true, OuterPort: 1080}, nil
	}
	draft, err := LegacyCatalogDraft(t.Context(), provider, nodes, render, admit)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range draft.Targets {
		if target.Node != nil && target.Source == provider && target.Node.SelectionIdentity == identity && target.Label == "Saved proxy" {
			return
		}
	}
	t.Fatal("the stored selection is missing from the graph")
}
