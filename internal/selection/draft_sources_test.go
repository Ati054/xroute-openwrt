package selection

import (
	"context"
	"errors"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

func TestRouteDraftSourceRemovalMatchesLiveSelectors(t *testing.T) {
	removed := catalog.Node{ID: "old", ProviderID: "old source", Country: "DE", City: "🇩🇪 München",
		SelectionIdentity: "abcdef012345678901234567", Protocol: "vless", Label: "Best Munich"}
	alternate := catalog.Node{ID: "retained", ProviderID: "retained", Country: "DE", City: "MÜNCHEN",
		SelectionIdentity: "fedcba012345678901234567", Protocol: "wireguard", Label: "Backup Munich"}
	unrelated := catalog.Node{ID: "outside", ProviderID: "retained", Country: "US", City: "New York", Protocol: "vless"}
	for _, test := range []struct {
		name   string
		order  []string
		filter Filter
		nodes  []catalog.Node
		want   bool
	}{
		{"country disappears", []string{"country:DE"}, Filter{}, []catalog.Node{removed, unrelated}, true},
		{"country stays", []string{"country:DE"}, Filter{}, []catalog.Node{removed, alternate}, false},
		{"removed node filter", []string{"all:*"}, Filter{Include: "Best", Protocols: []string{"vless"}}, []catalog.Node{removed, alternate}, true},
		{"unicode city disappears", []string{"city:DE:M%C3%BCnchen"}, Filter{}, []catalog.Node{removed, unrelated}, true},
		{"wildcard city stays", []string{"city:*:M%C3%BCnchen"}, Filter{}, []catalog.Node{removed, alternate}, false},
		{"region disappears", []string{"region:europe"}, Filter{}, []catalog.Node{removed, unrelated}, true},
		{"draft has a fallback", []string{"region:europe", "country:US"}, Filter{}, []catalog.Node{removed, unrelated}, false},
		{"legacy location prefix", []string{"location:abcdef0123456789"}, Filter{}, []catalog.Node{removed, alternate}, true},
		{"recognized unrelated removal", []string{"country:JP"}, Filter{}, []catalog.Node{removed, alternate}, false},
		{"acknowledged graph already pruned removal", []string{"country:DE"}, Filter{}, []catalog.Node{unrelated}, true},
		{"acknowledged graph has survivor", []string{"country:DE"}, Filter{}, []catalog.Node{alternate}, false},
		{"catalog unavailable for changed choice", []string{"country:DE"}, Filter{}, nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := DraftSourceCheck{Removed: []string{removed.ProviderID}, Surviving: []string{"retained"},
				Selectors: []DraftSelector{{Order: test.order, Filter: test.filter}}}
			err := request.Check(t.Context(), func(context.Context) ([]catalog.Node, error) { return test.nodes, nil })
			if errors.Is(err, errRemovedDraftSource) != test.want || err != nil && !test.want {
				t.Fatalf("got %v, want conflict %v", err, test.want)
			}
		})
	}
}

func TestRouteDraftEncodedSourceAndLargeCatalog(t *testing.T) {
	request := DraftSourceCheck{Removed: []string{"δοκιμή scope+1"}, SubscriptionSelectors: []string{"subscription:%ce%b4%ce%bf%ce%ba%ce%b9%ce%bc%ce%ae%20scope%2B1"}}
	if err := request.Check(t.Context(), func(context.Context) ([]catalog.Node, error) {
		t.Fatal("explicit subscription dependency should not load any catalog")
		return nil, nil
	}); !errors.Is(err, errRemovedDraftSource) {
		t.Fatal(err)
	}

	request.SubscriptionSelectors = nil
	request.Surviving = []string{"retained"}
	request.Selectors = []DraftSelector{{Order: []string{"country:JP"}}}
	nodes := make([]catalog.Node, 12001)
	for i := range nodes {
		nodes[i] = catalog.Node{ProviderID: "retained", Country: "US"}
	}
	nodes[len(nodes)-1].Country = "JP"
	if err := request.Check(t.Context(), func(context.Context) ([]catalog.Node, error) { return nodes, nil }); err != nil {
		t.Fatal(err)
	}
}
