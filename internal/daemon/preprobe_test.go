package daemon

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestRefreshProbesUseDefaultListsOwnFilterAfterReordering(t *testing.T) {
	config := settings.Config{Subscriptions: []settings.Subscription{{ID: "fixture"}}, Base: xray.BaseConfig{DefaultPolicy: "main"}, Policies: []settings.Policy{
		{ID: "office", SelectionOrder: []string{"country:US"}},
		{ID: "main", SelectionOrder: []string{"all:*"}, NodeFilter: selection.Filter{Countries: []string{"CA"}, Include: "premium"}},
	}}
	nodes := []catalog.Node{{ID: "wrong-list", ProviderID: "fixture", Country: "US", Label: "premium"}, {ID: "wrong-filter", ProviderID: "fixture", Country: "CA", Label: "trial"}, {ID: "selected", ProviderID: "fixture", Country: "CA", Label: "premium"}, {ID: "deleted-provider", ProviderID: "deleted", Country: "CA", Label: "premium"}}
	got, err := defaultCandidates(nodes, config)
	if err != nil || !reflect.DeepEqual(got, []string{"selected"}) {
		t.Fatalf("refresh probes=%v err=%v", got, err)
	}
}

func TestNoEligibleLocationImportsWithoutProbeOrSelectorChange(t *testing.T) {
	config := settings.Config{Base: xray.BaseConfig{DefaultPolicy: "main"}, Policies: []settings.Policy{{ID: "main", SelectionOrder: []string{"all:*"}, NodeFilter: selection.Filter{Include: "not selected yet"}}}}
	cursor := 7
	id, err := chooseAfterProbe(context.Background(), []catalog.Node{{ID: "node", Label: "Available location"}}, nil, config, Paths{}, &xray.Manager{}, &cursor)
	if err != nil || id != "" || cursor != 7 {
		t.Fatalf("unselected bootstrap: id=%q cursor=%d err=%v", id, cursor, err)
	}
	config.Base.DefaultPolicy = "missing"
	if _, err := chooseAfterProbe(context.Background(), nil, nil, config, Paths{}, &xray.Manager{}, &cursor); err == nil {
		t.Fatal("invalid default route silently accepted")
	}
}

func TestRefreshKeepsVerifiedOwnedNodeWithoutProbingAgain(t *testing.T) {
	ports, release := testports.Reserve(t, 1, 1, 1, 1, 3, 1, 1)
	base := xray.DefaultBaseConfig()
	base.APIPort, base.TransparentPort, base.HTTPPort, base.SocksPort = ports[0], ports[1], ports[2], ports[3]
	base.ProbeBudget, base.ProbeBasePort, base.DNSPolicyBasePort = 1, ports[4], ports[5]
	body, err := xray.RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := xray.StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(t.Context())
	defer func() { engine.Close(); stop() }()
	paths, err := xray.NewOwnedRuntime(life, engine.APIClient, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := xray.NewCoreScope(paths, t.Context(), func(context.Context, string, ...string) ([]byte, error) {
		t.Error("owned refresh used a legacy CLI command")
		return nil, errors.New("unexpected CLI command")
	})
	if err != nil {
		t.Fatal(err)
	}
	const selector = "resproxy-main"
	manager := &xray.Manager{CoreScope: func() (*xray.CoreScope, error) { return scope, nil }}
	node := catalog.Node{ID: "existing", Label: "Existing", ProviderID: "fixture", Protocol: "vless", Server: "127.0.0.1", Port: ports[6],
		Credentials: map[string]string{"uuid": "6a3242e6-edef-4e59-82fe-f8b221d7dc3c"}}
	definition, err := xray.RenderOutbound(node)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := paths.BeginSelection(t.Context(), selector, node.ID, definition)
	if err != nil {
		t.Fatal(err)
	}
	config := settings.Config{Base: base, Subscriptions: []settings.Subscription{{ID: "fixture"}},
		Policies: []settings.Policy{{ID: "main", SelectionOrder: []string{"all:*"}}}}
	cursor := 7
	next := node
	next.Label = "Renamed"
	if _, err := chooseAfterProbe(t.Context(), []catalog.Node{next}, []catalog.Node{node}, config, Paths{}, manager, &cursor); !errors.Is(err, xray.ErrOwnedSelectionPending) {
		t.Fatal("pending selection was used as refresh evidence", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	before := paths.SelectionState(selector)
	id, err := chooseAfterProbe(t.Context(), []catalog.Node{next}, []catalog.Node{node}, config, Paths{}, manager, &cursor)
	if err != nil || id != node.ID || cursor != 0 || before != paths.SelectionState(selector) || paths.SelectionState(xray.RefreshProbeTag).Tag != "" {
		t.Fatal("renaming an unchanged live connection attempted a new probe", id, err)
	}
}
