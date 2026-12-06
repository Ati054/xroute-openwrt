package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

const (
	outlineA = "7231a331-ec21-42f0-a8f7-a210c1cc0221"
	outlineB = "7231a331-ec21-42f0-a8f7-a210c1cc0222"
	outlineC = "7231a331-ec21-42f0-a8f7-a210c1cc0223"
)

func outlineRow(id, host string) string {
	return fmt.Sprintf(`{"id":%q,"remarks":"Toronto","server":%q,"server_port":8388,"password":"outline-fixture-secret","method":"chacha20-ietf-poly1305"}`, id, host)
}

func outlineFeed(rows ...string) []byte {
	return []byte(`{"bytes_used":0,"type":"outline","servers":[` + strings.Join(rows, ",") + `],"version":1}`)
}

func TestSIP008HTTPSAndPartialFileAdmission(t *testing.T) {
	ctx := t.Context()
	first := outlineRow(outlineA, "first.example.test")
	second := outlineRow(outlineB, "2001:db8::1")
	plugin := strings.Replace(outlineRow(outlineC, "plugin.example.test"), `"remarks":`, `"plugin":"unsupported-plugin","remarks":`, 1)
	body := outlineFeed(first, second, first, plugin)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if !strings.Contains(request.Header.Get("Accept"), "application/json") {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("ETag", `"sip008-fixture"`)
		_, _ = w.Write(body)
	}))
	defer server.Close()
	fetched, etag, unchanged, err := subscription.Fetch(ctx, server.Client(), server.URL, "")
	if err != nil || etag != `"sip008-fixture"` || unchanged || !bytes.Equal(fetched, body) {
		t.Fatal("HTTPS feed was not retrieved with its representation", err)
	}
	flat, stats, err := subscription.ParseValidated("outline", fetched, 1, ValidateOutbound)
	if err != nil || len(flat) != 1 || stats.Limited != 1 || stats.Unsupported != 1 || stats.Invalid != 0 {
		t.Fatal("flat admission failed to apply format identity and the node limit", stats, err)
	}
	checked, stats, err := subscription.ParseValidated("outline", fetched, 1, func(node catalog.Node) error {
		if node.Server == "first.example.test" {
			return errors.New("reject first candidate")
		}
		return ValidateOutbound(node)
	})
	if err != nil || len(checked) != 1 || checked[0].Server != "2001:db8::1" || stats.Invalid != 1 || stats.Limited != 0 {
		t.Fatal("failed validation consumed a slot before IPv6 node admission", stats, err)
	}
	graph, err := subscription.ParseSubscriptionGraph(ctx, "outline", fetched, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 2 || graph.Stats.Unsupported != 1 || graph.Stats.Invalid != 0 {
		t.Fatal("graph did not deduplicate the UUID or account for unsupported plugin", graph.Stats, err)
	}
	draft, err := graph.CatalogDraft(ctx, "outline", RenderOutbound, AdmitOwnOutbound)
	if err != nil || len(draft.Bases) != 2 {
		t.Fatal("pinned core did not admit the imported Shadowsocks definitions", err)
	}
	if _, _, err := subscription.PrepareManualInput(ctx, fetched, ValidateOutbound); err == nil || !strings.Contains(err.Error(), "sip008-unsupported-plugin") {
		t.Fatal("pasted configuration did not report unsupported plugin clearly", err)
	}
	plain := outlineFeed(first, second)
	retained, count, err := subscription.PrepareManualInput(ctx, plain, ValidateOutbound)
	if err != nil || count != 2 || !bytes.Equal(retained, plain) {
		t.Fatal("strict manual paste changed a valid SIP008 document", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	root := t.TempDir()
	const token = "00112233445566778899aabbccddeeff"
	if err := os.WriteFile(filepath.Join(root, "xroute-input-"+token), fetched, 0600); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(root, "inputs")
	ref, counts, err := subscription.ImportConfigurationUpload(ctx, root, private, token, ValidateOutbound, func(ctx context.Context, data []byte) (subscription.ManualInputCounts, error) {
		return subscription.ValidateManualFileGraph(ctx, data, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
	})
	if err != nil || counts.Nodes != 2 || counts.Skipped != 1 {
		t.Fatal("file upload drifted from HTTPS admission", counts, err)
	}
	persisted, err := subscription.ReadInput(ctx, private, ref)
	if err != nil || !bytes.Equal(persisted, fetched) {
		t.Fatal("private store changed the original SIP008 representation", err)
	}
}

func TestSIP008InvalidInputsUseSafeDiagnostics(t *testing.T) {
	ctx := t.Context()
	base := outlineRow(outlineA, "first.example.test")
	for _, test := range []struct {
		name, code string
		body       []byte
	}{
		{"unknown version", "sip008-unsupported-version", bytes.Replace(outlineFeed(base), []byte(`"version":1`), []byte(`"version":2`), 1)},
		{"string version", "sip008-unsupported-version", bytes.Replace(outlineFeed(base), []byte(`"version":1`), []byte(`"version":"1"`), 1)},
		{"missing version", "sip008-unsupported-version", []byte(`{"servers":[]}`)},
		{"duplicate root key", "sip008-invalid-json", []byte(`{"version":1,"servers":[],"servers":[]}`)},
		{"ambiguous mixed format", "sip008-invalid-json", []byte(`{"version":1,"servers":[],"outbounds":[]}`)},
		{"invalid servers", "sip008-invalid-servers", []byte(`{"version":1,"servers":null}`)},
		{"empty", "sip008-no-connections", outlineFeed()},
		{"conflicting UUID", "sip008-conflicting-id", outlineFeed(base, outlineRow(strings.ToUpper(outlineA), "second.example.test"))},
		{"nonprintable ID", "sip008-no-connections", outlineFeed(outlineRow("server\n1", "first.example.test"))},
		{"oversized ID", "sip008-no-connections", outlineFeed(outlineRow(strings.Repeat("x", 129), "first.example.test"))},
		{"fractional ID", "sip008-no-connections", outlineFeed(strings.Replace(base, `"`+outlineA+`"`, "1.3", 1))},
		{"string port", "sip008-no-connections", outlineFeed(strings.Replace(base, "8388", `"8388"`, 1))},
		{"duplicate password", "sip008-no-connections", outlineFeed(strings.Replace(base, `"password":`, `"password":"first","password":`, 1))},
		{"unknown plugin", "sip008-unsupported-plugin", outlineFeed(strings.Replace(base, `"remarks":`, `"plugin":"outline-fixture-secret","remarks":`, 1))},
		{"plugin options alone", "sip008-unsupported-plugin", outlineFeed(strings.Replace(base, `"remarks":`, `"plugin_opts":"test=1","remarks":`, 1))},
		{"oversized row", "sip008-no-connections", outlineFeed(strings.Replace(base, "Toronto", strings.Repeat("x", 64<<10), 1))},
	} {
		t.Run(test.name, func(t *testing.T) {
			parsed, _, flatErr := subscription.ParseValidated("outline", test.body, 1, ValidateOutbound)
			graph, graphErr := subscription.ParseSubscriptionGraph(ctx, "outline", test.body, ValidateOutbound, AdmitNodeOutbound)
			for _, err := range []error{flatErr, graphErr} {
				if err == nil || !strings.Contains(err.Error(), test.code) || strings.Contains(err.Error(), "outline-fixture-secret") {
					t.Fatal("incorrect or unsafe SIP008 rejection", err)
				}
			}
			if len(parsed) != 0 || graph.Validated != nil || len(graph.Connections) != 0 {
				t.Fatal("an ambiguous or rejected feed became a publishable source")
			}
		})
	}
	escaped := bytes.Replace(outlineFeed(base), []byte(`"servers"`), []byte(`"ser\u0076ers"`), 1)
	if graph, err := subscription.ParseSubscriptionGraph(ctx, "outline", escaped, ValidateOutbound, AdmitNodeOutbound); err != nil || len(graph.Connections) != 1 {
		t.Fatal("escaped JSON field name was not recognized", err)
	}
}

func TestSIP008PanelIDsAndMissingIDsStayStable(t *testing.T) {
	ctx := t.Context()
	const oldUUID = outlineA
	row := func(field, host string) string {
		data := outlineRow(oldUUID, host)
		return strings.Replace(data, `"id":"`+oldUUID+`",`, field, 1)
	}
	importGraph := func(source string, rows ...string) subscription.ImportedGraph {
		t.Helper()
		graph, err := subscription.ParseSubscriptionGraph(ctx, source, outlineFeed(rows...), ValidateOutbound, AdmitNodeOutbound)
		if err != nil {
			t.Fatal(err)
		}
		return graph
	}
	before := importGraph("outline",
		row(`"id":"ss2022-sg-01",`, "first.example.test"),
		row(`"id":42,`, "second.example.test"),
		row("", "third.example.test"),
		outlineRow(oldUUID, "fourth.example.test"),
	)
	after := importGraph("outline",
		strings.Replace(row(`"id":"",`, "third.example.test"), "outline-fixture-secret", "rotated-fixture-password", 1),
		row(`"id":"42",`, "new-second.example.test"),
		row(`"id":"ss2022-sg-01",`, "new-first.example.test"),
		outlineRow(strings.ToUpper(oldUUID), "new-fourth.example.test"),
	)
	for position, original := range []int{2, 1, 0, 3} {
		old, next := before.Connections[original], after.Connections[position]
		if old.ID != next.ID || old.Base.ProviderIdentity != next.Base.ProviderIdentity {
			t.Fatal("panel identity changed with ordering, endpoint or authentication", position)
		}
	}
	uuid := before.Connections[3]
	legacy := sha256.Sum256([]byte("sip008\x00outline\x00" + oldUUID))
	if uuid.Base.ProviderIdentity != hex.EncodeToString(legacy[:]) {
		t.Fatal("previously stored UUID identity changed")
	}
	other := importGraph("other", row(`"id":42,`, "second.example.test"))
	if other.Connections[0].Base.ProviderIdentity == before.Connections[1].Base.ProviderIdentity {
		t.Fatal("provider ID crossed subscription boundaries")
	}
	conflict := outlineFeed(row("", "third.example.test"),
		strings.Replace(row(`"id":"",`, "third.example.test"), "outline-fixture-secret", "conflicting-fixture-password", 1))
	if after, err := subscription.ParseSubscriptionGraph(ctx, "outline", conflict, ValidateOutbound, AdmitNodeOutbound); err == nil || after.Validated != nil {
		t.Fatal("ambiguous derived identity was assigned by input order", err)
	}
}

func TestSIP008ImportedShadowsocksCarriesTCPAndUDP(t *testing.T) {
	origin := ownedTunnelOrigin(t, "sip008")
	peer, inbound := freePort(t), freePort(t)
	startOwnedTunnelPeer(t, map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": peer, "protocol": "shadowsocks",
			"settings": map[string]any{
				"method": "chacha20-ietf-poly1305", "password": "outline-fixture-secret", "network": []string{"tcp", "udp"},
			},
		}},
		"outbounds": []any{ownedTunnelRedirect(origin)},
	})
	row := strings.Replace(outlineRow(outlineA, "127.0.0.1"), "8388", fmt.Sprint(peer), 1)
	graph, err := subscription.ParseSubscriptionGraph(t.Context(), "outline", outlineFeed(row), ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 1 {
		t.Fatal("could not import local Shadowsocks profile", err)
	}
	outbound, err := RenderOutbound(graph.Connections[0].Base)
	if err != nil {
		t.Fatal(err)
	}
	startOwnedTunnelPeer(t, map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{
			map[string]any{"listen": "127.0.0.1", "port": inbound, "protocol": "http"},
			map[string]any{"listen": "127.0.0.1", "port": inbound + 1, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"}},
		},
		"outbounds": []any{outbound},
	})
	conn, reader := ownedTunnelTCP(t, inbound, false)
	ownedTunnelExchange(t, conn, reader, "sip008")
	_, packet := ownedTunnelUDP(t, inbound+1)
	ownedTunnelDatagrams(t, packet, "sip008")
}

func TestSIP008UUIDPreservesSelectionAcrossEndpointSwaps(t *testing.T) {
	ctx := t.Context()
	const source = "outline"
	initial := outlineFeed(outlineRow(outlineA, "first.example.test"), outlineRow(outlineB, "second.example.test"))
	swapped := outlineFeed(outlineRow(outlineB, "first.example.test"), outlineRow(strings.ToUpper(outlineA), "second.example.test"))
	replaced := outlineFeed(outlineRow(outlineC, "second.example.test"), outlineRow(outlineB, "first.example.test"))
	flat := func(body []byte) []catalog.Node {
		t.Helper()
		nodes, _, err := subscription.ParseValidated(source, body, 10, ValidateOutbound)
		if err != nil || len(nodes) != 2 {
			t.Fatal("could not parse SIP008 fixture", err)
		}
		return nodes
	}
	before, _, err := catalog.Reconcile(source, nil, flat(initial))
	if err != nil {
		t.Fatal(err)
	}
	flatPrevious := before
	if runtime.GOOS != "windows" {
		builder, err := generation.NewNodeBuilder(filepath.Join(t.TempDir(), "records"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer builder.Abort()
		for i, node := range before {
			if err := builder.Append(ctx, fmt.Sprintf("row-%d", i), node); err != nil {
				t.Fatal(err)
			}
		}
		root, err := builder.Seal(ctx)
		if err != nil {
			t.Fatal(err)
		}
		flatPrevious, err = generation.ReadNodeMetadata(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
	}
	after, delta, err := catalog.Reconcile(source, flatPrevious, flat(swapped))
	if err != nil || len(delta.RuntimeChanged) != 2 || after[0].ID != before[1].ID || after[1].ID != before[0].ID {
		t.Fatal("flat reconciliation followed endpoints instead of declared UUIDs", delta, err)
	}
	if changed, delta, err := catalog.Reconcile(source, after, flat(replaced)); err != nil || len(delta.Removed) != 1 || changed[0].ID == before[0].ID {
		t.Fatal("replacement UUID silently inherited the previous flat rule", delta, err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	build := func(body []byte) (*connectioncatalog.Snapshot, []string) {
		t.Helper()
		graph, err := subscription.ParseSubscriptionGraph(ctx, source, body, ValidateOutbound, AdmitNodeOutbound)
		if err != nil {
			t.Fatal(err)
		}
		draft, err := graph.CatalogDraft(ctx, source, RenderOutbound, AdmitOwnOutbound)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(graph)
		if err != nil || bytes.Contains(encoded, []byte("outline-fixture-secret")) || bytes.Contains(encoded, []byte(outlineA)) {
			t.Fatal("public graph data contained raw credentials or provider UUID")
		}
		ref, err := store.Build(ctx, draft)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := store.Open(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = snapshot.Close() })
		return snapshot, []string{graph.Connections[0].ID, graph.Connections[1].ID}
	}
	old, physical := build(initial)
	first, _, err := connectioncatalog.Reconcile(ctx, nil, old, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := build(swapped)
	changed, graphDelta, err := connectioncatalog.Reconcile(ctx, old, next, first)
	if err != nil || len(graphDelta.Changed) != 2 || len(graphDelta.Added) != 0 || changedByPhysical(changed, physical[0]) != changedByPhysical(first, physical[0]) {
		t.Fatal("published graph would remap saved UUID selections", graphDelta, err)
	}
	newUUID, ids := build(replaced)
	rebound, graphDelta, err := connectioncatalog.Reconcile(ctx, next, newUUID, changed)
	if err != nil || len(graphDelta.Removed) != 1 || len(graphDelta.Added) != 1 || changedByPhysical(rebound, ids[0]) == changedByPhysical(first, physical[0]) {
		t.Fatal("replacement UUID silently inherited the previous graph rule", graphDelta, err)
	}
}

func changedByPhysical(bindings connectioncatalog.Bindings, physical string) string {
	for id, ref := range bindings {
		if ref == physical {
			return id
		}
	}
	return ""
}
