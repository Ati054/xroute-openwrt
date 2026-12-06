package xray

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestResolvedPathKeepsAllXHTTPStreamsOnOneCapturedTransit(t *testing.T) {
	body := []byte(`{"outbounds":[{"tag":"Parent","protocol":"socks","settings":{"address":"192.0.2.1","port":1080}},{"tag":"Exit","protocol":"vless","settings":{"address":"192.0.2.2","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"sockopt":{"dialerProxy":"Parent"},"network":"xhttp","security":"tls","tlsSettings":{"serverName":"upload.example.test","alpn":["h2"]},"xhttpSettings":{"extra":{"downloadSettings":{"network":"xhttp","address":"192.0.2.3","port":8443,"security":"tls","tlsSettings":{"serverName":"download.example.test","alpn":["h3"]},"sockopt":{"dialerProxy":"Parent"}}}}}}]}`)
	g, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "feed", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	d, err := g.CatalogDraft(t.Context(), "feed", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e, err := s.Evaluate(7, nil, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Resolve(t.Context(), e, g.Connections[1].ID, "tcp", 443)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(p.Targets) != 2 || len(p.Bases) != 2 {
		t.Fatal("unrelated catalog targets materialized")
	}
	definition, err := CompileResolvedPath(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	out, parents, err := DecodePath(definition)
	if err != nil || len(parents) != 1 {
		t.Fatal(parents, err)
	}
	refs := pathReferences(out)
	if len(refs) != 2 || refs[0] != parents[0].Tag || refs[1] != parents[0].Tag {
		t.Fatal("download/upload took different paths", refs)
	}
	// A caller cannot alter pool/path identity and keep the original witness.
	p.Targets[1].Graph.Transit = "missing"
	if _, err := CompileResolvedPath(t.Context(), p); err == nil {
		t.Fatal("modified path accepted with a stale witness")
	}
}

func TestResolvedPathMaterializesOnlyTheSelectedPoolMember(t *testing.T) {
	body := []byte(`{"proxies":[{"name":"A","type":"socks5","server":"192.0.2.1","port":1080},{"name":"B","type":"socks5","server":"192.0.2.2","port":1080}],"proxy-groups":[{"name":"Choice","type":"select","proxies":["A","B"],"default-selected":"B"}]}`)
	g, err := subscription.ParseConnectionGraphAdmitted(t.Context(), "feed", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	d, err := g.CatalogDraft(t.Context(), "feed", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pool := g.Pools[0]
	choices := map[string]string{pool.ID: pool.Options.Preferred}
	e, err := s.Evaluate(9, nil, choices)
	if err != nil {
		t.Fatal(err)
	}
	choices[pool.ID] = g.Connections[0].ID
	p, err := s.Resolve(t.Context(), e, pool.ID, "tcp", 443)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Bases) != 1 || len(p.Targets) != 2 || p.Choices[pool.ID] != g.Connections[1].ID {
		t.Fatal("pool was flattened or reread mutable selection")
	}
	definition, err := CompileResolvedPath(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Settings struct {
			Address string `json:"address"`
		} `json:"settings"`
	}
	if json.Unmarshal(definition, &out) != nil || out.Settings.Address != "192.0.2.2" {
		t.Fatal("wrong selected exit")
	}
	p.Choices[pool.ID] = g.Connections[0].ID
	if _, err := CompileResolvedPath(t.Context(), p); err == nil {
		t.Fatal("modified selection accepted with the original witness")
	}
}

func TestResolvedPathCompilesInlineProviderWithSelectedTransit(t *testing.T) {
	ctx := t.Context()
	feed := []byte(`{
	  "proxies":[{"name":"Entry","type":"socks5","server":"192.0.2.1","port":1080}],
	  "proxy-providers":{"local":{"type":"inline","override":{"dialer-proxy":"Transit","udp":false},
	    "payload":[{"name":"Exit","type":"socks5","server":"192.0.2.2","port":1080}]}},
	  "proxy-groups":[{"name":"Transit","type":"select","proxies":["Entry"]},
	    {"name":"Output","type":"select","use":["local"]}]
	}`)
	g, err := subscription.ParseConnectionGraphAdmitted(ctx, "feed", feed, ValidateOutbound, AdmitNodeOutbound)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := g.CatalogDraft(ctx, "feed", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "graph"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	output, entrance := g.Pools[1].ID, g.Pools[0].ID
	evaluation, err := snapshot.Evaluate(1, nil, map[string]string{output: g.Connections[1].ID, entrance: g.Connections[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.Resolve(ctx, evaluation, output, "udp", 443); err == nil {
		t.Fatal("inline provider UDP restriction was lost")
	}
	plan, err := snapshot.Resolve(ctx, evaluation, output, "tcp", 443)
	if err != nil {
		t.Fatal(err)
	}
	definition, err := CompileResolvedPath(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	root, parents, err := DecodePath(definition)
	if err != nil || len(parents) != 1 {
		t.Fatal("inline provider lost its selected transit", err)
	}
	refs := pathReferences(root)
	var transit map[string]any
	if err := json.Unmarshal(parents[0].Definition, &transit); err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0] != parents[0].Tag || objectMap(root["settings"])["address"] != "192.0.2.2" || objectMap(transit["settings"])["address"] != "192.0.2.1" {
		t.Fatal("resolved inline service did not preserve its entry and exit")
	}
}
