//go:build linux

package xray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func TestLegacyXrayDetourCarriesLocalRealityTraffic(t *testing.T) {
	ctx := t.Context()
	const id = "11111111-1111-4111-8111-111111111111"
	const shortID = "0011223344556677"
	origin := ownedTunnelOrigin(t, "legacy-reality")
	fallback := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	fallback.EnableHTTP2 = true
	fallback.StartTLS()
	t.Cleanup(fallback.Close)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer := freePort(t)
	startOwnedTunnelPeer(t, map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": peer, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": id}}},
			"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
				"target": fallback.Listener.Addr().String(), "privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()),
				"serverNames": []string{"localhost"}, "shortIds": []string{shortID},
			}},
		}},
		"outbounds": []any{ownedTunnelRedirect(origin)},
	})
	entry := ownedTunnelDefinition(t, "socks", fmt.Sprintf("127.0.0.1:%d", peer))
	entry["tag"] = "entry"
	exit := map[string]any{
		"tag": "exit", "protocol": "vless",
		// Only the SOCKS fixture rewrites this destination to the actual peer.
		"settings":      map[string]any{"address": "127.0.0.2", "port": peer, "id": id, "encryption": "none"},
		"proxySettings": map[string]any{"tag": "entry"},
		"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
			"serverName": "localhost", "fingerprint": "chrome", "shortId": shortID,
			"publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		}},
	}
	body, err := json.Marshal(map[string]any{"outbounds": []any{entry, exit}})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := subscription.ParseConnectionGraphAdmitted(ctx, "fixture", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 2 {
		t.Fatal("not admitted as a two-hop REALITY profile", err)
	}
	draft, err := graph.CatalogDraft(ctx, "fixture", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	store := connectioncatalog.Store{Root: filepath.Join(t.TempDir(), "catalog"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	selection, err := snapshot.Evaluate(1, nil, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	node := graph.Connections[1].ID
	plan, err := snapshot.Resolve(ctx, selection, node, "tcp", 443)
	if err != nil || len(plan.Targets) != 2 {
		t.Fatal("lost the required entry from the REALITY path", err)
	}
	definition, err := CompileResolvedPath(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := ownedTestLayout(t, &base)
	configuration, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	engine, err := StartEmbedded(configuration, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	paths, err := NewOwnedRuntime(ctx, engine.APIClient, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	change, err := paths.BeginSelection(ctx, "resproxy-main", node, definition)
	if err != nil {
		t.Fatal(err)
	}
	if err := change.Commit(); err != nil {
		t.Fatal(err)
	}
	conn, reader := ownedTunnelTCP(t, base.HTTPPort, false)
	ownedTunnelExchange(t, conn, reader, "legacy-reality")
}
