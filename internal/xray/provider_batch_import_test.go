package xray

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

const mixedProviderBatch = `proxies:
  - {name: Unsupported, type: tuic, server: tuic.example.test, port: 443}
  - {name: First, type: socks5, server: first.example.test, port: 1080}
  - {name: Invalid, type: vless, server: invalid.example.test, port: 0, uuid: invalid}
  - {name: Second, type: socks5, server: second.example.test, port: 1080}
proxy-groups:
  - {name: Choice, type: select, proxies: [Unsupported, First, Invalid, Second, DIRECT]}
`

func TestProviderBatchKeepsValidMembersAndStrictInput(t *testing.T) {
	ctx := t.Context()
	graph, err := subscription.ParseSubscriptionGraph(ctx, "batch", []byte(mixedProviderBatch), ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 2 || len(graph.Pools) != 1 || graph.Stats.Invalid != 1 || graph.Stats.Unsupported != 1 {
		t.Fatal("batch did not preserve the two admissible connections", graph.Stats, err)
	}
	members := graph.Pools[0].Members
	if len(members) != 3 || members[0] != graph.Connections[0].ID || members[1] != graph.Connections[1].ID {
		t.Fatal("filtered pool lost its ordering or explicit WAN fallback")
	}
	if _, err := graph.CatalogDraft(ctx, "batch", RenderOutbound, AdmitOwnOutbound); err != nil {
		t.Fatal(err)
	}
	if _, err := subscription.ValidateManualGraph(ctx, []byte(mixedProviderBatch), ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound); err == nil {
		t.Fatal("a graph requiring strict manual validation accepted incompatible entries")
	}
	for _, bad := range []struct {
		body, code string
	}{
		{strings.Replace(mixedProviderBatch, "proxies: [Unsupported, First, Invalid, Second, DIRECT]", "proxies: [Unsupported, DIRECT, First]", 1), "invalid-pool-default"},
		{strings.Replace(mixedProviderBatch, "proxies: [Unsupported, First, Invalid, Second, DIRECT]", "proxies: [Unsupported, First], default-selected: Unsupported", 1), "invalid-pool-default"},
		{strings.Replace(mixedProviderBatch, "port: 1080}", "port: 1080, dialer-proxy: Unsupported}", 1), "invalid-transit-reference"},
		{strings.Replace(mixedProviderBatch, "proxies: [Unsupported, First, Invalid, Second, DIRECT]", "proxies: [Unsupported, Absent, First]", 1), "missing-reference"},
		{strings.Replace(mixedProviderBatch, "proxies: [Unsupported, First, Invalid, Second, DIRECT]", "proxies: [Unsupported, DirectPool], hidden: false}\n  - {name: DirectPool, type: select, proxies: [DIRECT]", 1), "invalid-pool-default"},
	} {
		result, err := subscription.ParseSubscriptionGraph(ctx, "batch", []byte(bad.body), ValidateOutbound, AdmitNodeOutbound)
		if err == nil || !strings.Contains(err.Error(), bad.code) || result.Validated != nil {
			t.Fatal("batch accepted a changed transit or default", bad.code, err)
		}
	}
}

func TestLinkBatchSkipsUnsupportedURIWithoutWeakeningAdmission(t *testing.T) {
	ctx := t.Context()
	body := []byte("tuic://test@tuic.example.test:443\nsocks5://first.example.test:1080\nsocks5://second.example.test:1080")
	graph, err := subscription.ParseSubscriptionGraph(ctx, "batch", body, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || len(graph.Connections) != 2 || graph.Stats.Unsupported != 1 {
		t.Fatal("URI compatibility mode did not retain the supported siblings", graph.Stats, err)
	}
	if _, _, err := subscription.PrepareManualInput(ctx, body, ValidateOutbound); err == nil {
		t.Fatal("strict single/manual API silently ignored an unsupported URI")
	}
}

func TestProviderBatchFileUploadMatchesRefreshAdmission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("private input storage requires Unix modes")
	}
	const token = "00112233445566778899aabbccddeeff"
	ctx := t.Context()
	root := t.TempDir()
	private := filepath.Join(root, "inputs")
	if err := os.WriteFile(filepath.Join(root, "xroute-input-"+token), []byte(mixedProviderBatch), 0600); err != nil {
		t.Fatal(err)
	}
	ref, counts, err := subscription.ImportConfigurationUpload(ctx, root, private, token, ValidateOutbound, func(ctx context.Context, body []byte) (subscription.ManualInputCounts, error) {
		return subscription.ValidateManualFileGraph(ctx, body, ValidateOutbound, AdmitNodeOutbound, RenderOutbound, AdmitOwnOutbound)
	})
	if err != nil || !ref.Valid() || counts.Nodes != 2 || counts.Skipped != 2 {
		t.Fatal("file upload disagreed with provider batch import", counts, err)
	}
	stored, err := subscription.ReadInput(ctx, private, ref)
	if err != nil || string(stored) != mixedProviderBatch {
		t.Fatal("staged graph source was flattened or rewritten", err)
	}
	graph, err := subscription.ParseSubscriptionGraph(ctx, "batch", stored, ValidateOutbound, AdmitNodeOutbound)
	if err != nil || graph.Stats != (subscription.ParseStats{Invalid: 1, Unsupported: 1}) {
		t.Fatal("refresh did not restore the admitted graph", graph.Stats, err)
	}
}
