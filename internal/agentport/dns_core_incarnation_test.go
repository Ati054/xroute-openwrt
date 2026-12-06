package agentport

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

func TestHealthRegistryCoreIncarnationCapturesNonceAndFencesOldPublisher(t *testing.T) {
	comm, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Skip("process identity requires procfs")
	}
	identity, err := dnsroute.ProcessCore(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	identity.Incarnation = strings.Repeat("a", 32)
	routes := dnsroute.New([]string{"resproxy-main"})
	routes.SetCore(identity)
	root := t.TempDir()
	pool, ready := filepath.Join(root, "pool.json"), filepath.Join(root, "ready")
	if err := os.WriteFile(pool, []byte(`{"version":3,"health_policies":{},"outbounds":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ready, []byte(fmt.Sprint(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	runtime := newXraySelectorRuntime(Options{HealthPoolFile: pool, XrayReadyFile: ready, XrayProcessName: strings.TrimSpace(string(comm)), DNSRoutes: routes})
	runtime.command = func(_ context.Context, _ time.Duration, _ string, args ...string) ([]byte, error) {
		if len(args) > 1 && args[1] == "lso" {
			return outboundTagsJSON(), nil
		}
		t.Fatalf("unexpected command %v", args)
		return nil, nil
	}
	if _, reset, err := runtime.Reload(); err != nil || !reset {
		t.Fatalf("initial nonce reload: reset=%v err=%v", reset, err)
	}
	if runtime.xrayIdentity != identity {
		t.Fatal("health discarded actual admitted core nonce")
	}
	old := runtime.routePublisher
	old("resproxy-main", "a")
	read := func() (stamp dnsroute.Stamp) {
		routes.Read("resproxy-main", func(value dnsroute.Stamp) { stamp = value })
		return
	}
	if stamp := read(); stamp.Tag != "a" || stamp.CoreID != identity.Incarnation {
		t.Fatal("initial health publisher was not admitted")
	}
	identity.Incarnation = strings.Repeat("b", 32)
	routes.SetCore(identity)
	old("resproxy-main", "stale")
	if read().Tag != "" {
		t.Fatal("old health publisher revived replaced core")
	}
	if _, reset, err := runtime.Reload(); err != nil || !reset {
		t.Fatalf("same-process replacement reload: reset=%v err=%v", reset, err)
	}
	runtime.routePublisher("resproxy-main", "b")
	old("resproxy-main", "stale")
	if stamp := read(); stamp.Tag != "b" || stamp.CoreID != identity.Incarnation {
		t.Fatal("health publisher lost replacement nonce fencing")
	}
}
