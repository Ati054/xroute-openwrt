//go:build linux

package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

// A separate managed process forwards the encrypted SS stream. This fixture
// exercises SIP003 process ownership, not a particular plugin's WS/TLS framing.
func TestOwnedSIP003HelperProcess(t *testing.T) {
	if os.Getenv("XROUTE_TEST_OWNED_SIP003") != "1" {
		return
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(os.Getenv("SS_LOCAL_HOST"), os.Getenv("SS_LOCAL_PORT")))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.WriteFile(os.Getenv("XROUTE_TEST_OWNED_SIP003_PID"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer client.Close()
			remote, err := net.DialTimeout("tcp", net.JoinHostPort(os.Getenv("SS_REMOTE_HOST"), os.Getenv("SS_REMOTE_PORT")), time.Second)
			if err != nil {
				return
			}
			defer remote.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(remote, client); done <- struct{}{} }()
			go func() { io.Copy(client, remote); done <- struct{}{} }()
			<-done
			client.Close()
			remote.Close()
			<-done
		}()
	}
}

func TestOwnedSIP003ProcessKeepsStreamAfterSwitchAndEmptyInventory(t *testing.T) {
	testOwnedSIP003ProcessSwitch(t, false, false)
}

func TestOwnedSIP003PolicyGroupKeepsStreamAfterSwitchAndEmptyInventory(t *testing.T) {
	testOwnedSIP003ProcessSwitch(t, true, false)
}

func TestOwnedSIP003CascadeEntryKeepsStreamAfterSwitch(t *testing.T) {
	testOwnedSIP003ProcessSwitch(t, false, true)
}

func testOwnedSIP003ProcessSwitch(t *testing.T, grouped, cascade bool) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	script, pidFile := filepath.Join(root, "helper"), filepath.Join(root, "helper.pid")
	t.Setenv("XROUTE_TEST_OWNED_SIP003", "1")
	t.Setenv("XROUTE_TEST_OWNED_SIP003_BINARY", binary)
	t.Setenv("XROUTE_TEST_OWNED_SIP003_PID", pidFile)
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec \"$XROUTE_TEST_OWNED_SIP003_BINARY\" '-test.run=^TestOwnedSIP003HelperProcess$'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	plugins := sip003.NewManager()
	defer plugins.Close()
	plugins.BinaryPath = func(string) string { return script }
	originA, originB := ownedTunnelOrigin(t, "A"), ownedTunnelOrigin(t, "B")
	target := originA
	var exitPort int
	if cascade {
		exit := ownedTunnelDefinition(t, "socks", originA)["settings"].(map[string]any)
		exitPort = exit["port"].(int)
		target = net.JoinHostPort(exit["address"].(string), strconv.Itoa(exitPort))
	}
	out := ownedTunnelDefinition(t, "shadowsocks", target)
	settings := out["settings"].(map[string]any)
	host, port := settings["address"].(string), settings["port"].(int)
	auth := base64.RawURLEncoding.EncodeToString([]byte(settings["method"].(string) + ":" + settings["password"].(string)))
	query := url.Values{"plugin": {"v2ray-plugin;mode=websocket"}}
	input := []byte("ss://" + auth + "@" + net.JoinHostPort(host, strconv.Itoa(port)) + "?" + query.Encode() + "#SIP003%20helper")
	if grouped {
		server := map[string]any{
			"id": 7, "remarks": "SIP008 helper", "server": host, "server_port": port,
			"method": settings["method"], "password": settings["password"], "plugin": "obfs-local", "plugin_opts": "obfs=http",
		}
		input, _ = json.Marshal(map[string]any{"version": 1, "servers": []any{server}})
	}
	if cascade {
		input, _ = json.Marshal(map[string]any{"proxies": []any{
			map[string]any{
				"name": "SIP003 entry", "type": "ss", "server": host, "port": port,
				"cipher": settings["method"], "password": settings["password"],
				"plugin": "obfs-local", "plugin_opts": "obfs=http",
			},
			map[string]any{
				"name": "SOCKS exit", "type": "socks5", "server": "127.0.0.2",
				"port": exitPort, "dialer-proxy": "SIP003 entry",
			},
		}})
	}
	ctx := t.Context()
	graph, err := subscription.ParseSubscriptionGraph(ctx, "fixture", input, ValidateOutbound, AdmitNodeOutbound)
	connections := 1
	if cascade {
		connections++
	}
	if err != nil || len(graph.Connections) != connections {
		t.Fatal("SIP003 import failed before runtime", err)
	}
	draft, err := graph.CatalogDraft(ctx, "fixture", RenderOutbound, AdmitOwnOutbound)
	if err != nil {
		t.Fatal(err)
	}
	store := connectioncatalog.Store{Root: filepath.Join(root, "catalog"), Admit: AdmitOwnOutbound}
	ref, err := store.Build(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	bindings, _, err := connectioncatalog.Reconcile(ctx, nil, snapshot, nil)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := snapshot.SelectionNodes(bindings, []string{"fixture"})
	if err != nil || len(nodes) != connections {
		t.Fatal("SIP003 node missing from public inventory", err)
	}
	display, err := json.Marshal(selection.PublicInventory(nodes))
	if err != nil || bytes.Contains(display, []byte(sip003.Metadata)) ||
		bytes.Contains(display, []byte(settings["password"].(string))) || bytes.Contains(display, []byte(host)) {
		t.Fatal("private helper metadata or credentials leaked into picker inventory")
	}
	eval, err := snapshot.Evaluate(1, nil, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := graph.Connections[connections-1].ID
	if _, err := snapshot.Resolve(ctx, eval, nodeID, "udp", 443); err == nil {
		t.Fatal("SIP003 helper unexpectedly published UDP")
	}
	plan, err := snapshot.Resolve(ctx, eval, nodeID, "tcp", 443)
	if err != nil || len(plan.Targets) != connections {
		t.Fatal(err)
	}
	definition, err := CompileResolvedPath(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["policy"] = map[string]any{"levels": map[string]any{"0": map[string]any{"connIdle": 2, "uplinkOnly": 2, "downlinkOnly": 2}}}
	body, _ = json.Marshal(cfg)
	releasePorts()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(context.Background())
	var released atomic.Int32
	runtime, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), engine.APIClient, 1<<20, func(ctx context.Context, out map[string]any) (func(), error) {
		release, err := plugins.AcquireOwned(ctx, out)
		if release == nil {
			return nil, err
		}
		return func() { release(); released.Add(1) }, err
	})
	if err != nil {
		engine.Close()
		stop()
		t.Fatal(err)
	}
	defer func() {
		engine.Close()
		stop()
		wait, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := runtime.WaitResourceRelease(wait); err != nil {
			t.Error(err)
		}
	}()
	type publication interface {
		Commit() error
		SelectedTag() string
	}
	begin := func(node string, definition json.RawMessage) (publication, error) {
		if grouped {
			return runtime.BeginPolicySelection(t.Context(), "resproxy-main", "outbound-health-probe", node, definition, false)
		}
		return runtime.BeginSelection(t.Context(), "resproxy-main", node, definition)
	}
	tx, err := begin("plugin-A", definition)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	oldTag := tx.SelectedTag()
	conn, reader := ownedTunnelTCP(t, base.HTTPPort, false)
	ownedTunnelExchange(t, conn, reader, "A")
	if _, err := os.ReadFile(pidFile); err != nil {
		t.Fatal("managed helper process did not start", err)
	}
	second, _ := json.Marshal(ownedTunnelRedirect(originB))
	tx, err = begin("B", second)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	plugins.Sweep(t.Context(), map[string]bool{})
	if released.Load() != 0 {
		t.Fatal("switch released helper before old stream ended")
	}
	ownedTunnelExchange(t, conn, reader, "A")
	fresh, freshReader := ownedTunnelTCP(t, base.HTTPPort, false)
	ownedTunnelExchange(t, fresh, freshReader, "B")
	fresh.Close()
	if runtime.SelectionState("resproxy-main").Tag == oldTag {
		t.Fatal("new flow did not select new physical path")
	}
	conn.Close()
	blockOwned(t, runtime, "resproxy-main")
	if grouped {
		blockOwned(t, runtime, "outbound-health-probe")
	}
	wait, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if err := runtime.WaitIdle(wait); err != nil {
		t.Fatal("plugin path did not actually drain", err)
	}
	if released.Load() != 1 {
		t.Fatal("drained helper resource was not released exactly once")
	}
}
