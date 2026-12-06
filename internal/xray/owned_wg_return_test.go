package xray

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Keep the old inner TCP and UDP sessions active during control-plane work.
// One goroutine owns their I/O; checkpoints ask it for a verified roundtrip.
func ownedWGHeartbeat(old net.Conn, reader *bufio.Reader, packet *net.UDPConn) (func() error, func()) {
	requests := make(chan chan error)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		var last error
		sequence := 0
		exchange := func() error {
			sequence++
			message := fmt.Sprintf("retained-wg-%d\n", sequence)
			old.SetDeadline(time.Now().Add(12 * time.Second))
			if _, err := io.WriteString(old, message); err != nil {
				return err
			}
			line, err := reader.ReadString('\n')
			if err != nil {
				return err
			}
			if line != "A:"+message {
				return fmt.Errorf("old TCP exit or payload changed")
			}
			packet.SetDeadline(time.Now().Add(12 * time.Second))
			frame := append([]byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 7}, []byte(message)...)
			if _, err := packet.Write(frame); err != nil {
				return err
			}
			response := make([]byte, 4096)
			n, err := packet.Read(response)
			if err != nil {
				return err
			}
			if n < 10 || string(response[10:n]) != "A:"+message {
				return fmt.Errorf("old UDP exit or payload changed")
			}
			return nil
		}
		for {
			select {
			case reply := <-requests:
				if last == nil {
					last = exchange()
				}
				reply <- last
			case <-ticker.C:
				if last == nil {
					last = exchange()
				}
			case <-stop:
				return
			}
		}
	}()
	check := func() error {
		reply := make(chan error, 1)
		select {
		case requests <- reply:
		case <-done:
			return fmt.Errorf("old stream heartbeat stopped")
		}
		select {
		case err := <-reply:
			return err
		case <-done:
			return fmt.Errorf("old stream heartbeat stopped")
		}
	}
	shutdown := sync.OnceFunc(func() { close(stop); old.Close(); packet.Close(); <-done })
	return check, shutdown
}

// Returning to the same WG identity is different from switching away to an
// unrelated exit: a second Device can move the peer's receive endpoint while
// the previous Device still owns established inner TCP/UDP sessions.
func TestOwnedWGReturnToSamePeerPreservesOldStream(t *testing.T) {
	originA, originB := ownedTunnelOrigin(t, "A"), ownedTunnelOrigin(t, "B")
	wg := ownedTunnelDefinition(t, "wireguard", originA)
	definition := compiledTunnelFixture(t, wg, nil)
	wg["settings"].(map[string]any)["mtu"] = 1280
	incompatible := compiledTunnelFixture(t, wg, nil)
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	// The production UDP idle timeout is 120s. Use the same short fixture
	// policy as the tunnel matrix so terminal-drain assertions observe actual
	// UDP expiry without changing the runtime or forcing live sessions closed.
	var config map[string]any
	if err := json.Unmarshal(body, &config); err != nil {
		t.Fatal(err)
	}
	config["policy"] = map[string]any{"levels": map[string]any{"0": map[string]any{"connIdle": 3, "uplinkOnly": 1, "downlinkOnly": 1}}}
	body, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(context.Background())
	defer func() { engine.Close(); stop() }()
	var devices atomic.Int32
	paths, err := NewOwnedRuntimeForCoreWithResources(life, t.Context(), engine.APIClient, 2<<20, func(_ context.Context, out map[string]any) (func(), error) {
		if out["protocol"] == "wireguard" {
			devices.Add(1)
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	selectPath := func(node string, body json.RawMessage) {
		t.Helper()
		tx, err := paths.BeginSelection(t.Context(), "resproxy-main", node, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	selectPath("WG-A", definition)
	probe, err := paths.AcquireFor(t.Context(), "independent-health-probe", definition)
	if err != nil {
		t.Fatal(err)
	}
	probe.Release()
	if devices.Load() != 1 {
		t.Fatal("active/probe duplicated WireGuard Device")
	}
	old, reader := ownedTunnelTCP(t, base.HTTPPort, false)
	ownedTunnelExchange(t, old, reader, "A")
	control, packet := ownedTunnelUDP(t, base.SocksPort)
	ownedTunnelDatagrams(t, packet, "A")
	heartbeat, stopHeartbeat := ownedWGHeartbeat(old, reader, packet)
	defer stopHeartbeat()
	checkOld := func() {
		t.Helper()
		if err := heartbeat(); err != nil {
			t.Fatal("WG return-to-A changed old stream", err)
		}
	}
	// Provider changes to native-supported key spellings must reuse the same
	// actual Device while established sessions are active, not report busy.
	root, parents, err := DecodePath(definition)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := ownedWGKey(root["settings"].(map[string]any)["secretKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	peer := root["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)
	public, err := ownedWGKey(peer["publicKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	for i, encode := range []func([]byte) string{base64.RawStdEncoding.EncodeToString, base64.URLEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString, func(key []byte) string { return strings.ToUpper(hex.EncodeToString(key)) }} {
		root["protocol"] = "WIREGUARD"
		root["settings"].(map[string]any)["secretKey"] = encode(secret)
		peer["publicKey"] = encode(public)
		body, err := json.Marshal(root)
		if err != nil {
			t.Fatal(err)
		}
		alias, err := EncodePath(body, parents)
		if err != nil {
			t.Fatal(err)
		}
		lease, err := paths.AcquireFor(t.Context(), fmt.Sprintf("alias-%d", i), alias)
		if err != nil {
			t.Fatal("equivalent key encoding created a false family conflict", err)
		}
		lease.Release()
		checkOld()
	}
	if devices.Load() != 1 {
		t.Fatal("key spelling created another WireGuard Device")
	}
	next, err := json.Marshal(ownedTunnelRedirect(originB))
	if err != nil {
		t.Fatal(err)
	}
	selectPath("B", next)
	checkOld()
	// Changing MTU creates an incompatible config, not a second independent
	// identity. Admission must fail before any constructor while A still drains.
	if lease, err := paths.AcquireFor(t.Context(), "changed-WG", incompatible); err == nil {
		lease.Release()
		t.Fatal("busy same-identity changed config was admitted")
	}
	if devices.Load() != 1 {
		t.Fatal("conflicting WireGuard constructed before drain")
	}
	selectPath("WG-A", definition)
	fresh, freshReader := ownedTunnelTCP(t, base.HTTPPort, false)
	ownedTunnelExchange(t, fresh, freshReader, "A")
	for sequence := 0; sequence < 4; sequence++ {
		checkOld()
		ownedTunnelExchange(t, fresh, freshReader, "A")
	}
	checkOld()
	if devices.Load() != 1 {
		t.Fatal("return-to-A duplicated WireGuard Device")
	}
	fresh.Close()
	stopHeartbeat()
	old.Close()
	control.Close()
	packet.Close()
	blockOwned(t, paths, "resproxy-main")
	wait, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := paths.WaitIdle(wait); err != nil {
		t.Fatal("WireGuard anchor did not drain", err)
	}
	paths.mu.Lock()
	charged, families := paths.statefulUsed, len(paths.wgFamilies)
	paths.mu.Unlock()
	if charged != 0 || families != 0 {
		t.Fatal("terminal drain kept WireGuard reservation")
	}
}
