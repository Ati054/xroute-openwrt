package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func connectOwnedDNS(t *testing.T, port int, headers string, expected int) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = fmt.Fprintf(conn, "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n%s\r\n", headers); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, fmt.Sprint(expected)) {
		conn.Close()
		t.Fatal("scoped DNS CONNECT returned unexpected status", line, err)
	}
	for {
		line, err = reader.ReadString('\n')
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	t.Cleanup(func() { conn.Close() })
	return conn, reader
}

func TestOwnedDNSPathCONNECTUsesExactPinnedExitAndRejectsOtherScopes(t *testing.T) {
	originA, originB := ownedTunnelOrigin(t, "A"), ownedTunnelOrigin(t, "B")
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	releasePorts := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, cancel := context.WithCancel(t.Context())
	defer func() { engine.Close(); cancel() }()
	runtime, err := NewOwnedRuntime(life, engine.APIClient, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(node, destination string) string {
		definition, err := json.Marshal(ownedTunnelRedirect(destination))
		if err != nil {
			t.Fatal(err)
		}
		tx, err := runtime.BeginSelection(t.Context(), "resproxy-main", node, definition)
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return tx.SelectedTag()
	}
	old := publish("A", originA)
	pin, err := runtime.PinDNSPath(old)
	if err != nil {
		t.Fatal(err)
	}
	if pin.Context() != life || !pin.Valid() || pin.Headers().Get("X-XRoute-Core") != runtime.CoreID() || pin.Tag() != old {
		t.Fatal("DNS pin did not capture actual core/path lifetime")
	}
	publish("B", originB)
	headers := fmt.Sprintf("X-XRoute-Core: %s\r\nX-XRoute-Path: %s\r\n", runtime.CoreID(), old)
	conn, reader := connectOwnedDNS(t, base.DNSPolicyBasePort, headers, 200)
	ownedTunnelExchange(t, conn, reader, "A")
	current, currentReader := connectOwnedDNS(t, base.DNSPolicyBasePort, "", 200)
	ownedTunnelExchange(t, current, currentReader, "B")
	current.Close()
	for _, test := range []struct {
		port, status int
		headers      string
	}{
		{base.HTTPPort, 403, headers},
		{base.DNSPolicyBasePort, 409, strings.Replace(headers, runtime.CoreID(), strings.Repeat("0", 32), 1)},
		{base.DNSPolicyBasePort, 409, fmt.Sprintf("X-XRoute-Core: %s\r\nX-XRoute-Path: xroute-owned-%s-ffffffffffffffff\r\n", runtime.CoreID(), runtime.CoreID())},
		{base.DNSPolicyBasePort, 409, "X-XRoute-Core: \r\nX-XRoute-Path: \r\n"},
		{base.DNSPolicyBasePort, 403, headers + "X-XRoute-Path: duplicate\r\n"},
	} {
		denied, _ := connectOwnedDNS(t, test.port, test.headers, test.status)
		denied.Close()
	}
	pin.Release()
	blockOwned(t, runtime, "resproxy-main")
	// The dispatched connection owns its own actual producer lifetime. A query
	// pin can end without aborting an established transfer through the old exit.
	ownedTunnelExchange(t, conn, reader, "A")
	conn.Close()
	// Default directional inactivity checks can finish across two five-second
	// policy intervals after the final copy completes. Observe actual drain.
	wait, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	if err = runtime.WaitIdle(wait); err != nil {
		t.Fatal(err)
	}
	missing, _ := connectOwnedDNS(t, base.DNSPolicyBasePort, headers, 409)
	missing.Close()
}
