package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

func TestOwnedWGDirectAndCascadeShareActiveCarrier(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	wg := ownedTunnelDefinition(t, "wireguard", "")
	settings := wg["settings"].(map[string]any)
	peer := settings["peers"].([]any)[0].(map[string]any)
	host, _, err := net.SplitHostPort(peer["endpoint"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// A loopback origin would be the WireGuard client's own virtual loopback.
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	directOrigin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "direct")
	}))
	directOrigin.Listener.Close()
	directOrigin.Listener = listener
	directOrigin.Start()
	defer directOrigin.Close()
	exit := ownedTunnelDefinition(t, "vless", ownedTunnelOrigin(t, "cascade"))
	direct := compiledTunnelFixture(t, wg, nil)
	exact := compiledTunnelFixture(t, exit, wg)
	// The same device may come from wg-quick or a native JSON source. Xray
	// reduces both address forms to host addresses and uses the same defaults.
	settings["address"] = []string{"10.14.0.2/32", "fd14::2/128"}
	settings["mtu"] = 1420
	peer["keepAlive"] = 0
	peer["preSharedKey"] = ""
	alias := compiledTunnelFixture(t, exit, wg)
	otherUnderlay := compiledTunnelFixture(t, wg, ownedTunnelDefinition(t, "socks", ""))

	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	release := ownedTestLayout(t, &base)
	body, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	engine, err := StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	var devices atomic.Int32
	paths, err := NewOwnedRuntimeForCoreWithResources(ctx, ctx, engine.APIClient, 2<<20, func(_ context.Context, out map[string]any) (func(), error) {
		if out["protocol"] == "wireguard" {
			devices.Add(1)
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := NewCoreScope(paths, ctx, engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	const route, cascade = "resproxy-main", "outbound-health-probe"
	apply := func(definition json.RawMessage) error {
		batch, err := scope.BeginOwnedRouteBatch(ctx, func(stage func(OwnedRouteChoice) error) error {
			if err := stage(OwnedRouteChoice{Selector: route, Node: "direct", Definition: direct}); err != nil {
				return err
			}
			if definition == nil {
				return stage(OwnedRouteChoice{Selector: cascade, StaticTag: "block"})
			}
			return stage(OwnedRouteChoice{Selector: cascade, Node: "cascade", Definition: definition})
		})
		if err != nil {
			if batch != nil {
				if rollbackErr := batch.Rollback(); rollbackErr != nil {
					t.Fatal("failed selection could not roll back", rollbackErr)
				}
			}
			return err
		}
		return batch.Commit()
	}
	if err := apply(nil); err != nil {
		t.Fatal(err)
	}
	directConn, err := dnsroute.DialConnect(ctx, base.HTTPPort, listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer directConn.Close()
	directReader := bufio.NewReader(directConn)
	checkDirect := func() {
		t.Helper()
		directConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(directConn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", listener.Addr()); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(directReader, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal("existing WireGuard request failed", err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "direct" {
			t.Fatal("direct route lost its exit", err)
		}
	}
	checkDirect()
	for name, definition := range []json.RawMessage{exact, alias} {
		if err := apply(definition); err != nil {
			t.Fatalf("direct route and compatible cascade case %d could not coexist: %v", name, err)
		}
		via, reader := ownedTunnelTCP(t, base.ProbeBasePort, false)
		ownedTunnelExchange(t, via, reader, "cascade")
		via.Close()
		checkDirect()
	}
	if err := apply(otherUnderlay); !errors.Is(err, ErrOwnedWireGuardConflict) {
		t.Fatal("same identity was admitted through a different network underlay or conflict was misreported", err)
	}
	checkDirect()
	if err := apply(nil); err != nil {
		t.Fatal("cascade binding could not be removed while WireGuard was active", err)
	}
	checkDirect()
	if current, err := scope.ConfirmedSelection(ctx, cascade); err != nil || current.Tag != "block" || devices.Load() != 1 {
		t.Fatal("binding removal left an unexpected selector or duplicated WireGuard", err, devices.Load())
	}
}
