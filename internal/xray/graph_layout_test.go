package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGraphLayoutLeavesLegacyTrafficOnOldExitUntilReadbackAndRollsBack(t *testing.T) {
	ctx := t.Context()
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	release := ownedTestLayout(t, &base)
	data, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	release()
	server := fmt.Sprintf("127.0.0.1:%d", base.APIPort)
	engine, err := StartEmbedded(data, server)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	owned, err := NewOwnedRuntime(ctx, engine.APIClient, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := NewCoreScope(owned, ctx, engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager("xray", server, t.TempDir())
	m.CoreScope = func() (*CoreScope, error) { return scope, nil }
	completeStream := make(chan struct{})
	unblockStream := sync.OnceFunc(func() { close(completeStream) })
	defer unblockStream()
	origin := func(marker string) json.RawMessage {
		t.Helper()
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if marker == "previous" && r.URL.Path == "/stream" {
				io.WriteString(w, "previous-start\n")
				w.(http.Flusher).Flush()
				select {
				case <-completeStream:
					io.WriteString(w, "previous-finish\n")
				case <-r.Context().Done():
				}
				return
			}
			io.WriteString(w, marker)
		}))
		t.Cleanup(s.Close)
		definition, err := json.Marshal(ownedTunnelRedirect(strings.TrimPrefix(s.URL, "http://")))
		if err != nil {
			t.Fatal(err)
		}
		return definition
	}
	a, b := origin("previous"), origin("graph")
	tx, err := owned.BeginSelection(ctx, "resproxy-main", "previous", a)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{
		Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", base.HTTPPort),
	})}}
	defer client.CloseIdleConnections()
	check := func(want string) {
		t.Helper()
		client.CloseIdleConnections()
		response, err := client.Get("http://graph-layout.test/")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || string(body) != want {
			t.Fatalf("wanted exit %q, got %q (%v)", want, body, err)
		}
	}
	check("previous")
	flow, err := client.Get("http://graph-layout.test/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Body.Close()
	stream := bufio.NewReader(flow.Body)
	if line, err := stream.ReadString('\n'); err != nil || line != "previous-start\n" {
		t.Fatal("legacy stream did not start", line, err)
	}
	next := base
	key := GraphRouteKey{Policy: "main"}
	next.GraphRoutes = []GraphRouteKey{key}
	layout, err := m.BeginGraphLayout(ctx, base, next)
	var batch *OwnedRouteBatch
	if layout != nil {
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = layout.Rollback(cleanup, batch)
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	check("previous")
	if err := layout.Activate(ctx, nil); err == nil {
		t.Fatal("unverified graph became live")
	}
	plan := func(stage func(OwnedRouteChoice) error) error {
		for _, tag := range append(key.selectors(), GraphProxyOnlySelector(key.Policy)) {
			if err := stage(OwnedRouteChoice{Selector: tag, Node: "graph", Definition: b}); err != nil {
				return err
			}
		}
		return nil
	}
	batch, err = scope.BeginOwnedRouteBatch(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	check("previous")
	if err := layout.Activate(ctx, batch); err != nil {
		t.Fatal(err)
	}
	check("graph")
	unblockStream()
	if finish, err := io.ReadAll(stream); err != nil || string(finish) != "previous-finish\n" {
		t.Fatalf("first graph activation interrupted the legacy stream: %q (%v)", finish, err)
	}
	if err := layout.Rollback(ctx, batch); err != nil {
		t.Fatal(err)
	}
	check("previous")
	if _, err := scope.Paths.Current(ctx, GraphProxyOnlySelector(key.Policy)); err == nil {
		t.Fatal("rolled-back graph layout left its internal selector")
	}
	layout, err = m.BeginGraphLayout(ctx, base, next)
	batch = nil
	if err != nil {
		t.Fatal("could not retry the first graph after rollback", err)
	}
	batch, err = scope.BeginOwnedRouteBatch(ctx, plan)
	if err != nil {
		t.Fatal("rolled-back selectors fenced a fresh graph", err)
	}
	if err := layout.Activate(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if err := batch.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := layout.Commit(); err != nil {
		t.Fatal(err)
	}
	check("graph")
}
