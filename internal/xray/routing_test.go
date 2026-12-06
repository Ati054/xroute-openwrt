package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type routingFake struct {
	overrides map[string]string
	base      map[string]string
	applied   [][]byte
	failNext  bool
}

type routingReadCounter struct {
	OwnedPathAPI
	reads, batches int
	modify         func(command.PathControlResponse) command.PathControlResponse
}

func (a *routingReadCounter) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	result, err := a.OwnedPathAPI.OwnedControl(ctx, request)
	switch request.Action {
	case "current":
		a.reads++
	case "current-many":
		a.batches++
		if err == nil && a.modify != nil {
			result = a.modify(result)
		}
	}
	return result, err
}

func TestRoutingPublicationBatchesLiveSelectorReadback(t *testing.T) {
	previous := DefaultBaseConfig()
	previous.ProbeBudget = 16
	for i := 1; i <= 6; i++ {
		previous.Policies = append(previous.Policies, BasePolicy{
			ID: fmt.Sprintf("device-%d", i), SourceCIDRs: []string{fmt.Sprintf("192.0.2.%d/32", i)}, DeviceRules: true,
		})
	}
	releasePorts := ownedTestLayout(t, &previous)
	body, err := RenderBase(previous)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	server := fmt.Sprintf("127.0.0.1:%d", previous.APIPort)
	engine, err := StartEmbedded(body, server)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	api := &routingReadCounter{OwnedPathAPI: engine.APIClient}
	owned, err := NewOwnedRuntime(t.Context(), api, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	tags := balancerTags(previous)
	if len(tags) <= command.MaxPathSelectorBatch || len(tags)%command.MaxPathSelectorBatch == 1 {
		t.Fatalf("fixture needs multiple full or partial batches, got %d selectors", len(tags))
	}
	for _, tag := range tags {
		target := "block"
		if tag == "resproxy-main" {
			target = "direct-wan"
		}
		if err := owned.SelectFrom(t.Context(), tag, "", target); err != nil {
			t.Fatal(err)
		}
	}
	scope, err := NewCoreScope(owned, t.Context(), engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	next := previous
	next.Policies = previous.Policies[:len(previous.Policies)-1]
	next, stable := next.RetainPolicySlots(previous)
	if !stable {
		t.Fatal("fixture changed a surviving listener")
	}
	manager := NewManager("xray", server, t.TempDir())
	manager.CoreScope = func() (*CoreScope, error) { return scope, nil }
	if err := manager.PublishRoutingRemoval(t.Context(), previous, next, true); err != nil {
		t.Fatal(err)
	}
	want := 2 * ((len(tags) + command.MaxPathSelectorBatch - 1) / command.MaxPathSelectorBatch)
	if api.reads != 0 || api.batches != want {
		t.Fatalf("readbacks for %d selectors: %d singles, %d batches, want %d batches", len(tags), api.reads, api.batches, want)
	}
	t.Logf("route removal confirmed all %d selector slots using %d RPCs across both sweeps; previous implementation used %d", len(tags), api.batches, 2*len(tags))
	if selected, err := owned.Current(t.Context(), "resproxy-main"); err != nil || selected != "direct-wan" {
		t.Fatal("publication changed the live main override", selected, err)
	}
}

func TestRoutingSelectorBatchRejectsMalformedReadback(t *testing.T) {
	engine, owned := ownedSelectorFixture(t)
	api := &routingReadCounter{OwnedPathAPI: engine.APIClient}
	owned.api = api
	tags := []string{"resproxy-main", RefreshProbeTag}
	for _, tc := range []struct {
		name   string
		modify func(command.PathControlResponse) command.PathControlResponse
	}{
		{"missing", func(r command.PathControlResponse) command.PathControlResponse {
			r.Selections = r.Selections[:1]
			return r
		}},
		{"extra", func(r command.PathControlResponse) command.PathControlResponse {
			r.Selections = append(r.Selections, r.Selections[0])
			return r
		}},
		{"duplicate", func(r command.PathControlResponse) command.PathControlResponse {
			r.Selections[0] = r.Selections[1]
			return r
		}},
		{"uninstalled", func(r command.PathControlResponse) command.PathControlResponse {
			r.Selections[0].Tag, r.Selections[0].Installed = "missing-handler", false
			return r
		}},
		{"unversioned", func(r command.PathControlResponse) command.PathControlResponse {
			r.Selections[0].Revision = 0
			return r
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api.modify = tc.modify
			if _, err := owned.currentRoutingSelections(t.Context(), tags); err == nil {
				t.Fatal("invalid selector response was accepted")
			}
		})
	}
	api.modify = nil
	if _, err := owned.currentRoutingSelections(t.Context(), []string{tags[0], tags[0]}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("server accepted repeated selector: %v", err)
	}
	if _, err := owned.currentRoutingSelections(t.Context(), []string{tags[0], "missing-selector"}); status.Code(err) != codes.NotFound {
		t.Fatalf("server accepted unknown selector: %v", err)
	}
}

func TestRoutingPublicationKeepsOwnedCoreAcrossCompilationAndReadback(t *testing.T) {
	engine, owned := ownedSelectorFixture(t)
	const selector = "resproxy-main"
	selectedTag := commitOwned(t, owned, selector, "initial", 441)
	scope, err := NewCoreScope(owned, t.Context(), engine.Command)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager("xray", engine.server, t.TempDir())
	manager.Run = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("unscoped routing command")
	}
	captures := 0
	manager.CoreScope = func() (*CoreScope, error) {
		captures++
		return scope, nil
	}
	previous := DefaultBaseConfig()
	previous.ProbeBudget = 1
	next := previous
	next.Policies = []BasePolicy{{ID: "main", Rules: []RouteRule{{ID: "direct", Action: "direct", Domains: []string{"example.test"}}}}}
	if err := manager.PublishRouting(t.Context(), previous, next); err != nil {
		t.Fatal(err)
	}
	if captures != 1 {
		t.Fatalf("routing update captured its core %d times", captures)
	}
	actual, err := scope.ConfirmedSelection(t.Context(), selector)
	if err != nil || actual.Tag != selectedTag || actual.Node != "initial" {
		t.Fatal("routing compilation replaced the confirmed owned selection", err)
	}
}

func (fake *routingFake) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	if len(args) < 2 || args[0] != "api" {
		return nil, errors.New("unexpected command")
	}
	switch args[1] {
	case "bi":
		tag := args[len(args)-1]
		return []byte("Selecting Override:\n  - " + fake.overrides[tag] + "\n- Selects: " + fake.base[tag] + "\n"), nil
	case "bo":
		fake.overrides[args[len(args)-2]] = args[len(args)-1]
		return nil, nil
	case "adrules":
		body, err := os.ReadFile(args[len(args)-1])
		if err != nil {
			return nil, err
		}
		var document struct {
			Routing struct {
				Balancers []struct {
					Tag      string   `json:"tag"`
					Selector []string `json:"selector"`
				} `json:"balancers"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(body, &document); err != nil {
			return nil, err
		}
		if fake.failNext {
			fake.failNext = false
			return nil, errors.New("simulated reload rejection")
		}
		fake.applied = append(fake.applied, body)
		for _, balancer := range document.Routing.Balancers {
			// The pinned core preserves the latest override during publication.
			fake.base[balancer.Tag] = balancer.Selector[0]
		}
		return nil, nil
	}
	return nil, errors.New("unexpected action")
}

func TestRoutingPublicationPreservesLiveSelectorThroughReload(t *testing.T) {
	previous := DefaultBaseConfig()
	next := previous
	next.Policies = []BasePolicy{{ID: "main", Rules: []RouteRule{{ID: "government", Action: "direct", Domains: []string{"gosuslugi.ru"}}}}}
	fake := &routingFake{overrides: map[string]string{"resproxy-main": "resproxy-main-active"}, base: map[string]string{}}
	manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
	manager.Run = fake.run
	if err := manager.PublishRouting(context.Background(), previous, next); err != nil {
		t.Fatal(err)
	}
	if len(fake.applied) != 1 || fake.base["resproxy-main"] != "resproxy-main-active" ||
		fake.overrides["resproxy-main"] != "resproxy-main-active" ||
		!strings.Contains(string(fake.applied[0]), "domain:gosuslugi.ru") {
		t.Fatalf("routing reload lost the live handler: base=%v overrides=%v", fake.base, fake.overrides)
	}
}

func TestRoutingPublicationRollsBackRejectedUpdate(t *testing.T) {
	previous := DefaultBaseConfig()
	next := previous
	next.Policies = []BasePolicy{{ID: "main", Rules: []RouteRule{{ID: "government", Action: "direct", Domains: []string{"gosuslugi.ru"}}}}}
	fake := &routingFake{overrides: map[string]string{"resproxy-main": "resproxy-main-active"}, base: map[string]string{}, failNext: true}
	manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
	manager.Run = fake.run
	if err := manager.PublishRouting(context.Background(), previous, next); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected confirmed rollback, got %v", err)
	}
	if len(fake.applied) != 1 || strings.Contains(string(fake.applied[0]), "gosuslugi.ru") ||
		fake.overrides["resproxy-main"] != "resproxy-main-active" {
		t.Fatalf("previous route was not restored: base=%v overrides=%v", fake.base, fake.overrides)
	}
}

func TestRoutingPublicationAllowsLargeRuleCompilation(t *testing.T) {
	previous := DefaultBaseConfig()
	next := previous
	next.Policies = []BasePolicy{{ID: "main", Rules: []RouteRule{{ID: "country", Action: "direct", Country: "ru", UseGeoIP: true, CountryCIDRs: []string{"203.0.113.0/24"}}}}}
	fake := &routingFake{overrides: map[string]string{"resproxy-main": "resproxy-main-active"}, base: map[string]string{}}
	manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
	manager.Run = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[1] == "adrules" {
			if !strings.Contains(strings.Join(args, " "), "--timeout=25") {
				return nil, errors.New("adrules kept its three-second RPC deadline")
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) < 25*time.Second {
				return nil, errors.New("large routing command received selector deadline")
			}
		}
		return fake.run(ctx, binary, args...)
	}
	if err := manager.PublishRouting(context.Background(), previous, next); err != nil {
		t.Fatal(err)
	}
}

func TestRoutingRollbackSurvivesCancelledUpdate(t *testing.T) {
	previous := DefaultBaseConfig()
	next := previous
	next.Policies = []BasePolicy{{ID: "main", Rules: []RouteRule{{ID: "example", Action: "direct", Domains: []string{"example.com"}}}}}
	fake := &routingFake{overrides: map[string]string{"resproxy-main": "resproxy-main-active"}, base: map[string]string{}}
	manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := true
	manager.Run = func(call context.Context, binary string, args ...string) ([]byte, error) {
		if call.Err() != nil {
			return nil, call.Err()
		}
		if args[1] == "adrules" && first {
			first = false
			cancel()
			return nil, context.Canceled
		}
		return fake.run(call, binary, args...)
	}
	err := manager.PublishRouting(ctx, previous, next)
	if err == nil || !strings.Contains(err.Error(), "rolled back") || len(fake.applied) != 1 {
		t.Fatalf("cancelled update did not restore routing: %v, applied %d", err, len(fake.applied))
	}
}

func TestUnchangedRoutingNeedsNoCoreMutation(t *testing.T) {
	config := DefaultBaseConfig()
	manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
	manager.Run = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("unchanged routing called core")
		return nil, nil
	}
	if err := manager.PublishRouting(context.Background(), config, config); err != nil {
		t.Fatal(err)
	}
}

func TestLargeCIDRRoutingReceivesBoundedBudget(t *testing.T) {
	previous := DefaultBaseConfig()
	next := DefaultBaseConfig()
	cidrs := make([]string, 4097)
	for i := range cidrs {
		cidrs[i] = "203.0.113.0/24"
	}
	next.Policies[0].Rules = []RouteRule{{ID: "ru", Action: "direct", Country: "ru", UseGeoIP: true, CountryCIDRs: cidrs}}
	if StartupTimeout(previous) != 20*time.Second || StartupTimeout(next) != 330*time.Second {
		t.Fatal("wrong startup budgets")
	}
	fake := &routingFake{overrides: map[string]string{"resproxy-main": "resproxy-main-active"}, base: map[string]string{}}
	manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
	manager.Run = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		if args[1] == "adrules" {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) < 300*time.Second || !strings.Contains(strings.Join(args, " "), "--timeout=300") {
				t.Fatal("large table lacks bounded compilation budget")
			}
		}
		return fake.run(ctx, binary, args...)
	}
	if err := manager.PublishRouting(context.Background(), previous, next); err != nil {
		t.Fatal(err)
	}
}

func TestRoutingCompilationAllowsSwitchAndNeverRestoresOldSnapshot(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprint(rollback), func(t *testing.T) {
			previous := DefaultBaseConfig()
			next := DefaultBaseConfig()
			next.Policies[0].Rules = []RouteRule{{ID: "example", Action: "direct", Domains: []string{"example.com"}}}
			fake := &routingFake{overrides: map[string]string{"resproxy-main": "old"}, base: map[string]string{}}
			manager := NewManager("xray", "127.0.0.1:10085", t.TempDir())
			started, release := make(chan struct{}), make(chan struct{})
			first := true
			manager.Run = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
				if args[1] == "adrules" && first {
					first = false
					close(started)
					<-release
					if rollback {
						return nil, errors.New("update rejected")
					}
				}
				return fake.run(ctx, binary, args...)
			}
			done := make(chan error, 1)
			go func() { done <- manager.PublishRouting(context.Background(), previous, next) }()
			<-started
			switched := make(chan struct{})
			go func() {
				MutationMu.Lock()
				fake.overrides["resproxy-main"] = "latest"
				MutationMu.Unlock()
				close(switched)
			}()
			select {
			case <-switched:
			case <-time.After(time.Second):
				close(release)
				<-done
				t.Fatal("routing compilation blocked live selector")
			}
			close(release)
			err := <-done
			if rollback && (err == nil || !strings.Contains(err.Error(), "rolled back")) {
				t.Fatalf("rollback not confirmed: %v", err)
			}
			if !rollback && err != nil {
				t.Fatal(err)
			}
			if fake.overrides["resproxy-main"] != "latest" {
				t.Fatal("publication/rollback restored stale override")
			}
		})
	}
}
