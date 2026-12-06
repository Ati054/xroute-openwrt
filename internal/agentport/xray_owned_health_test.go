package agentport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/testports"
	"github.com/Ati054/xroute-openwrt/internal/xray"
	command "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type ownedHealthTestAPI struct {
	xray.OwnedPathAPI
	selects, installs atomic.Int32
	missing           atomic.Bool
	unavailable       atomic.Bool
}

func (a *ownedHealthTestAPI) OwnedControl(ctx context.Context, request command.PathControlRequest) (command.PathControlResponse, error) {
	if a.unavailable.Load() && (request.Action == "current" || request.Action == "select" || request.Action == "select-fence") {
		return command.PathControlResponse{}, status.Error(codes.Unavailable, "test local control unavailable")
	}
	if request.Action == "select" {
		a.selects.Add(1)
	}
	response, err := a.OwnedPathAPI.OwnedControl(ctx, request)
	if request.Action == "current" && response.Tag != "block" && response.Tag != "direct-wan" && a.missing.Load() {
		response.Installed = false
	}
	return response, err
}
func (a *ownedHealthTestAPI) OwnedInstall(ctx context.Context, tag string, body json.RawMessage) (command.PathControlResponse, error) {
	a.installs.Add(1)
	return a.OwnedPathAPI.OwnedInstall(ctx, tag, body)
}

type ownedHealthFixture struct {
	runtime    *xraySelectorRuntime
	controller *healthController
	paths      *xray.OwnedRuntime
	api        *ownedHealthTestAPI
	scope      *xray.CoreScope
	base       xray.BaseConfig
	observed   atomic.Int32
	epoch      *atomic.Value
}

func newOwnedHealthFixture(t *testing.T) *ownedHealthFixture {
	t.Helper()
	base := xray.DefaultBaseConfig()
	base.ProbeBudget = 1
	ports, releasePorts := testports.Reserve(t, 1, 1, 1, 1, 1, base.ProbeLaneCount()+1)
	base.APIPort, base.HTTPPort, base.SocksPort, base.TransparentPort, base.DNSPolicyBasePort, base.ProbeBasePort = ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	base.Policies[0].Rules = []xray.RouteRule{{ID: "sample", Action: "proxy", ProxyOutageAction: "wan", Domains: []string{"domain:probe.invalid"}}}
	body, err := xray.RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	releasePorts()
	engine, err := xray.StartEmbedded(body, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	life, stop := context.WithCancel(context.Background())
	t.Cleanup(func() { engine.Close(); stop() })
	api := &ownedHealthTestAPI{OwnedPathAPI: engine.APIClient}
	paths, err := xray.NewOwnedRuntime(life, api, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := xray.NewCoreScope(paths, t.Context(), func(context.Context, string, ...string) ([]byte, error) {
		t.Error("owned health used raw command runner")
		return nil, errors.New("raw command tripwire")
	})
	if err != nil {
		t.Fatal(err)
	}
	epoch := new(atomic.Value)
	epoch.Store("fixture-policy-v1")
	opts := Options{CoreScope: func() (*xray.CoreScope, error) { return scope, nil }, PolicyGeneration: func() string { return epoch.Load().(string) }, ProbeURL: fmt.Sprintf("http://127.0.0.1:%d", base.ProbeBasePort)}
	runtime := newXraySelectorRuntime(opts)
	runtime.ownedScope = scope
	runtime.ownedPolicyEpoch = "fixture-policy-v1"
	runtime.poolSignature = "fixture-v1"
	runtime.pool = healthPool{Policies: map[string][]string{"resproxy-main": {"A", "B"}}, HealthPolicies: map[string]healthPolicyContract{"resproxy-main": {WANFallbackSelector: xray.WANFallbackTag("main"), Candidates: []string{"A", "B"}}}, Outbounds: map[string]json.RawMessage{"A": json.RawMessage(`{"protocol":"vless","settings":{"address":"127.0.0.1","port":441,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}}`), "B": json.RawMessage(`{"protocol":"vless","settings":{"address":"127.0.0.1","port":442,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}}`)}}
	fixture := &ownedHealthFixture{runtime: runtime, controller: &healthController{opts: opts, runtime: runtime, state: healthState{"resproxy-main": newPolicyHealthState()}}, paths: paths, api: api, scope: scope, base: base, epoch: epoch}
	runtime.routePublisher = func(string, string) { fixture.observed.Add(1) }
	initial, err := paths.BeginPolicySelection(t.Context(), "resproxy-main", xray.WANFallbackTag("main"), "block", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := initial.Commit(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, selector := range []string{"resproxy-main", xray.WANFallbackTag("main"), "outbound-health-probe"} {
			tx, err := paths.BeginStaticSelection(context.Background(), selector, "block")
			if err == nil {
				if err := tx.Commit(); err != nil {
					t.Error(err)
				}
			}
		}
	})
	return fixture
}

func (f *ownedHealthFixture) selectNode(t *testing.T, node string) {
	t.Helper()
	if _, err := f.controller.currentNode("resproxy-main"); err != nil {
		t.Fatal(err)
	}
	if err := f.controller.selectNode("resproxy-main", node); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedHealthCurrentIsReadOnlyAndRejectsMissingHandler(t *testing.T) {
	f := newOwnedHealthFixture(t)
	f.selectNode(t, "A")
	beforeSelect, beforeInstall, beforeObserve := f.api.selects.Load(), f.api.installs.Load(), f.observed.Load()
	f.runtime.pool.Outbounds["A"] = f.runtime.pool.Outbounds["B"] // Current must not repair a changed definition.
	for n := 0; n < 3; n++ {
		if current, err := f.runtime.Current("resproxy-main"); err != nil || current != "A" {
			t.Fatal(current, err)
		}
	}
	f.api.missing.Store(true)
	if _, err := f.runtime.Current("resproxy-main"); !errors.Is(err, errHealthYield) {
		t.Fatal("missing selected handler was confirmed", err)
	}
	if f.api.selects.Load() != beforeSelect || f.api.installs.Load() != beforeInstall || f.observed.Load() != beforeObserve {
		t.Fatal("Current mutated selector/helper or published DNS")
	}
	f.api.missing.Store(false)
}

func TestOwnedHealthStaleDecisionCannotReplaceHealthyNodeOrAuthorizeWAN(t *testing.T) {
	for _, aba := range []bool{false, true} {
		t.Run(fmt.Sprint(aba), func(t *testing.T) {
			f := newOwnedHealthFixture(t)
			f.selectNode(t, "A")
			old := *f.controller.state["resproxy-main"].ownedDecision
			pin, err := f.paths.Pin(old.State.Tag)
			if err != nil {
				t.Fatal(err)
			}
			defer pin.Release()
			change := func(node string) {
				t.Helper()
				group, err := f.paths.BeginPolicySelection(t.Context(), "resproxy-main", xray.WANFallbackTag("main"), node, f.runtime.pool.Outbounds[node], false)
				if err != nil {
					t.Fatal(err)
				}
				if err := group.Commit(); err != nil {
					t.Fatal(err)
				}
			}
			change("B")
			if aba {
				change("A")
			}
			before, err := f.paths.ObserveSelection(t.Context(), "resproxy-main")
			if err != nil {
				t.Fatal(err)
			}
			selects := f.api.selects.Load()
			if err := f.runtime.SelectOwnedWithProof("resproxy-main", "block", old); !errors.Is(err, xray.ErrOwnedSelectionStale) {
				t.Fatal("stale decision selected block", err)
			}
			if _, err := f.runtime.ReconcileOwnedRuleFallback("resproxy-main", true, old); !errors.Is(err, errHealthYield) {
				t.Fatal("stale decision authorized WAN", err)
			}
			after, err := f.paths.ObserveSelection(t.Context(), "resproxy-main")
			if err != nil || after != before || f.api.selects.Load() != selects {
				t.Fatal("stale decision mutated routing", before, after, err)
			}
		})
	}
}

func TestOwnedHealthWANAuthorizationSurvivesSameContractButNotNewContract(t *testing.T) {
	f := newOwnedHealthFixture(t)
	if _, err := f.controller.currentNode("resproxy-main"); err != nil {
		t.Fatal(err)
	}
	proof := *f.controller.state["resproxy-main"].ownedDecision
	if active, err := f.runtime.ReconcileOwnedRuleFallback("resproxy-main", true, proof); err != nil || !active {
		t.Fatal(active, err)
	}
	f.selectNode(t, "block")
	if current, err := f.paths.Current(t.Context(), xray.WANFallbackTag("main")); err != nil || current != "direct-wan" {
		t.Fatal("same contract revoked confirmed WAN", current, err)
	}
	f.runtime.poolSignature = "fixture-v2"
	f.selectNode(t, "block")
	if current, err := f.paths.Current(t.Context(), xray.WANFallbackTag("main")); err != nil || current != "block" {
		t.Fatal("new contract inherited old WAN authorization", current, err)
	}
}

func TestOwnedHealthProbeLateCleanupCannotChangeNewJob(t *testing.T) {
	f := newOwnedHealthFixture(t)
	job := func(node string) *ownedProbeSession {
		scoped := *f.runtime
		scoped.ownedProbeJob = &ownedProbeJob{scope: f.scope}
		if err := scoped.claimOwnedProbeJob(); err != nil {
			t.Fatal(err)
		}
		defer scoped.releaseOwnedProbeJob()
		if err := scoped.selectOwnedProbe(f.scope, "outbound-health-probe", node, true); err != nil {
			t.Fatal(err)
		}
		return scoped.ownedProbeJob.sessions[0]
	}
	old := job("A")
	fresh := job("B")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := old.close(ctx); err != nil {
		t.Fatal(err)
	}
	if actual, err := f.paths.ObserveSelection(ctx, "outbound-health-probe"); err != nil || actual.Tag != fresh.state.Tag || actual.Revision != fresh.state.Revision {
		t.Fatal("late cleanup changed new probe", actual, err)
	}
	if err := fresh.close(ctx); err != nil {
		t.Fatal(err)
	}
	if actual, err := f.paths.Current(ctx, "outbound-health-probe"); err != nil || actual != "block" {
		t.Fatal("new probe did not release lane", actual, err)
	}
}

func TestOwnedHealthProbeCleanupRecoversWithoutAnotherProbe(t *testing.T) {
	f := newOwnedHealthFixture(t)
	scoped := *f.runtime
	scoped.ownedProbeJob = &ownedProbeJob{scope: f.scope}
	if err := scoped.claimOwnedProbeJob(); err != nil {
		t.Fatal(err)
	}
	if err := scoped.selectOwnedProbe(f.scope, "outbound-health-probe", "A", true); err != nil {
		t.Fatal(err)
	}
	f.api.unavailable.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := scoped.closeOwnedProbeSessions(ctx); err == nil {
		t.Fatal("unavailable control unexpectedly cleaned the probe")
	}
	scoped.releaseOwnedProbeJob()
	next := *f.runtime
	next.ownedProbeJob = &ownedProbeJob{scope: f.scope}
	if err := next.claimOwnedProbeJob(); !errors.Is(err, errHealthYield) {
		t.Fatal("lane reused before failed cleanup completed", err)
	}
	f.api.unavailable.Store(false)
	if err := f.runtime.closeOwned(ctx); err != nil {
		t.Fatal("cleanup did not recover independently", err)
	}
	if actual, err := f.paths.Current(ctx, "outbound-health-probe"); err != nil || actual != "block" {
		t.Fatal("idle probe root remained selected", actual, err)
	}
	if err := f.paths.WaitIdle(ctx); err != nil {
		t.Fatal("recovered cleanup retained its root", err)
	}
}

func TestOwnedHealthLiveActiveProbeUsesExactRootAndReleasesLane(t *testing.T) {
	f := newOwnedHealthFixture(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer origin.Close()
	endpoint := origin.Listener.Addr().String()
	body, err := json.Marshal(map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	f.runtime.pool.Outbounds["A"] = body
	f.selectNode(t, "A")
	original := healthTargets
	healthTargets = append(healthTargets[:0:0], original...)
	defer func() { healthTargets = original }()
	for n := range healthTargets {
		healthTargets[n].url = "http://probe.invalid/health"
		healthTargets[n].status = 204
	}
	installs := f.api.installs.Load()
	result := f.runtime.ProbeAvailabilityWithRequest("A", availabilityProbeRequest{policyProbeScope: f.controller.probeScope("resproxy-main")})
	if !result.OK || result.Deferred || result.LocalFailure {
		t.Fatal("active route probe failed", result)
	}
	if f.api.installs.Load() != installs {
		t.Fatal("active probe cloned the production transport")
	}
	if actual, err := f.paths.Current(t.Context(), "outbound-health-probe"); err != nil || actual != "block" {
		t.Fatal("HTTP job did not release lane", actual, err)
	}
	if current, err := f.runtime.Current("resproxy-main"); err != nil || current != "A" {
		t.Fatal("probe changed production route", current, err)
	}
}

func TestOwnedHealthPolicyEpochInvalidatesOldOutageWithoutChangingPool(t *testing.T) {
	f := newOwnedHealthFixture(t)
	if _, err := f.controller.currentNode("resproxy-main"); err != nil {
		t.Fatal(err)
	}
	old := *f.controller.state["resproxy-main"].ownedDecision
	if active, err := f.runtime.ReconcileOwnedRuleFallback("resproxy-main", true, old); err != nil || !active {
		t.Fatal(active, err)
	}
	f.epoch.Store("fixture-policy-v2")
	if _, err := f.runtime.ReconcileOwnedRuleFallback("resproxy-main", true, old); !errors.Is(err, errHealthYield) {
		t.Fatal("unadmitted policy generation accepted old proof", err)
	}
	f.runtime.ownedPolicyEpoch = "fixture-policy-v2" // admission of the replacement view; pool remains identical
	if _, err := f.runtime.ReconcileOwnedRuleFallback("resproxy-main", true, old); !errors.Is(err, errHealthYield) {
		t.Fatal("new generation adopted old outage receipt", err)
	}
	f.selectNode(t, "block")
	if actual, err := f.paths.Current(t.Context(), xray.WANFallbackTag("main")); err != nil || actual != "block" {
		t.Fatal("changed policy retained old WAN authorization", actual, err)
	}
}

func TestOwnedHealthReloadTracksSecurityGenerationWithoutDNSPublisher(t *testing.T) {
	f := newOwnedHealthFixture(t)
	f.runtime.probeSelector = "outbound-health-background"
	f.runtime.pool.Version = 3
	body, err := json.Marshal(f.runtime.pool)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pool.json")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	f.runtime.opts.HealthPoolFile = path
	f.runtime.command = func(context.Context, time.Duration, string, ...string) ([]byte, error) {
		t.Error("owned Reload used raw inventory/retirement")
		return nil, errors.New("raw tripwire")
	}
	f.runtime.retiredByPolicy = map[string][]string{"resproxy-main": {"unowned-old-entry"}}
	if _, reset, err := f.runtime.Reload(); err != nil || !reset {
		t.Fatal("initial owned reload failed", reset, err)
	}
	if f.runtime.ownedScope.ID != f.scope.ID || f.runtime.opts.DNSRoutes != nil {
		t.Fatal("background did not retain its independent core identity")
	}
	f.epoch.Store("fixture-policy-v2")
	if _, reset, err := f.runtime.Reload(); err != nil || !reset || f.runtime.ownedPolicyEpoch != "fixture-policy-v2" {
		t.Fatal("same pool failed to admit new security generation", reset, err)
	}
}

func TestOwnedHealthReloadRejectsUnrenderedServiceSelectorsBeforeMutation(t *testing.T) {
	for _, accessOnly := range []bool{false, true} {
		t.Run(fmt.Sprint(accessOnly), func(t *testing.T) {
			f := newOwnedHealthFixture(t)
			f.runtime.pool.Version = 3
			contract := f.runtime.pool.HealthPolicies["resproxy-main"]
			if accessOnly {
				contract.Policy.CandidateServiceAccess = map[string][]string{"group": {"service"}}
			} else {
				contract.Policy.CandidateServiceIDs = []string{"service"}
			}
			f.runtime.pool.HealthPolicies["resproxy-main"] = contract
			body, err := json.Marshal(f.runtime.pool)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "pool.json")
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			f.runtime.opts.HealthPoolFile = path
			beforeSignature, beforeEpoch := f.runtime.poolSignature, f.runtime.ownedPolicyEpoch
			selects, installs := f.api.selects.Load(), f.api.installs.Load()
			if _, _, err := f.runtime.Reload(); err == nil || errors.Is(err, errHealthYield) {
				t.Fatal("unsupported service contract was not explicitly rejected", err)
			}
			if f.runtime.poolSignature != beforeSignature || f.runtime.ownedPolicyEpoch != beforeEpoch || f.api.selects.Load() != selects || f.api.installs.Load() != installs {
				t.Fatal("rejected service contract mutated admitted runtime")
			}
		})
	}
}
