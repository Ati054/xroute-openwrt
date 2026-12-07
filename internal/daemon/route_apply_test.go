package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

const routeApplyFirst = "0123456789abcdef0123456789abcdef"
const routeApplySecond = "fedcba9876543210fedcba9876543210"

func TestInitReloadClassifiesReplyAndOnlyPreSendUnavailability(t *testing.T) {
	for _, test := range []struct {
		name   string
		status string
		err    error
		want   error
	}{
		{name: "unavailable", err: ErrRestartRequired, want: ErrRouteApplyControllerUnavailable},
		{name: "explicit restart", status: "restart", err: ErrRestartRequired, want: ErrRestartRequired},
		{name: "lost reply", err: io.EOF, want: io.EOF},
		{name: "canceled", err: context.Canceled, want: context.Canceled},
		{name: "success", status: "applied"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := initReloadError(reloadResult{Status: test.status}, test.err); got != test.want {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestInitReloadDistinguishesUnavailableUnixSocketFromRestartReply(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Unix sockets are exercised on Linux and ARM")
	}
	paths := Paths{RunRoot: t.TempDir()}
	checkMissing := func() {
		t.Helper()
		for _, id := range []string{"", routeApplyFirst} {
			if err := RequestInitReload(t.Context(), paths, id); !errors.Is(err, ErrRouteApplyControllerUnavailable) || errors.Is(err, ErrRestartRequired) {
				t.Fatalf("unavailable socket did not preserve its distinct status: %v", err)
			}
		}
		if err := RequestReload(t.Context(), paths); !errors.Is(err, ErrRestartRequired) {
			t.Fatalf("legacy reload behavior changed: %v", err)
		}
	}
	checkMissing()
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(paths.RunRoot, "reload.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	socket.SetUnlinkOnClose(false)
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	checkMissing()

	_, stop, err := startReloadServer(t.Context(), paths, func(request reloadRequest) (reloadResult, bool) {
		return reloadResult{Status: "restart"}, true
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	call, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := RequestInitReload(call, paths, ""); !errors.Is(err, ErrRestartRequired) || errors.Is(err, ErrRouteApplyControllerUnavailable) {
		t.Fatalf("explicit structural reply did not request restart: %v", err)
	}
}

func TestInitReloadRejectsSupersededCommittedSnapshotBeforeGraphActivation(t *testing.T) {
	for _, test := range []struct {
		name string
		id   string
	}{
		{name: "without route apply ID"},
		{name: "same ID with modified settings", id: routeApplyFirst},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := settings.Config{Enabled: true}
			controller := newSubscriptionControl(config)
			before := fixtureRouteApplyRevision(test.id, "example.com")
			after := fixtureRouteApplyRevision(test.id, "example.net")
			controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
				return config, before, nil
			}
			controller.applyDerivedGraph = func(ctx context.Context, _ settings.Config, _ *settings.Config) (bool, error) {
				if err := verifyRouteApplyRevision(ctx, func(context.Context) (settings.RouteApplyRevision, error) {
					return before, nil
				}); err != nil {
					t.Fatal("initial revision was rejected", err)
				}
				return true, verifyRouteApplyRevision(ctx, func(context.Context) (settings.RouteApplyRevision, error) {
					return after, nil
				})
			}
			request := reloadRequest{operation: "init-reload", routeApplyID: test.id, ctx: t.Context()}
			if result, _ := controller.handle(request); result.Status != "superseded" {
				t.Fatalf("changed committed settings were admitted: %+v", result)
			}
		})
	}
}

func fixtureRouteApplyRevision(id, rule string) settings.RouteApplyRevision {
	return settings.SnapshotRouteApplyRevision(map[string]map[string]any{
		"main": {"route_apply_id": id, "enabled": "1"},
		"rule": {"destination": rule},
	})
}

func TestInitReloadRejectsCaptureAdmissionBeforeGraphActivation(t *testing.T) {
	active := settings.Config{Enabled: true, RouteEnabled: true}
	for _, readErr := range []error{nil, ErrRestartRequired} {
		name := "in-place"
		if readErr != nil {
			name = "restart"
		}
		t.Run(name, func(t *testing.T) {
			controller := newSubscriptionControl(active)
			before := fixtureRouteApplyRevision(routeApplyFirst, "old.example")
			after := fixtureRouteApplyRevision(routeApplySecond, "new.example")
			controller.recordRouteApply(before, true)
			controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
				return active, after, readErr
			}
			blocked := errors.New("flow offloading enabled")
			controller.checkCaptureAdmission = func(context.Context) error { return blocked }
			controller.applyDerivedGraph = func(context.Context, settings.Config, *settings.Config) (bool, error) {
				t.Fatal("blocked routing settings reached graph activation")
				return false, nil
			}
			var awakened string
			controller.wakeRouteApply = func(id string) { awakened = id }
			request := reloadRequest{operation: "init-reload", routeApplyID: after.ID, ctx: t.Context()}
			result, _ := controller.handle(request)
			if result.Status != "rejected" || result.Error != blocked.Error() ||
				!after.Same(controller.routeRejected) || !before.Same(controller.routeApplied) || awakened != after.ID {
				t.Fatalf("admission reply=%+v applied=%+v rejected=%+v woken=%q", result, controller.routeApplied, controller.routeRejected, awakened)
			}
		})
	}
}

func TestInitReloadRejectsInvalidDNSOnUnreferencedVPN(t *testing.T) {
	controller := newSubscriptionControl(settings.Config{Enabled: true})
	controller.readApplyConfig = func(ctx context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		options := map[string]string{
			"resproxy.main.enabled":           "1",
			"resproxy.@system_vpn[0].id":      "vpn-fixture",
			"resproxy.@system_vpn[0].name":    "WireGuard",
			"resproxy.@system_vpn[0].network": "wg_fixture",
			"resproxy.@system_vpn[0].dns":     "::ffff:255.255.255.255",
		}
		candidate, err := settings.ReadUCI(ctx, func(_ context.Context, key string) (string, error) {
			value, ok := options[key]
			if !ok {
				return "", os.ErrNotExist
			}
			return value, nil
		})
		return candidate, fixtureRouteApplyRevision("", ""), err
	}
	controller.applyReload = func(context.Context, settings.Config, settings.Config) error {
		t.Fatal("invalid unreferenced VPN reached runtime activation")
		return nil
	}
	result, _ := controller.handle(reloadRequest{operation: "init-reload", ctx: t.Context()})
	if result.Status != "rejected" || len(controller.snapshot().SystemVPNs) != 0 {
		t.Fatalf("unexpected invalid VPN reload result: %+v", result)
	}
}

func TestRouteApplyReportsDefinitiveWriteFailureOnlyForExactRevision(t *testing.T) {
	config := settings.Config{Enabled: true}
	candidate := config
	candidate.DNSProxyURL = "https://new.test/dns-query"
	controller := newSubscriptionControl(config)
	controller.routeApplyReady = func() bool { return true }
	previous := fixtureRouteApplyRevision("", "old.test")
	current := fixtureRouteApplyRevision(routeApplyFirst, "new.test")
	read := func(context.Context) (settings.RouteApplyRevision, error) { return current, nil }
	controller.recordRouteApply(previous, true)
	controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		return candidate, current, nil
	}
	attempts := 0
	controller.applyDerivedGraph = func(context.Context, settings.Config, *settings.Config) (bool, error) {
		attempts++
		return true, &routeApplyPreviousVerified{err: routeApplyRuntimeWriteError{err: syscall.EBUSY}}
	}
	request := reloadRequest{operation: "init-reload", ctx: t.Context()}
	if result, _ := controller.handle(request); result.Status != "rejected" {
		t.Fatalf("got %+v, want definitive rejection", result)
	}
	request.routeApplyID = routeApplyFirst
	if result, _ := controller.handle(request); result.Status != "rejected" || attempts != 1 {
		t.Fatalf("known rejection was retried: %+v, attempts=%d", result, attempts)
	}
	if receipt, err := controller.routeApplyStatus(t.Context(), routeApplyFirst, read); err != nil || receipt.Status != "failed" {
		t.Fatalf("matching receipt=%+v, err=%v", receipt, err)
	}
	current = fixtureRouteApplyRevision(routeApplyFirst, "edited.test")
	if receipt, err := controller.routeApplyStatus(t.Context(), routeApplyFirst, read); err != nil || receipt.Status != "pending" {
		t.Fatalf("rejection leaked across revisions: %+v, err=%v", receipt, err)
	}
	current = previous
	if receipt, err := controller.routeApplyStatus(t.Context(), "", read); err != nil || receipt.Status != "applied" {
		t.Fatalf("previous receipt lost during rejection: %+v, err=%v", receipt, err)
	}
}

func TestRouteApplyRevisionChecksCommittedSnapshotAndReadiness(t *testing.T) {
	controller := newSubscriptionControl(settings.Config{Enabled: true})
	ready := true
	controller.routeApplyReady = func() bool { return ready }
	applied := fixtureRouteApplyRevision(routeApplyFirst, "example.com")
	current := applied
	read := func(context.Context) (settings.RouteApplyRevision, error) { return current, nil }
	check := func(id, want string) {
		t.Helper()
		receipt, err := controller.routeApplyStatus(t.Context(), id, read)
		if err != nil || receipt.ID != id || receipt.Status != want {
			t.Fatalf("receipt=%+v err=%v, want status %s", receipt, err, want)
		}
	}
	check(routeApplyFirst, "pending")
	controller.recordRouteApply(applied, true)
	check(routeApplyFirst, "applied")
	check("", "applied")
	current = fixtureRouteApplyRevision(routeApplyFirst, "example.net")
	check(routeApplyFirst, "pending")
	current = fixtureRouteApplyRevision(routeApplySecond, "example.net")
	check(routeApplyFirst, "superseded")
	current = applied
	controller.applyMu.Lock()
	check(routeApplyFirst, "pending")
	controller.applyMu.Unlock()
	ready = false
	check(routeApplyFirst, "pending")
	ready = true
	controller.recoveryMode = true
	check(routeApplyFirst, "pending")
	controller.recoveryMode = false
	current = fixtureRouteApplyRevision("", "example.org")
	controller.recordRouteApply(current, true)
	check("", "applied")
	check(routeApplyFirst, "superseded")
}

func TestGuardedRouteReloadUsesLiveRevisionAndAcknowledgesNoOp(t *testing.T) {
	config := settings.Config{Enabled: true}
	controller := newSubscriptionControl(config)
	controller.routeApplyReady = func() bool { return true }
	current := fixtureRouteApplyRevision(routeApplySecond, "example.com")
	readErr := error(ErrRestartRequired)
	controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		return config, current, readErr
	}
	writes := 0
	controller.persistApplied = func(settings.Config) error { writes++; return nil }
	request := reloadRequest{operation: "reload", routeApplyID: routeApplyFirst, ctx: t.Context()}
	if result, _ := controller.handle(request); result.Status != "superseded" || writes != 0 {
		t.Fatalf("stale request triggered a reload/restart: %+v writes=%d", result, writes)
	}
	current = fixtureRouteApplyRevision(routeApplyFirst, "example.com")
	readErr = nil
	for i := 0; i < 2; i++ {
		if result, _ := controller.handle(request); result.Status != "applied" || writes != 1 {
			t.Fatalf("no-op or retry did not acknowledge exactly once: %+v writes=%d", result, writes)
		}
	}
	current = fixtureRouteApplyRevision(routeApplyFirst, "example.net")
	candidate := config
	candidate.LANInterface = "br-other"
	controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		return candidate, current, nil
	}
	controller.applyDerivedGraph = func(context.Context, settings.Config, *settings.Config) (bool, error) {
		return true, errors.New("publication outcome unknown")
	}
	if result, _ := controller.handle(request); result.Status != "error" {
		t.Fatalf("uncertain publication was confirmed: %+v", result)
	}
	controller.applyDerivedGraph = nil
	candidate = config
	controller.handle(request)
	receipt, err := controller.routeApplyStatus(t.Context(), routeApplyFirst, func(context.Context) (settings.RouteApplyRevision, error) {
		return current, nil
	})
	if err != nil || receipt.Status != "pending" {
		t.Fatalf("no-op after uncertain publication created a runtime receipt: %+v %v", receipt, err)
	}
	if result, _ := controller.handle(reloadRequest{operation: "init-reload", ctx: t.Context()}); result.Status != "restart" {
		t.Fatalf("untagged recovery left an unverified runtime waiting for a receipt: %+v", result)
	}
	controller.applyDerivedGraph = func(context.Context, settings.Config, *settings.Config) (bool, error) { return true, nil }
	if result, _ := controller.handle(request); result.Status != "applied" || !current.Same(controller.routeApplied) {
		t.Fatalf("verified live application did not restore receipt: %+v", result)
	}
}

func TestGraphRouteReloadAcknowledgesPublishedLayoutWithoutRepeatingWork(t *testing.T) {
	candidate := settings.Config{Enabled: true}
	controller := newSubscriptionControl(candidate)
	controller.routeApplyReady = func() bool { return true }
	revision := fixtureRouteApplyRevision(routeApplyFirst, "new-service.test")
	controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		return candidate, revision, nil
	}
	key := xray.GraphRouteKey{Policy: "main", Rule: "service"}
	publications := 0
	controller.applyDerivedGraph = func(_ context.Context, _ settings.Config, applied *settings.Config) (bool, error) {
		publications++
		applied.Base.GraphRoutes = []xray.GraphRouteKey{key}
		return true, nil
	}
	request := reloadRequest{operation: "init-reload", ctx: t.Context()}
	if result, _ := controller.handle(request); result.Status != "applied" {
		t.Fatalf("graph layout did not apply: %+v", result)
	}
	candidate.Base.GraphRoutes = []xray.GraphRouteKey{key}
	if result, _ := controller.handle(request); result.Status != "applied" || publications != 1 {
		t.Fatalf("an identical native reload attempted a second graph publication: %+v, publications=%d", result, publications)
	}
}

func TestAutomaticRouteReloadReusesOnlyAnIdenticalReadyAcknowledgement(t *testing.T) {
	for _, test := range []struct {
		name        string
		ready       bool
		changedLAN  bool
		newDigest   bool
		wantWrites  int
		wantReload  string
		wantReceipt string
	}{
		{name: "duplicate procd event", ready: true, wantReload: "applied", wantReceipt: "applied"},
		{name: "LAN settings changed outside resproxy UCI", ready: true, changedLAN: true, wantReload: "restart"},
		{name: "equivalent runtime under a different digest", ready: true, newDigest: true, wantReload: "applied", wantReceipt: "applied"},
		{name: "controller not ready", wantWrites: 1, wantReload: "applied", wantReceipt: "pending"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := settings.Config{Enabled: true, RouteEnabled: true}
			config.LANInterface = "br-lan"
			controller := newSubscriptionControl(config)
			controller.routeApplyReady = func() bool { return test.ready }
			applied := fixtureRouteApplyRevision(routeApplyFirst, "example.com")
			controller.recordRouteApply(applied, true)
			candidate, current := config, applied
			if test.changedLAN {
				candidate.LANInterface = "br-home"
			}
			if test.newDigest {
				current = fixtureRouteApplyRevision(routeApplyFirst, "example.net")
			}
			controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
				return candidate, current, nil
			}
			var writes, publications, announced int
			controller.persistApplied = func(settings.Config) error { writes++; return nil }
			controller.onApplied = func() { publications++ }
			controller.wakeRouteApply = func(id string) {
				if id != routeApplyFirst {
					t.Fatalf("woke a different Apply: %s", id)
				}
				announced++
			}
			request := reloadRequest{operation: "init-reload", ctx: t.Context()}
			if result, handled := controller.handle(request); !handled || result.Status != test.wantReload {
				t.Fatalf("automatic reload did not complete: handled=%t result=%+v", handled, result)
			}
			if writes != test.wantWrites || publications != test.wantWrites {
				t.Fatalf("writes=%d publications=%d, want %d each", writes, publications, test.wantWrites)
			}
			if test.wantReceipt == "" {
				if announced != 0 {
					t.Fatalf("restart announced the old acknowledgement %d times", announced)
				}
				return
			}
			if announced != 1 {
				t.Fatalf("announced %d times, want 1", announced)
			}
			receipt, err := controller.routeApplyStatus(t.Context(), routeApplyFirst, func(context.Context) (settings.RouteApplyRevision, error) {
				return current, nil
			})
			if err != nil || receipt.Status != test.wantReceipt {
				t.Fatalf("receipt=%+v err=%v, want status %s", receipt, err, test.wantReceipt)
			}
		})
	}
}

func TestRouteApplyDisablesEvenWithAnInvalidUnrelatedSetting(t *testing.T) {
	controller := newSubscriptionControl(settings.Config{Enabled: true, RouteEnabled: true})
	revision := settings.SnapshotRouteApplyRevision(map[string]map[string]any{
		"main": {"enabled": "0", "route_apply_id": routeApplySecond, "max_nodes": "invalid"},
	})
	controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		return settings.Config{}, revision, errors.New("invalid max_nodes")
	}
	request := reloadRequest{operation: "init-reload", routeApplyID: routeApplyFirst, ctx: t.Context()}
	if result, _ := controller.handle(request); result.Status != "superseded" {
		t.Fatalf("stale revision: %+v", result)
	}
	request.routeApplyID = routeApplySecond
	if result, _ := controller.handle(request); result.Status != "restart" {
		t.Fatalf("explicit disable: %+v", result)
	}
}

func TestRouteApplyKeepsReceiptWhenDeviceRollbackCompleted(t *testing.T) {
	config := settings.Config{Enabled: true}
	candidate := config
	candidate.DNSProxyURL = "https://example.net/dns-query"
	controller := newSubscriptionControl(config)
	controller.routeApplyReady = func() bool { return true }
	before := fixtureRouteApplyRevision(routeApplyFirst, "example.com")
	after := fixtureRouteApplyRevision(routeApplySecond, "example.net")
	current := after
	controller.recordRouteApply(before, true)
	controller.readApplyConfig = func(context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		return candidate, current, nil
	}
	controller.applyDerivedGraph = func(context.Context, settings.Config, *settings.Config) (bool, error) {
		return true, &routeApplyPreviousVerified{err: errors.New("candidate files could not be published")}
	}
	request := reloadRequest{operation: "reload", routeApplyID: routeApplySecond, ctx: t.Context()}
	if result, _ := controller.handle(request); result.Status != "error" {
		t.Fatalf("failed candidate was confirmed: %+v", result)
	}
	current = before
	receipt, err := controller.routeApplyStatus(t.Context(), "", func(context.Context) (settings.RouteApplyRevision, error) {
		return current, nil
	})
	if err != nil || receipt.Status != "applied" {
		t.Fatalf("clean rollback lost the preceding receipt: %+v %v", receipt, err)
	}
}
