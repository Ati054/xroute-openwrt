package daemon

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestPackageProxyReadyRequiresConfirmedStrictPath(t *testing.T) {
	base := xray.DefaultBaseConfig()
	base.PackagePolicy = "path:cascade-work"
	base.Policies = append(base.Policies, xray.BasePolicy{ID: "packages", PackageOnly: true, ProxyFailure: "block"})
	confirm := func(context.Context, string) (xray.OwnedSelectionState, error) {
		t.Fatal("cannot confirm local package target before graph enrollment")
		return xray.OwnedSelectionState{}, nil
	}
	if got := packageProxyReadyValue(t.Context(), base, confirm); len(got) != 0 {
		t.Fatalf("unprepared listener advertised readiness: %q", got)
	}
	base.GraphRoutes = []xray.GraphRouteKey{{Policy: "packages"}}
	ready := xray.OwnedSelectionState{Tag: "owned-proxy", Fingerprint: "confirmed"}
	path := filepath.Join(t.TempDir(), "package-proxy.ready")
	for _, test := range []struct {
		name  string
		state xray.OwnedSelectionState
		err   error
		want  string
	}{
		{"startup block", xray.OwnedSelectionState{Tag: "block"}, nil, ""},
		{"selected", ready, nil, "path:cascade-work 19079\n"},
		{"lost acknowledgement", ready, xray.ErrOwnedSelectionPending, ""},
		{"recovered", ready, nil, "path:cascade-work 19079\n"},
		{"lan WAN fallback", xray.OwnedSelectionState{Tag: "direct-wan"}, nil, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := packageProxyReadyValue(t.Context(), base, func(_ context.Context, selector string) (xray.OwnedSelectionState, error) {
				if selector != xray.PackageGraphSelector {
					t.Fatalf("unexpected readiness selector %q", selector)
				}
				return test.state, test.err
			})
			if err := replacePackageProxyReady(path, state); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if test.want == "" && !errors.Is(err, os.ErrNotExist) || test.want != "" && (err != nil || string(got) != test.want) {
				t.Fatalf("marker %q, err %v, want %q", got, err, test.want)
			}
		})
	}
}

func TestPackageProxyWatchOnlyPollsConfiguredRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-proxy.ready")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := xray.DefaultBaseConfig()
		changes := make(chan struct{}, 1)
		reads, checks := 0, 0
		current := func() xray.BaseConfig {
			reads++
			return base
		}
		acquire := func() (*xray.CoreScope, error) {
			checks++
			return nil, errors.New("core unavailable")
		}
		go watchPackageProxyReady(ctx, path, current, acquire, changes)
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if reads != 1 || checks != 0 {
			t.Fatalf("disabled watch polled: %d reads, %d core checks", reads, checks)
		}
		base.PackagePolicy = "main"
		changes <- struct{}{}
		synctest.Wait()
		if checks != 1 {
			t.Fatalf("enabling the route did not check it immediately: %d", checks)
		}
		time.Sleep(550 * time.Millisecond)
		synctest.Wait()
		if checks != 2 {
			t.Fatalf("enabled route did not retry a temporarily unavailable core: %d", checks)
		}
		base.PackagePolicy = ""
		changes <- struct{}{}
		synctest.Wait()
		stoppedReads := reads
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if reads != stoppedReads || checks != 2 {
			t.Fatal("disabling the route did not stop background polling")
		}
	})
}

func TestDisabledPackageProxyWatchRetriesMarkerRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-proxy.ready")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(path, "blocker")
	if err := os.WriteFile(blocker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go watchPackageProxyReady(ctx, path, xray.DefaultBaseConfig, func() (*xray.CoreScope, error) {
			t.Error("disabled package routing queried the core")
			return nil, errors.New("unexpected core lookup")
		}, nil)
		synctest.Wait()
		if err := os.Remove(blocker); err != nil {
			t.Fatal(err)
		}
		time.Sleep(550 * time.Millisecond)
		synctest.Wait()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("disabled watch left an old readiness marker: %v", err)
		}
	})
}

func TestPackageGraphCanSwitchPrivatePathOnSameSlot(t *testing.T) {
	base := xray.DefaultBaseConfig()
	base.PackagePolicy = "path:vpn-previous"
	base.Policies = append(base.Policies, xray.BasePolicy{ID: "packages", PackageOnly: true, ProxyFailure: "block"})
	base.GraphRoutes = []xray.GraphRouteKey{{Policy: "main"}, {Policy: "packages"}}
	previous := settings.Config{Base: base}
	next := previous
	next.Base.PackagePolicy = "path:cascade-work"
	if !graphDerivedSettingsOnly(previous, next) {
		t.Fatal("an unchanged package listener could not switch its graph path")
	}
	next.Base.PackagePolicy = "main"
	if graphDerivedSettingsOnly(previous, next) {
		t.Fatal("package routing layout change was treated as a path-only edit")
	}
}

func TestStartupGraphProbesOnlyUnconfirmedBackupAndPackagePaths(t *testing.T) {
	base := xray.DefaultBaseConfig()
	base.PackagePolicy = "main"
	base.Policies[0].DefaultPool = "pkg-default"
	base.GraphRoutes = []xray.GraphRouteKey{{Policy: "main"}, {Policy: "main", Rule: xray.DefaultPoolRouteID}}
	config := settings.Config{Base: base, Policies: []settings.Policy{
		{ID: "device", BackupConnection: "configured-reserve"},
		{ID: "dormant", BackupConnection: "unused-reserve"},
	}}
	device, packages := graphPolicyPool("device"), graphPolicyPool("pkg-default")
	manifest := generation.StateManifest{
		Bindings: connectioncatalog.Bindings{"default": graphPolicyPool("main"), "device": device, "packages": packages},
		Routes: []generation.StateRoute{
			{Policy: "main", Target: "default"},
			{Policy: "device", Target: "device"},
			{Policy: "main", Rule: xray.DefaultPoolRouteID, Target: "packages"},
		},
	}
	want := map[string]bool{device + ":backup": true, packages: true}
	if got := startupGraphProbeFocus(config, manifest, nil); !maps.Equal(got, want) {
		t.Fatalf("startup probed %v, want %v", got, want)
	}
	selected := map[string]string{device: "healthy-primary", packages: "confirmed-package-route"}
	if got := startupGraphProbeFocus(config, manifest, selected); len(got) != 0 {
		t.Fatalf("startup would re-probe acknowledged paths %v", got)
	}
}
