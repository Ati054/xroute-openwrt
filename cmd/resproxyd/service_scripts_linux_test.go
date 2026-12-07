//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartRegistersProcdWithoutAnUnsupervisedGuard(t *testing.T) {
	dir := t.TempDir()
	body, err := os.ReadFile("../../files/resproxy.init")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(body), ". /lib/functions.sh", "")
	script = strings.ReplaceAll(script, "/usr/bin/resproxyd", "mock_daemon")
	harness := `
config_load() { :; }
config_get() {
	case "$2.$3" in
		main.TYPE) eval "$1=main";;
		main.enabled|main.route_enabled) eval "$1=1";;
		*) return 1;;
	esac
}
pgrep() { return 1; }
mock_daemon() { echo "daemon:$*"; return 1; }
logger() { echo "log:$*"; }
procd_open_instance() { echo "open:$*"; }
procd_set_param() { echo "param:$*"; }
procd_close_instance() { echo close; }
extra_command() { :; }
`
	path := filepath.Join(dir, "start.sh")
	if err := os.WriteFile(path, []byte(harness+script+"\nstart_service\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", path).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, want := range []string{"open:gateway", "param:command mock_daemon run", "param:respawn 3600 15 0", "close"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %q: %s", want, out)
		}
	}
	if strings.Contains(string(out), "daemon:capture-protect") {
		t.Fatalf("init installed a guard without a running rollback owner: %s", out)
	}
}

func TestBootRestoresScopedSourcePolicyWithoutAbortingBoot(t *testing.T) {
	body, err := os.ReadFile("../../files/resproxy-guard.init")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ enabled, result string }{{"0", "0"}, {"0", "1"}, {"1", "0"}} {
		path := filepath.Join(t.TempDir(), "boot.sh")
		harness := "mock_daemon() { echo daemon:$*; return " + test.result + "; }\nlogger() { echo logged; }\nmock_init() { return " + test.enabled + "; }\n"
		script := strings.NewReplacer("/usr/bin/resproxyd", "mock_daemon", "/etc/init.d/resproxy enabled", "mock_init enabled").Replace(string(body))
		if err := os.WriteFile(path, []byte(harness+script+"\nstart\necho BOOT_CONTINUED\n"), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", path).CombinedOutput()
		if err != nil || strings.Contains(string(out), "daemon:capture-bootstrap") != (test.enabled == "0") ||
			!strings.Contains(string(out), "BOOT_CONTINUED") || strings.Contains(string(out), "daemon:capture-protect") {
			t.Fatalf("boot did not use nonblocking scoped recovery: %v %s", err, out)
		}
	}
}

func TestDisabledRestartReleasesFirewallEvenIfDNSRestoreFails(t *testing.T) {
	body, err := os.ReadFile("../../files/resproxy.init")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := strings.NewReplacer(". /lib/functions.sh", "", "/usr/bin/resproxyd", "mock_daemon", "/var/run/resproxy/", dir+"/").Replace(string(body))
	harness := `
logger() { :; }
mock_daemon() { echo "$1"; [ "$1" != dns-restore ]; }
config_load() { :; }
config_get() {
 case "$2.$3" in
  main.TYPE) eval "$1=main";;
  main.enabled) eval "$1=${TEST_ENABLED:-}";;
  main.route_enabled) eval "$1=invalid";;
  *) return 1;;
 esac
}
stop() { service_stopped; }
start() { echo UnexpectedStart; }
restart
`
	path := filepath.Join(dir, "disabled.sh")
	if err := os.WriteFile(path, []byte("extra_command() { :; }\n"+script+harness), 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "sh", path)
	command.Env = append(os.Environ(), "TEST_ENABLED=0")
	out, err := command.CombinedOutput()
	if err == nil || strings.TrimSpace(string(out)) != "dns-restore\ncapture-release" {
		t.Fatalf("disabled restart did not finish capture cleanup and report DNS failure: %v, %s", err, out)
	}
	command = exec.CommandContext(t.Context(), "sh", path)
	command.Env = append(os.Environ(), "TEST_ENABLED=")
	out, err = command.CombinedOutput()
	if err == nil || len(out) != 0 {
		t.Fatalf("incomplete UCI was treated as explicit disable: %v, %s", err, out)
	}
}

func TestRestartReassertsTheProtectedTransitionBeforeStarting(t *testing.T) {
	body, err := os.ReadFile("../../files/resproxy.init")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := strings.ReplaceAll(string(body), ". /lib/functions.sh", "")
	script = strings.ReplaceAll(script, "/usr/bin/resproxyd", "mock_daemon")
	script = strings.ReplaceAll(script, "/var/run/resproxy/", dir+"/")
	harness := `
mock_daemon() { echo "$1"; }
load_enable_flags() { enabled=1; route_enabled=1; }
stop() { echo stop; service_stopped; }
start() { echo start; }
restart
`
	path := filepath.Join(dir, "restart.sh")
	if err := os.WriteFile(path, []byte("extra_command() { :; }\n"+script+harness), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "sh", path).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "capture-protect\nstop\ndns-restore\ncapture-reassert\nstart" {
		t.Fatalf("incorrect transition guard lifecycle: %v, %s", err, out)
	}
}

func TestOverviewReloadReportsCompletionOutsideTheRPCProcess(t *testing.T) {
	body, err := os.ReadFile("../../files/resproxy-overview-reload")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := strings.ReplaceAll(string(body), "/etc/init.d/resproxy reload", `sh "$XROUTE_MOCK_RELOAD"`)
	script = strings.ReplaceAll(script, "/var/run/resproxy/overview-activation", dir+"/receipts")
	mock := `
for i in $(seq 300); do
 if [ -f "$XROUTE_GATE" ]; then
  exit "$XROUTE_RELOAD_RESULT"
 fi
 sleep 0.01
done
exit 1
`
	harness := `
set -eu
trap 'touch "$XROUTE_GATE"' EXIT
good=00112233445566778899aabbccddeeff
bad=ffeeddccbbaa99887766554433221100
request() { sh "$XROUTE_OVERVIEW_RELOAD" "$@"; }
if request queue ../unsafe || request status ../unsafe; then
 exit 1
fi
export XROUTE_RELOAD_RESULT=0
test "$(request queue "$good")" = queued
test "$(request status "$good")" = pending
export XROUTE_RELOAD_RESULT=1
test "$(request queue "$bad")" = queued
test "$(request status "$bad")" = pending
touch "$XROUTE_GATE"
for i in $(seq 100); do
 if [ "$(request status "$good")" = ready ] && [ "$(request status "$bad")" = failed ]; then
  exit 0
 fi
 sleep 0.02
done
exit 1
`
	path := filepath.Join(dir, "overview.sh")
	for name, content := range map[string]string{"overview.sh": harness, "helper.sh": script, "reload.sh": mock} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), "sh", path)
	cmd.Env = append(os.Environ(), "XROUTE_GATE="+filepath.Join(dir, "release"),
		"XROUTE_OVERVIEW_RELOAD="+filepath.Join(dir, "helper.sh"),
		"XROUTE_MOCK_RELOAD="+filepath.Join(dir, "reload.sh"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("queued reload did not return promptly with isolated receipts: %v: %s", err, out)
	}
}

func TestPackageUpgradeRestartsOnlyAStaleLiveExecutable(t *testing.T) {
	body, err := os.ReadFile("../../files/resproxy.init")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name               string
		running, stale     bool
		managed, remains   bool
		wantRestart, error bool
	}{
		{name: "no-old-instance"},
		{name: "procd-ran-installed-binary", running: true},
		{name: "cli-upgrade", running: true, stale: true, wantRestart: true},
		{name: "managed-upgrade", running: true, stale: true, managed: true},
		{name: "failed-transition", running: true, stale: true, remains: true, wantRestart: true, error: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			installed, old := filepath.Join(dir, "resproxyd"), filepath.Join(dir, "previous")
			for _, executable := range []string{installed, old} {
				if err := os.WriteFile(executable, nil, 0700); err != nil {
					t.Fatal(err)
				}
			}
			proc := filepath.Join(dir, "proc", "599")
			if err := os.MkdirAll(proc, 0700); err != nil {
				t.Fatal(err)
			}
			if test.running {
				target := installed
				if test.stale {
					target = old
				}
				if err := os.Symlink(target, filepath.Join(proc, "exe")); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.ReplaceAll(string(body), ". /lib/functions.sh", "")
			script = strings.ReplaceAll(script, "/usr/bin/resproxyd", installed)
			script = strings.ReplaceAll(script, "/proc/$pid/exe", filepath.Join(dir, "proc")+"/$pid/exe")
			harness := "extra_command() { :; }\nlogger() { echo LOG; }\n"
			end := `
pgrep() { [ -e "$XROUTE_TEST_EXE" ] && echo 599; }
readlink() {
	[ "$1" = "$XROUTE_TEST_EXE" ] || return 1
	if [ "$1" -ef "$XROUTE_TEST_BINARY" ]; then
		echo "$XROUTE_TEST_BINARY"
	else
		echo "$XROUTE_TEST_BINARY (deleted)"
	fi
}
resproxy_update_in_phase() { [ "$XROUTE_TEST_MANAGED" = true ]; }
restart() {
	echo RESTART
	if [ "$XROUTE_TEST_STUCK" != true ]; then
		ln -sf "$XROUTE_TEST_BINARY" "$XROUTE_TEST_EXE"
	fi
}
activate_package_upgrade
`
			path := filepath.Join(dir, "upgrade.sh")
			if err := os.WriteFile(path, []byte(harness+script+end), 0600); err != nil {
				t.Fatal(err)
			}
			command := exec.Command("sh", path)
			command.Env = append(os.Environ(), "XROUTE_TEST_BINARY="+installed, "XROUTE_TEST_EXE="+filepath.Join(proc, "exe"))
			if test.managed {
				command.Env = append(command.Env, "XROUTE_TEST_MANAGED=true")
			}
			if test.remains {
				command.Env = append(command.Env, "XROUTE_TEST_STUCK=true")
			}
			out, err := command.CombinedOutput()
			if (err != nil) != test.error || (strings.Contains(string(out), "RESTART")) != test.wantRestart {
				t.Fatalf("incorrect upgrade action: %v, %s", err, out)
			}
		})
	}
}

func TestHotplugRefreshesExistingGuardWithoutDaemon(t *testing.T) {
	for _, tc := range []struct {
		name, marker, action   string
		running, enabled, want bool
	}{
		{"boot guard", "capture-protected.active", "ifup", false, true, true},
		{"crash guard", "crash-fallback.active", "ifupdate", false, true, true},
		{"VPN removed before daemon", "capture-protected.active", "ifdown", false, true, true},
		{"explicit stop", "", "ifup", false, true, false},
		{"disabled stale guard", "capture-protected.active", "ifup", false, false, false},
		{"live daemon", "", "ifupdate", true, true, true},
		{"irrelevant event", "capture-protected.active", "update", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body, err := os.ReadFile("../../files/resproxy-hotplug")
			if err != nil {
				t.Fatal(err)
			}
			script := strings.ReplaceAll(string(body), ". /lib/functions.sh", "")
			script = strings.ReplaceAll(script, "/var/run/resproxy", dir)
			script = strings.ReplaceAll(script, "/usr/bin/resproxyd", "mock_daemon")
			if tc.marker != "" {
				if err := os.WriteFile(filepath.Join(dir, tc.marker), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			enabled, running := "0", "1"
			if tc.enabled {
				enabled = "1"
			}
			if tc.running {
				running = "0"
			}
			harness := "ACTION=" + tc.action + "\nconfig_load() { :; }\nconfig_get_bool() { eval \"$1=" + enabled + "\"; }\npgrep() { return " + running + "; }\nmock_daemon() { echo \"daemon:$*\"; }\nlogger() { echo \"log:$*\"; }\n"
			path := filepath.Join(dir, "hotplug.sh")
			if err := os.WriteFile(path, []byte(harness+script), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("sh", path).CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if got := strings.Contains(string(out), "daemon:capture-restore"); got != tc.want {
				t.Fatalf("restore=%v, want %v: %s", got, tc.want, out)
			}
		})
	}
}
