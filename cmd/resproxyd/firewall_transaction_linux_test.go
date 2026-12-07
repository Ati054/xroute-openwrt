//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type firewallHarness struct{ root, state, script string }

func newFirewallHarness(t *testing.T) firewallHarness {
	t.Helper()
	h := firewallHarness{root: t.TempDir()}
	h.state, h.script = filepath.Join(h.root, "state"), filepath.Join(h.root, "firewall.sh")
	for _, dir := range []string{h.state, filepath.Join(h.root, "bin"), filepath.Join(h.root, "net/br-lan/bridge")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	body, err := os.ReadFile("../../files/resproxy-firewall")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(body), "/var/run/resproxy", h.state)
	script = strings.ReplaceAll(script, "/var/run/fw4.lock", filepath.Join(h.root, "fw4.lock"))
	script = strings.ReplaceAll(script, "/sys/class/net/", filepath.Join(h.root, "net")+"/")
	script = strings.ReplaceAll(script, "/usr/bin/resproxyd", filepath.Join(h.root, "bin/resproxyd"))
	script = strings.ReplaceAll(script, "flock -x 9", "printf waiting > \"$TEST_STATE/waiting\"\nflock -x 9")
	write(h.script, script)
	write(filepath.Join(h.state, "legacy4"), "")
	write(filepath.Join(h.state, "legacy6"), "")
	write(filepath.Join(h.root, "bin/fw4"), "#!/bin/sh\n[ \"${TEST_FW4_CHECK_FAIL:-0}\" = 0 ]\n")
	write(filepath.Join(h.root, "bin/uci"), `#!/bin/sh
[ "${TEST_UCI_FAIL:-0}" = 0 ] || exit 1
printf "firewall.cfg01=defaults\nfirewall.cfg01.flow_offloading='%s'\nfirewall.cfg01.flow_offloading_hw='%s'\n" "${TEST_FW4_OFFLOAD:-0}" "${TEST_FW4_OFFLOAD_HW:-0}"
`)
	write(filepath.Join(h.root, "bin/ip"), `#!/bin/sh
printf '%s\n' "$*" >> "$TEST_STATE/ip-actions"
case "$1" in -4) family=4;; -6) family=6;; *) exit 1;; esac
shift
[ "$1" != -N ] || shift
[ "$1" != -o ] || shift
case "$*" in
 'route show table all type local')
  [ "${TEST_STALE_LOCAL_ROUTE:-0}" = "$family" ] && echo 'local default dev lo table 20253 scope host'
  ;;
 route\ show*) echo 'local default dev lo';;
 rule\ show*)
  [ ! -f "$TEST_STATE/legacy$family" ] || echo '10553: from all fwmark 0x5253 lookup 20253'
  [ ! -f "$TEST_STATE/scoped$family" ] || echo '10552: from all fwmark 0x5253 iif br-lan lookup 20253'
  ;;
 rule\ add*)
  case "$*" in 'rule add iif br-lan fwmark 0x5253/0xffffffff table 20253 priority 10552') ;;
   *) exit 2;; esac
  [ ! -f "$TEST_STATE/scoped$family" ] || exit 2
  touch "$TEST_STATE/scoped$family";;
 rule\ del*)
  [ "${TEST_STALE_OWN_RULE:-0}" != "$family" ] || exit 1
  case "$*" in *'priority 10553') target="$TEST_STATE/legacy$family";;
   *'priority 10552') target="$TEST_STATE/scoped$family";; *) exit 2;; esac
  [ -f "$target" ] || exit 2
  rm "$target";;
esac
exit 0
`)
	write(filepath.Join(h.root, "bin/nft"), `#!/bin/sh
case "$*" in
 '-j list flowtables')
  [ "${TEST_FLOWTABLE_QUERY_FAIL:-0}" = 0 ] || exit 1
  if [ "${TEST_LIVE_FLOWTABLE:-0}" = 1 ]; then
   echo '{"nftables":[{"flowtable":{"family":"inet","table":"fw4","name":"ft"}}]}'
  else
   echo '{"nftables":[{"metainfo":{"json_schema_version":1}}]}'
  fi
  exit 0;;
 'list tables')
  [ "${TEST_NFT_LIST_FAIL:-0}" = 0 ] || exit 1
  [ "${TEST_FW4:-0}" = 0 ] || echo 'table inet fw4'
  [ -z "${TEST_CAPTURE_TABLE:-}" ] || echo "table $TEST_CAPTURE_TABLE"
  exit 0;;
 '-n -s -t -a list chain inet fw4 input')
  [ "${TEST_INPUT_FAIL:-0}" = 0 ] || exit 1
  if [ "${TEST_DELIVERY_EXISTS:-0}" = 1 ]; then
   echo 'meta mark 0x5253 meta l4proto { tcp, udp } socket transparent 1 counter accept comment "sb-gateway: TProxy delivery" # handle 42'
  fi
  exit 0;;
esac
case "$1" in
 list|-a) exit 1;;
 -c) [ "${TEST_NFT_CHECK_FAIL:-0}" = 0 ]; exit $?;;
 -f)
  [ "${TEST_NFT_FAIL:-0}" = 0 ] || exit 1
  cp "$2" "$TEST_STATE/last-batch" || exit 1
  if [ "${TEST_EXPECT_MARKERS:-0}" = 1 ];then
   test -e "$TEST_STATE/capture-protected.active" || exit 2
   test -e "$TEST_STATE/crash-fallback.active" || exit 3
  fi
  include="$(sed -n 's/^include "\(.*\)"$/\1/p' "$2")"
  if [ -n "$include" ]; then
   cp "$include" "$TEST_STATE/kernel"
  else
   : > "$TEST_STATE/kernel"
  fi
  echo nft-committed >> "$TEST_STATE/ip-actions"
  ;;
esac
`)
	write(filepath.Join(h.root, "bin/resproxyd"), `#!/bin/sh
case "$1" in
 capture-restore-rules)
  mode=apply
  test ! -e "$TEST_STATE/capture-protected.active" || mode=guard
  if grep -qx 'planned routing transition' "$TEST_STATE/capture-protected.active" 2>/dev/null; then mode=transition; fi
  echo "# resproxy-restore $mode br-lan 12345 1053"
  echo "$mode"
  ;;
 capture-transition-rules)
  echo '# resproxy-restore transition br-lan 12345 1053'
  echo transition
  ;;
 capture-rules) echo apply;;
 capture-guard-rules) echo guard;;
 capture-emergency-rules) echo emergency;;
 *) exit 1;;
esac
`)
	return h
}

func TestFirewallReleaseChecksOnlyOwnedNetworkState(t *testing.T) {
	for _, env := range []string{
		"TEST_CAPTURE_TABLE=ip resproxy", "TEST_CAPTURE_TABLE=ip6 resproxy6", "TEST_STALE_LOCAL_ROUTE=6", "TEST_STALE_OWN_RULE=4", "TEST_DELIVERY_EXISTS=1",
	} {
		t.Run(env, func(t *testing.T) {
			h := newFirewallHarness(t)
			if out, err := h.command("remove", "TEST_STALE_OWN_RULE=0").CombinedOutput(); err != nil {
				t.Fatalf("initial removal: %v: %s", err, out)
			}
			if env == "TEST_STALE_OWN_RULE=4" {
				if err := os.WriteFile(filepath.Join(h.state, "scoped4"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				if out, err := h.command("remove", env).CombinedOutput(); err == nil {
					t.Fatalf("partial removal reported success: %s", out)
				}
			}
			if out, err := h.command("verify-released", "TEST_FW4=1", env).CombinedOutput(); err == nil {
				t.Fatalf("stale state reported released: %s", out)
			}
		})
	}
	h := newFirewallHarness(t)
	if out, err := h.command("remove").CombinedOutput(); err != nil {
		t.Fatalf("removal: %v: %s", err, out)
	}
	if out, err := h.command("verify-released", "TEST_FW4=1", "TEST_CAPTURE_TABLE=ip resproxy_test").CombinedOutput(); err != nil {
		t.Fatalf("unrelated rules prevented confirmation: %v: %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(h.state, "firewall.nft"), []byte("rules pending reinstallation"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := h.command("verify-released").CombinedOutput(); err == nil {
		t.Fatalf("a pending include reported released: %s", out)
	}
}

func TestFlowOffloadingBlocksActiveCaptureBeforeChangingRules(t *testing.T) {
	for _, scenario := range []struct {
		label, env string
		block      bool
	}{
		{"hardware flag with software off", "TEST_FW4_OFFLOAD_HW=1", false},
		{"software configured", "TEST_FW4_OFFLOAD=1", true},
		{"stock boolean alias", "TEST_FW4_OFFLOAD=yes", true},
		{"flowtable already loaded", "TEST_LIVE_FLOWTABLE=1", true},
		{"nft inspection failed", "TEST_FLOWTABLE_QUERY_FAIL=1", true},
		{"uci inspection failed", "TEST_UCI_FAIL=1", true},
	} {
		t.Run(scenario.label, func(t *testing.T) {
			h := newFirewallHarness(t)
			for _, action := range []string{"check-offload", "ready"} {
				if output, err := h.command(action, scenario.env).CombinedOutput(); (err != nil) != scenario.block {
					t.Fatalf("%s: block=%v, got %v\n%s", action, scenario.block, err, output)
				}
			}
			if _, err := os.Stat(filepath.Join(h.state, "ip-actions")); scenario.block && !os.IsNotExist(err) {
				t.Fatalf("rejected activation reached the kernel: %v", err)
			}
			if output, err := h.command("remove", scenario.env).CombinedOutput(); err != nil {
				t.Fatalf("offloading must not prevent release: %v\n%s", err, output)
			}
		})
	}
}

func TestScopedPolicyRuleMigrationCommitsBeforeRetiringLegacy(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "rollback"}[fail], func(t *testing.T) {
			h := newFirewallHarness(t)
			var extra []string
			if fail {
				extra = append(extra, "TEST_NFT_FAIL=1")
			}
			output, err := h.command("ready", extra...).CombinedOutput()
			if (err != nil) != fail {
				t.Fatalf("migration failure=%v: %v %s", fail, err, output)
			}
			for _, family := range []string{"4", "6"} {
				_, oldErr := os.Stat(filepath.Join(h.state, "legacy"+family))
				_, newErr := os.Stat(filepath.Join(h.state, "scoped"+family))
				if (oldErr == nil) != fail || (newErr == nil) == fail {
					t.Fatalf("family %s migration lost an active rule or leaked rollback: old=%v new=%v", family, oldErr, newErr)
				}
			}
			if !fail {
				trace, _ := os.ReadFile(filepath.Join(h.state, "ip-actions"))
				commit := strings.Index(string(trace), "nft-committed")
				retire := strings.Index(string(trace), "-4 rule del fwmark 0x5253/0xffffffff table 20253 priority 10553")
				if commit < 0 || retire < commit {
					t.Fatal("legacy retired before nft commit", string(trace))
				}
				if out, err := h.command("ready").CombinedOutput(); err != nil {
					t.Fatalf("repeat apply duplicated policy rule: %v %s", err, out)
				}
			}
		})
	}
}

func (h firewallHarness) command(action string, extra ...string) *exec.Cmd {
	args := []string{h.script, action, "br-lan", "12345", "1053", "auto"}
	if action == "transition" {
		args = append(args, "--restore-config-stdin")
	}
	cmd := exec.Command("sh", args...)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(h.root, "bin")+":"+os.Getenv("PATH"), "TEST_STATE="+h.state)
	cmd.Env = append(cmd.Env, extra...)
	return cmd
}

func TestAcknowledgedFirewallRestoreValidatesItsOwnBatch(t *testing.T) {
	for _, test := range []struct {
		name, action, failure string
		wantError             bool
	}{
		{"restore", "restore", "TEST_FW4_CHECK_FAIL=1", false},
		{"startup", "ready", "TEST_FW4_CHECK_FAIL=1", true},
		{"invalid batch", "restore", "TEST_NFT_CHECK_FAIL=1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newFirewallHarness(t)
			include := filepath.Join(h.state, "firewall.nft")
			if err := os.WriteFile(include, []byte("previous\n"), 0600); err != nil {
				t.Fatal(err)
			}
			output, err := h.command(test.action, test.failure).CombinedOutput()
			if (err != nil) != test.wantError {
				t.Fatalf("action %s: %v %s", test.action, err, output)
			}
			body, err := os.ReadFile(include)
			if err != nil {
				t.Fatal(err)
			}
			if test.wantError {
				if string(body) != "previous\n" {
					t.Fatalf("failed validation changed the persistent include: %q", body)
				}
				if _, err := os.Stat(filepath.Join(h.state, "kernel")); !os.IsNotExist(err) {
					t.Fatalf("failed validation changed the live rules: %v", err)
				}
			} else {
				live, err := os.ReadFile(filepath.Join(h.state, "kernel"))
				if err != nil || !strings.HasSuffix(string(live), "\napply\n") || string(body) != string(live)+testDeliveryRule+"\n" {
					t.Fatalf("invalid restore state: include=%q live=%q err=%v", body, live, err)
				}
			}
		})
	}
}

const testDeliveryRule = `insert rule inet fw4 input meta mark 0x5253 meta l4proto { tcp, udp } socket transparent 1 counter accept comment "sb-gateway: TProxy delivery"`

func TestFirewallReloadDeliveryFollowsCommittedCapture(t *testing.T) {
	static, err := os.ReadFile("../../files/resproxy-fw4.nft")
	if err != nil || strings.Contains(string(static), "insert rule") || !strings.Contains(string(static), `include "/var/run/resproxy/firewall*.nft"`) {
		t.Fatalf("unexpected unconditional firewall commands: %q, %v", static, err)
	}
	h := newFirewallHarness(t)
	for _, step := range []struct {
		action   string
		present  bool // The input chain already owns a delivery rule.
		fail     bool
		wantRule bool // The saved fw4 snapshot must reinstall the rule.
	}{
		{"ready", false, false, true},
		{"restore", true, false, true},
		{"remove", true, true, true},
		{"transition", true, false, false},
		{"restore", false, false, false},
		{"ready", false, false, true},
		{"remove", true, false, false},
	} {
		env := []string{"TEST_FW4=1"}
		if step.present {
			env = append(env, "TEST_DELIVERY_EXISTS=1")
		}
		if step.fail {
			env = append(env, "TEST_NFT_FAIL=1")
		}
		output, err := h.command(step.action, env...).CombinedOutput()
		if (err != nil) != step.fail {
			t.Fatalf("%s failure=%v: %v %s", step.action, step.fail, err, output)
		}
		saved, err := os.ReadFile(filepath.Join(h.state, "firewall.nft"))
		if err != nil || strings.Count(string(saved), testDeliveryRule) > 1 || strings.Contains(string(saved), testDeliveryRule) != step.wantRule {
			t.Fatalf("%s saved unexpected delivery rule: %q, %v", step.action, saved, err)
		}
		if !step.fail {
			batch, err := os.ReadFile(filepath.Join(h.state, "last-batch"))
			if err != nil || strings.Contains(string(batch), testDeliveryRule) != (step.wantRule && !step.present) ||
				strings.Contains(string(batch), "delete rule inet fw4 input handle 42") != (!step.wantRule && step.present) {
				t.Fatalf("%s modified the wrong live delivery rule: %q, %v", step.action, batch, err)
			}
		}
	}
}

func TestQueuedFirewallRestoreCannotReinstallStartupGuard(t *testing.T) {
	h := newFirewallHarness(t)
	marker := filepath.Join(h.state, "capture-protected.active")
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(h.state+"-firewall.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	cmd := h.command("restore")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(filepath.Join(h.state, "waiting")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("restore did not reach transaction lock")
		}
		time.Sleep(time.Millisecond)
	}
	// Startup commits while the older interface event is queued on the lock.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	kernel, err := os.ReadFile(filepath.Join(h.state, "kernel"))
	if err != nil || !strings.HasSuffix(string(kernel), "\napply\n") {
		t.Fatalf("stale guard restored: %q, %v", kernel, err)
	}
}

func TestPlannedFirewallTransitionSurvivesRestoreUntilReady(t *testing.T) {
	h := newFirewallHarness(t)
	marker := filepath.Join(h.state, "capture-protected.active")
	if out, err := h.command("transition", "TEST_NFT_FAIL=1").CombinedOutput(); err == nil {
		t.Fatalf("failed transition was accepted: %s", out)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("failed transition recorded a phase: %v", err)
	}
	for _, action := range []string{"transition", "restore"} {
		if out, err := h.command(action).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", action, err, out)
		}
		phase, err := os.ReadFile(marker)
		if err != nil || string(phase) != "planned routing transition\n" {
			t.Fatalf("%s: phase=%q: %v", action, phase, err)
		}
		live, err := os.ReadFile(filepath.Join(h.state, "kernel"))
		if err != nil || !strings.HasSuffix(string(live), "\ntransition\n") {
			t.Fatalf("%s: rules=%q: %v", action, live, err)
		}
	}
	if out, err := h.command("ready").CombinedOutput(); err != nil {
		t.Fatalf("ready: %v: %s", err, out)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("ready retained the transition phase: %v", err)
	}
}

func TestReadyFirewallCommitsMarkersOnlyAfterKernelSuccess(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "rollback"}[fail], func(t *testing.T) {
			h := newFirewallHarness(t)
			for _, name := range []string{"capture-protected.active", "crash-fallback.active"} {
				if err := os.WriteFile(filepath.Join(h.state, name), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(h.state, "firewall.nft"), []byte("guard\n"), 0600); err != nil {
				t.Fatal(err)
			}
			extra := []string{"TEST_EXPECT_MARKERS=1"}
			if fail {
				extra = append(extra, "TEST_NFT_FAIL=1")
			}
			output, err := h.command("ready", extra...).CombinedOutput()
			if (err != nil) != fail {
				t.Fatalf("ready failure=%v: %v %s", fail, err, output)
			}
			for _, name := range []string{"capture-protected.active", "crash-fallback.active"} {
				_, statErr := os.Stat(filepath.Join(h.state, name))
				if (statErr == nil) != fail {
					t.Fatalf("incorrect marker commit %s: %v", name, statErr)
				}
			}
			if fail {
				body, _ := os.ReadFile(filepath.Join(h.state, "firewall.nft"))
				if string(body) != "guard\n" {
					t.Fatalf("failed transaction replaced cache: %q", body)
				}
			}
		})
	}
}

func TestRemoveFirewallClearsPhaseMarkersAfterCommit(t *testing.T) {
	h := newFirewallHarness(t)
	for _, name := range []string{"capture-protected.active", "crash-fallback.active"} {
		if err := os.WriteFile(filepath.Join(h.state, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	output, err := h.command("remove", "TEST_EXPECT_MARKERS=1").CombinedOutput()
	if err != nil {
		t.Fatalf("remove: %v %s", err, output)
	}
	for _, name := range []string{"capture-protected.active", "crash-fallback.active"} {
		if _, err := os.Stat(filepath.Join(h.state, name)); !os.IsNotExist(err) {
			t.Fatalf("stopped capture kept %s: %v", name, err)
		}
	}
}

func TestFirewallInspectionFailurePreservesPreviousTransaction(t *testing.T) {
	for _, failure := range []string{"TEST_NFT_LIST_FAIL=1", "TEST_INPUT_FAIL=1"} {
		t.Run(failure, func(t *testing.T) {
			h := newFirewallHarness(t)
			if err := os.WriteFile(filepath.Join(h.state, "firewall.nft"), []byte("previous\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if output, err := h.command("apply", "TEST_FW4=1", failure).CombinedOutput(); err == nil {
				t.Fatalf("inspection failure committed a transaction: %s", output)
			}
			body, err := os.ReadFile(filepath.Join(h.state, "firewall.nft"))
			if err != nil || string(body) != "previous\n" {
				t.Fatalf("inspection failure replaced previous state: %s %v", body, err)
			}
			if _, err := os.Stat(filepath.Join(h.state, "kernel")); !os.IsNotExist(err) {
				t.Fatalf("inspection failure changed the kernel: %v", err)
			}
		})
	}
}
