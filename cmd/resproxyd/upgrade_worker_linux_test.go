//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectedUpgradeCannotRetryPreviousActivation(t *testing.T) {
	source, err := os.ReadFile("../../files/sb-gateway-upgrade")
	if err != nil {
		t.Fatal(err)
	}
	script := string(source)
	begin := strings.Index(script, "\ninstall() {")
	end := strings.Index(script, "\nconfirm_legacy_completion() {")
	if begin < 0 || end <= begin {
		t.Fatal("Cannot locate package worker functions")
	}
	state := t.TempDir()
	harness := `set -eu
state="$1"
phase="$state/phase"
staged="$state/package.apk"
preflight() { exit 1; }
finish_install() { echo failed > "$phase"; }
` + script[begin:end] + `
printf '%s\n' beta202 > "$state/version"
printf '%s\n' beta202 > "$state/activation-confirmed"
printf '%s\n' "beta202 10" > "$state/legacy-recheck"
if (install); then exit 1; fi
test "$(cat "$phase")" = failed
test ! -e "$state/activation-confirmed"
test ! -e "$state/legacy-recheck"
if activation_can_retry beta202; then exit 1; fi
printf '%s\n' beta203 > "$state/version"
reported_phase=failed
activation_can_retry beta203
if activation_can_retry beta202; then exit 1; fi
`
	path := filepath.Join(state, "worker.sh")
	if err := os.WriteFile(path, []byte(harness), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", path, state).CombinedOutput(); err != nil {
		t.Fatalf("activation retry state is inconsistent: %v: %s", err, out)
	}
}
