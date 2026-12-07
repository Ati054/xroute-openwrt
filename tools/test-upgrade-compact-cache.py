#!/usr/bin/env python3
"""Exercise the updater with apk-tools v3 and signed-index-only dependencies."""

from functools import partial
import fcntl
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from threading import Thread


APK = shutil.which(os.getenv("APK", "apk"))
WORKER = Path(__file__).resolve().parents[1] / "files/sb-gateway-upgrade"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs)


def fixture_package(work, key, directory, name, version, dependency=None, file_size=0):
    archive = directory / f"{name}-{version}.apk"
    content = work / f"files-{name}-{version}"
    content.mkdir(exist_ok=True)
    if file_size:
        with (content / name).open("wb") as output:
            output.truncate(file_size)
    else:
        (content / name).write_text(f"{version}\n")
    sign = ["--sign-key", key] if key else []
    depends = ["-I", f"depends:{dependency}"] if dependency else []
    run(APK, "mkpkg", "--network=no", *sign, "--files", content,
        "-I", f"name:{name}", "-I", f"version:{version}", "-I", "arch:noarch",
        "-I", "description:Update fixture", "-I", "license:MIT", "-o", archive, *depends)
    return archive


class FixtureRepository(SimpleHTTPRequestHandler):
    def do_GET(self):
        self.server.downloads.append(self.path)
        super().do_GET()

    def log_message(self, *_args):
        pass


with tempfile.TemporaryDirectory(prefix="xroute-apk-update-") as directory:
    work = Path(directory)
    repository = work / "repository"
    repository.mkdir()
    key, public_key = work / "qa.rsa", work / "qa.rsa.pub"
    run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key)
    run("openssl", "pkey", "-in", key, "-pubout", "-out", public_key)
    previous = fixture_package(work, key, work, "xroute-openwrt", "1.0-r0")
    candidate = fixture_package(work, key, work, "xroute-openwrt", "2.0-r0", "qa-dependency=1.0-r0")
    standalone = fixture_package(work, key, work, "xroute-openwrt", "3.0-r0")
    installed = fixture_package(work, key, repository, "qa-installed", "1.0-r0", file_size=10 * 1024 * 1024)
    dependency = fixture_package(work, None, repository, "qa-dependency", "1.0-r0", "qa-leaf=1.0-r0")
    leaf = fixture_package(work, None, repository, "qa-leaf", "1.0-r0", "qa-installed=1.0-r0")
    index = repository / "packages.adb"

    def publish_index(signed=True):
        sign = ["--sign-key", key] if signed else []
        # The index producer reads its own unsigned build artifacts when signing the index.
        run(APK, "mkndx", "--network=no", "--allow-untrusted", *sign, "-o", index, installed, dependency, leaf)

    publish_index()
    run(APK, "--keys-dir", work, "verify", candidate, index)
    unsigned = subprocess.run([APK, "--keys-dir", work, "verify", dependency], capture_output=True, text=True)
    assert unsigned.returncode and "UNTRUSTED" in unsigned.stdout + unsigned.stderr, unsigned
    valid_index, valid_leaf = index.read_bytes(), leaf.read_bytes()

    def prepare(root, endpoint):
        keys = root / "etc/apk/keys"
        keys.mkdir(parents=True)
        shutil.copyfile(public_key, keys / public_key.name)
        (keys.parent / "repositories").write_text(f"ndx {endpoint}/packages.adb\n")
        run(APK, "--root", root, "--no-network", "add", "--initdb", previous, installed)
        assert not (root / "etc/apk/cache").exists()

    source = WORKER.read_text()
    functions = source[source.index("die() {"):source.index("configured_state() {")]
    inspect = source.split("\n\tinspect)\n", 1)[1].split("\n\t\t;;", 1)[0]
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(FixtureRepository, directory=repository)) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}"
            cases = (
                ("normal", 9000, None),
                ("inspect", 9000, None),
                ("offline-fast-path", 9000, None),
                ("unavailable", 9000, "APK dependency preflight failed"),
                ("tampered-download", 9000, "APK dependency preflight failed"),
                ("tampered-cache", 9000, "APK dependency cache changed after verification"),
                ("unsigned-index", 9000, "APK dependency preflight failed"),
                ("requires-compaction", 9000, "Not enough overlay space"),
                ("inspect-compaction", 9000, "Not enough overlay space"),
                ("inspect-too-large", 3000, "Not enough overlay space"),
                ("too-large", 3000, "Not enough overlay space"),
                ("room-with-dependencies", 17000, None),
            )
            for case, free, expected_error in cases:
                root = work / case
                prepare(root, endpoint)
                server.downloads = []
                index.write_bytes(valid_index)
                leaf.write_bytes(valid_leaf)
                if case == "unavailable":
                    leaf.unlink()
                elif case == "tampered-download":
                    fixture_package(work, None, repository, "qa-leaf", "1.0-r0", file_size=31)
                elif case == "unsigned-index":
                    publish_index(signed=False)
                elif case in ("requires-compaction", "inspect-compaction", "room-with-dependencies"):
                    fixture_package(work, None, repository, "qa-leaf", "1.0-r0", "qa-installed=1.0-r0", file_size=10 * 1024 * 1024)
                    publish_index()
                no_dependencies = case == "offline-fast-path"
                env = dict(os.environ, TEST_APK=APK, TEST_PY=sys.executable, TEST_ROOT=str(root),
                           TEST_KEYS=str(root / "etc/apk/keys"), STAGED=str(standalone if no_dependencies else candidate),
                           VERSION="3.0-r0" if no_dependencies else "2.0-r0", FREE_KIB=str(free),
                           CASE=case)
                result = subprocess.run(["sh", "-s"], text=True, capture_output=True, env=env, input=functions + r'''
set -eu
apk() {
    "$TEST_APK" --root "$TEST_ROOT" --keys-dir "$TEST_KEYS" "$@"
}
jsonfilter() {
    "$TEST_PY" -c 'import json, sys; print(json.load(sys.stdin)[0][sys.argv[1].rsplit(".", 1)[1]])' "$2"
}
df() { printf 'device KiB used available pct mount\nfixture 18000 1000 %s 70%% /overlay\n' "$FREE_KIB"; }
check_archive() { archive_installed_size=1024; archive_version=$VERSION; archive_arch=noarch; archive_size=32; }
legacy_pkg=sb-gateway-openwrt
package_format=apk
staged=$STAGED
state=$TEST_ROOT/update
dependency_cache=
case "$CASE" in inspect*)
    candidate=$STAGED
    busy=$state/busy
''' + inspect + r'''
    exit 0 ;;
esac
trap clear_dependency_cache EXIT
preflight "$staged"
prepare_dependencies "$staged"
[ "$offline_install" = yes ]
if [ "$CASE" = tampered-cache ]; then
    for archive in "$dependency_cache"/qa-leaf-*.apk; do printf changed >> "$archive"; done
fi
verify_dependency_cache
printf 'PREPARED_BEFORE_STOP\n'
set -- --no-network add "$staged"
if [ -n "$dependency_cache" ]; then set -- --cache-dir "$dependency_cache" "$@"; fi
apk "$@"
''')
                assert not list((root / "update").glob("dependencies.*")), result
                assert not (root / "update" / "busy").exists(), result
                assert all("qa-installed" not in path for path in server.downloads), server.downloads
                if case.startswith("inspect") and expected_error is None:
                    assert result.returncode == 0, result
                    assert [row.split("=", 1)[0] for row in result.stdout.splitlines()] == [
                        "version", "arch", "size", "sha256", "compact"
                    ], result
                    assert result.stdout.splitlines()[-1] == "compact=no", result
                    assert sorted(server.downloads) == ["/packages.adb", "/qa-dependency-1.0-r0.apk", "/qa-leaf-1.0-r0.apk"], server.downloads
                    assert (root / "xroute-openwrt").read_text() == "1.0-r0\n"
                elif expected_error is None:
                    assert result.returncode == 0 and "PREPARED_BEFORE_STOP" in result.stdout, result
                    assert (root / "xroute-openwrt").read_text() == env["VERSION"] + "\n"
                    if no_dependencies:
                        assert not server.downloads, server.downloads
                    else:
                        assert (root / "qa-dependency").read_text() == "1.0-r0\n"
                        assert (root / "qa-leaf").is_file()
                        downloads = [path for path in server.downloads if path.endswith(".apk")]
                        assert sorted(downloads) == ["/qa-dependency-1.0-r0.apk", "/qa-leaf-1.0-r0.apk"], downloads
                else:
                    assert result.returncode != 0 and "PREPARED_BEFORE_STOP" not in result.stdout, result
                    assert expected_error in result.stderr, result
                    assert (root / "xroute-openwrt").read_text() == "1.0-r0\n"
                    assert not (root / "qa-dependency").exists()
                    if case in ("inspect-too-large", "too-large"):
                        assert not server.downloads, server.downloads
                print(f"APK signed-index dependency staging: {case} passed")
        finally:
            server.shutdown()

    check_worker = source[source.index("clear_worker_state() {"):source.index("installed_field() {")]
    check_worker += source[source.index("activation_can_retry() {"):source.index("# r11's old supervisor")]
    check_worker += source[source.index("github_check() {"):source.index("github_install() {")]
    for name, version, installed_version, code, phase, remote in (
        ("stale-install-error", "", "installed-version", 0, "idle", "checked"),
        ("actionable-activation-error", "installed-version", "installed-version", 0, "failed", "checked"),
        ("unreadable-installed-version", "installed-version", "", 0, "failed", "checked"),
        ("failed-check", "", "installed-version", 1, "failed", "failed"),
    ):
        state = work / name
        state.mkdir()
        (state / "phase").write_text("failed\n")
        (state / "status-version").write_text("stale-status-version\n")
        (state / "install.log").write_text("APK integrity check failed\n")
        (state / "busy").touch()
        if version:
            (state / "version").write_text(version + "\n")
        subprocess.run(["sh", "-s", "--", str(state), str(code), installed_version], text=True, check=True, input=check_worker + r'''
set -eu
state=$1; phase=$state/phase; remote_phase=$state/remote-phase
busy=$state/busy; runner=$state/runner
check_code=$2
installed_version=$3
write_phase() { printf '%s\n' "$1" > "$phase"; }
installed_field() { [ "$1" = version ] && [ -n "$installed_version" ] && printf '%s\n' "$installed_version"; }
resproxyd() { return "$check_code"; }
github_check
''')
        assert (state / "phase").read_text().strip() == phase
        assert (state / "remote-phase").read_text().strip() == remote
        assert (state / "install.log").read_text() == "APK integrity check failed\n"
        assert not (state / "busy").exists() and not (state / "worker.pid").exists()
        print(f"APK update check status: {name} passed")

    state = work / "interrupted-inspection"
    state.mkdir()
    (state / "busy").touch()
    (state / "worker.pid").write_text("1\n")
    (state / "dependencies.fixture").mkdir()
    reap = source[source.index("reap_dead_worker() ("):source.index('case "${1:-}" in')]
    reaper = source[source.index("worker_start_time() {"):source.index("installed_field() {")] + reap
    reaper += r'''
set -eu
state=$1; busy=$state/busy; remote_phase=$state/remote-phase; phase=$state/phase
write_phase() { printf '%s\n' "$1" > "$state/phase"; }
reap_dead_worker
'''
    with (state / "reaper.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        subprocess.run(["sh", "-s", "--", str(state)], text=True, check=True, input=reaper)
        assert (state / "busy").exists() and (state / "worker.pid").exists()
    (state / "worker.pid").write_text(f"{os.getpid()}\n")
    subprocess.run(["sh", "-s", "--", str(state)], text=True, check=True, input=reaper)
    assert (state / "busy").exists() and (state / "dependencies.fixture").exists()
    (state / "worker.pid").write_text("1\n")
    subprocess.run(["sh", "-s", "--", str(state)], text=True, check=True, input=reaper)
    assert not (state / "busy").exists() and not (state / "dependencies.fixture").exists()
    assert (state / "phase").read_text() == "failed\n"
    print("APK interrupted inspection reaper retained live worker and cleared dead cache")

    helper = work / "worker-handoff.sh"
    status = source.split('\n status)\n', 1)[1].split('\n\t\t;;', 1)[0]
    native_install = source[source.index("native_install() {"):source.index("\ninstall() {")]
    helper.write_text("set -eu\n" + functions + native_install + reap + r'''
state=$1; busy=$state/busy; remote_phase=$state/remote-phase; phase=$state/phase
package_format=apk
installed_field() { printf '1.0-r0\n'; }
confirm_legacy_completion() { :; }
activation_can_retry() { return 1; }
payload=$state/dependencies.fixture
case "$2" in
status)
''' + status + r'''
 ;;
launch-crash)
 claim_update
 mkdir "$payload"
 kill -KILL "$$"
 ;;
retry)
 claim_update
 test ! -e "$payload"
 release_lock
 ;;
spawn|native-spawn)
 claim_update
 task=worker
 [ "$2" != native-spawn ] || task=native-worker
 /bin/sh "$0" "$state" "$task" </dev/null >/dev/null 2>&1 &
 exec 9>&-
 ;;
native-worker)
 register_worker
 write_phase installing
 archive_version=1.0-r0
 native_install /bin/sh "$state/manager.sh" "$state"
 release_lock
 ;;
worker)
 : > "$state/child-started"
 while [ ! -e "$state/continue" ]; do sleep .01; done
 [ ! -e "$state/kill-before-pid" ] || kill -KILL "$$"
 register_worker
 while [ ! -e "$state/finish" ]; do sleep .01; done
 release_lock
 ;;
esac
''')

    def wait_for(test):
        deadline = time.monotonic() + 5
        while not test():
            assert time.monotonic() < deadline, "update handoff never reached its expected state"
            time.sleep(.02)

    def worker_status(path):
        return run("sh", helper, path, "status").stdout.splitlines()

    for package_success in (True, False):
        state = work / ("orphan-committed" if package_success else "orphan-refused")
        state.mkdir()
        (state / "manager.sh").write_text(r'''
set -eu
test ! -e /proc/$$/fd/8
sleep 30 </dev/null >/dev/null 2>&1 &
echo "$!" > "$1/hook-child"
echo "$$" > "$1/native-pid"
while [ ! -f "$1/finish" ]; do sleep .02; done
test -f "$1/success"
''')
        if package_success:
            (state / "success").touch()
        run("sh", helper, state, "native-spawn")
        try:
            wait_for((state / "native-pid").is_file)
            os.kill(int((state / "worker.pid").read_text()), 9)
            wait_for(lambda: not (Path("/proc") / (state / "worker.pid").read_text().strip() / "exe").exists())
            assert "busy=yes" in worker_status(state)
            blocked = subprocess.run(["sh", helper, state, "retry"], capture_output=True)
            assert blocked.returncode and b"Another update is in progress" in blocked.stderr
            (state / "finish").touch()
            wait_for(lambda: "busy=no" in worker_status(state))
            assert (state / "phase").read_text() == "failed\n"
            assert (state / "version").exists() == package_success
            message = (state / "install.log").read_text()
            assert ("retry activation" if package_success else "retry the update") in message
        finally:
            (state / "finish").touch()
            if (state / "hook-child").is_file():
                try:
                    os.kill(int((state / "hook-child").read_text()), 15)
                except ProcessLookupError:
                    pass
    print("Native transaction survived worker loss and released its lock while package-hook children were still alive")

    state = work / "interrupted-launcher"
    crashed = subprocess.run(["sh", helper, state, "launch-crash"], capture_output=True)
    assert crashed.returncode < 0 and (state / "busy").exists()
    assert not (state / "worker.pid").exists()
    run("sh", helper, state, "retry")
    assert "busy=no" in worker_status(state) and not (state / "dependencies.fixture").exists()
    assert (state / "phase").read_text() == "failed\n"

    for crashes in (False, True):
        state = work / ("interrupted-child" if crashes else "live-child-handoff")
        run("sh", helper, state, "spawn")
        try:
            wait_for((state / "child-started").is_file)
            assert not (state / "worker.pid").exists()
            assert "busy=yes" in worker_status(state)
            refused = subprocess.run(["sh", helper, state, "spawn"], capture_output=True)
            assert refused.returncode and b"Another update is in progress" in refused.stderr
            if crashes:
                (state / "kill-before-pid").touch()
            (state / "continue").touch()
            if crashes:
                wait_for(lambda: "busy=no" in worker_status(state))
                assert not (state / "worker.pid").exists() and (state / "phase").read_text() == "failed\n"
            else:
                wait_for((state / "worker.pid").is_file)
                (pid,) = (state / "worker.pid").read_text().splitlines()
                started = (state / "worker.start").read_text().strip()
                assert Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19] == started
                wait_for(lambda: subprocess.run(["flock", "-n", state / "reaper.lock", "true"]).returncode == 0)
                assert "busy=yes" in worker_status(state)
        finally:
            (state / "continue").touch()
            (state / "finish").touch()
        wait_for(lambda: "busy=no" in worker_status(state))
        assert not (state / "worker.pid").exists()
        assert (state / "phase").exists() == crashes
        if crashes:
            (state / "kill-before-pid").unlink()
            run("sh", helper, state, "spawn")
            wait_for(lambda: not (state / "busy").exists())

    state = work / "reused-worker-pid"
    state.mkdir()
    (state / "busy").write_text("tracked\n")
    (state / "worker.pid").write_text(f"{os.getpid()}\n")
    (state / "worker.start").write_text("0\n")
    assert "busy=no" in worker_status(state)
    assert (state / "phase").read_text() == "failed\n"
    state = work / "legacy-pid-cleanup"
    state.mkdir()
    (state / "busy").touch()
    assert "busy=yes" in worker_status(state) and not (state / "phase").exists()
    print("APK update retries after a lost launcher or child and keeps live handoffs intact")
