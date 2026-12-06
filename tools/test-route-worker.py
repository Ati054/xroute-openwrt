#!/usr/bin/env python3
"""Exercise the real shell worker with a fake controller and init command."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def executable(path, script):
    path.write_text(script, encoding="utf-8")
    path.chmod(0o700)


def until(check):
    deadline = time.monotonic() + 5
    while not check():
        assert time.monotonic() < deadline, "worker never reached the expected state"
        time.sleep(0.03)


with tempfile.TemporaryDirectory(prefix="xroute-route-worker-") as root:
    tmp = Path(root)
    config, state, reloads, init_code = (tmp / name for name in ("config", "state", "reloads", "init-code"))
    core, route_init, helper = (tmp / name for name in ("core", "init", "route-apply"))
    executable(core, """#!/bin/sh
[ "$1" = route-apply-status ] || exit 2
status=$(cat "$WORKER_STATE")
[ "$status" != unreachable ] || exit 1
printf '{"id":"%s","status":"%s"}\n' "${2:-}" "$status"
""")
    executable(route_init, """#!/bin/sh
printf 'reload\n' >> "$WORKER_RELOADS"
exit "$(cat "$WORKER_INIT_CODE")"
""")
    executable(tmp / "jsonfilter", """#!/usr/bin/env python3
import json
import sys
print(json.load(sys.stdin)[sys.argv[2][2:]])
""")
    script = (Path(__file__).resolve().parents[1] / "files/resproxy-route-apply").read_text(encoding="utf-8")
    for old, new in {
        "/var/run/resproxy": tmp, "/usr/bin/resproxyd": core,
        "/etc/config/resproxy": config, "/etc/init.d/resproxy": route_init,
        "/usr/libexec/resproxy/route-receipt": tmp / "missing",
        "sleep 2": "sleep 0.05",
    }.items():
        script = script.replace(old, str(new))
    executable(helper, script)
    env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", WORKER_STATE=str(state),
               WORKER_RELOADS=str(reloads), WORKER_INIT_CODE=str(init_code))

    def call(operation):
        return subprocess.check_output([helper, operation], env=env, text=True).strip()

    restored = b"previous committed configuration\n"
    config.write_bytes(restored)
    marker = tmp / "route-apply-workers" / ("restore-" + hashlib.sha256(restored).hexdigest())
    state.write_text("unreachable")
    init_code.write_text("1")
    assert call("queue") == "queued"
    until(marker.is_file)
    assert reloads.read_text().splitlines() == ["reload", "reload"]
    assert json.loads(call("status")) == {"id": "", "status": "failed"}
    state.write_text("applied")
    assert json.loads(call("status"))["status"] == "applied"

    config.write_bytes(b"another editor committed a different revision\n")
    state.write_text("pending")
    assert json.loads(call("status"))["status"] == "pending"

    config.write_bytes(restored)
    init_code.write_text("0")
    assert call("queue") == "queued"
    assert not marker.exists(), "a retry acknowledged an earlier failure"
    assert call("queue") == "queued"
    until(lambda: len(reloads.read_text().splitlines()) == 3)
    assert json.loads(call("status"))["status"] == "pending"
    time.sleep(0.18)
    assert len(reloads.read_text().splitlines()) == 3, "the same accepted restart was issued again"
    state.write_text("applied")
    assert json.loads(call("status"))["status"] == "applied"
    # Let the background worker observe readiness before removing its fixture.
    lock = marker.with_suffix(".lock")
    until(lambda: subprocess.run(["flock", "-n", lock, "true"]).returncode == 0)

print("Route rollback failure receipts, retry and revision isolation passed")
