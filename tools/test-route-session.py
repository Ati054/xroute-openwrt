#!/usr/bin/env python3
"""Verify the XRoute apply helper's scoping against a model of rpcd."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
REQUEST_A = "a" * 32
REQUEST_B = "b" * 32
SHARED = "f" * 32

UBUS = r"""
import json
import os
from pathlib import Path
import sys

_, _, service, method, raw = sys.argv[1:]
args = json.loads(raw)
file = Path(os.environ["MOCK_STATE"])
state = json.loads(file.read_text())
config = Path(os.environ["MOCK_CONFIG"])
sid = args.get("ubus_rpc_session")
sessions = state["sessions"]
result = {}
if service == "session":
    if method == "create":
        sid = f"{len(sessions) + 1:032x}"
        sessions[sid] = {}
        result = {"ubus_rpc_session": sid}
    elif sid not in sessions:
        sys.exit(4)
    elif method == "grant":
        sessions[sid][args["scope"]] = args["objects"]
elif service == "uci":
    assert sid in sessions
    if method == "get":
        assert args["config"] == "resproxy"
        draft = state["drafts"].get(sid, {}).get("resproxy", {})
        result = {"values": json.loads(config.read_text()) | draft}
        if draft.get("id"):
            # A neighboring native LuCI tab saves in the middle of Apply.
            state["drafts"][os.environ["SHARED_SID"]]["network"] = "saved_during_apply"
    elif method == "changes":
        result = {"changes": {"resproxy": [["set"]]}} if sid in state["drafts"] else {"changes": {}}
    elif method == "apply":
        assert args["rollback"] and args["timeout"] == 150
        owner = state.get("auto_rollback_on_next_apply")
        if owner and state.get("active") == owner and sid != owner:
            config.write_text(state["rollback"])
            state.pop("active")
            state.pop("auto_rollback_on_next_apply")
        if state.get("active"):
            sys.exit(6)
        assert set(state["drafts"][sid]) == {"resproxy"}
        state["active"] = sid
        state["rollback"] = config.read_text()
        config.write_text(json.dumps(json.loads(config.read_text()) | state["drafts"][sid]["resproxy"]))
        state["applies"].append(sid)
    elif method in ("confirm", "rollback"):
        if not state.get("active"):
            sys.exit(state.get("empty_rollback_status", 5))
        if state.get("active") != sid:
            sys.exit(6)
        if method == "rollback":
            config.write_text(state["rollback"])
        state.pop("active")
else:
    sys.exit(2)
file.write_text(json.dumps(state))
print(json.dumps(result))
"""


def install(path, source):
    path.write_text(source, encoding="utf-8")
    path.chmod(0o700)


with tempfile.TemporaryDirectory(prefix="xroute-route-session-") as folder:
    tmp = Path(folder)
    config, state = tmp / "resproxy", tmp / "state.json"
    original = {"route": "prior"}
    config.write_text(json.dumps(original))
    state.write_text(json.dumps({
        "sessions": {SHARED: {}}, "drafts": {SHARED: {"resproxy": "sibling"}}, "applies": [],
    }))
    install(tmp / "ubus", "#!/usr/bin/env python3\n" + UBUS)
    install(tmp / "jsonfilter", """#!/usr/bin/env python3
import json, sys
obj = json.load(sys.stdin)
key = sys.argv[2]
if key == '@.changes.resproxy[0]':
    for change in obj['changes'].get('resproxy', []):
        print(json.dumps(change))
        break
else:
    print(obj[key[2:]])
""")
    projection = tmp / "ucode"
    install(projection, """#!/usr/bin/env python3
import json, sys
from pathlib import Path
values = json.loads(Path(sys.argv[2]).read_text())
if sys.argv[3] == 'route-apply':
    staged = json.load(sys.stdin)['values']
    if staged.get('id') != sys.argv[4]:
        sys.exit(1)
    if staged.get('invalid_rules'):
        sys.exit(2)
    sys.exit(0)
if sys.argv[3].startswith('source'):
    independent = lambda key: key in ('enabled', 'route_enabled') or key.startswith('dns_')
    if sys.argv[3] == 'source-check':
        staged = json.load(sys.stdin)['values']
        if any(independent(key) and staged.get(key) != values.get(key) for key in staged.keys() | values.keys()):
            sys.exit(2)
    print(json.dumps({key: value for key, value in values.items() if not independent(key)}, sort_keys=True))
    sys.exit(0)
def other(config):
    return {key: value for key, value in config.items() if key in ('sources', 'dns_mode', 'enabled', 'route_enabled')}
if sys.argv[3] == 'check':
    staged = json.load(sys.stdin)['values']
    if other(staged) != other(values):
        sys.exit(2)
    removed = set(sys.argv[4].split()) - set(values.get('sources', {}))
    if removed.intersection(staged.get('selected_sources', [])):
        sys.exit(2)
print(' '.join(values.get('sources', {})))
print(json.dumps({key: value for key, value in values.items() if key not in other(values)}, sort_keys=True))
""")
    core = tmp / "resproxyd"
    install(core, "#!/bin/sh\n[ \"$1\" = status ] || exit 2\nprintf '%s\\n' '{\"id\":\"\",\"status\":\"applied\"}'\n")
    auth = tmp / "source-session"
    shared_helper = str(ROOT / "files/resproxy-session-state")
    script = (ROOT / "files/resproxy-source-session").read_text()
    install(auth, script.replace("/var/run/resproxy/route-sessions", str(tmp / "sessions"))
            .replace("/etc/config/resproxy", str(config)).replace("/usr/bin/ucode", str(projection))
            .replace("/usr/libexec/resproxy-session-state", shared_helper))
    helper = tmp / "route-session"
    script = (ROOT / "files/resproxy-route-session").read_text()
    script = script.replace("/var/run/resproxy/route-sessions", str(tmp / "sessions"))
    script = script.replace("/etc/config/resproxy", str(config))
    script = script.replace("/usr/libexec/resproxy-source-session", str(auth))
    script = script.replace("/usr/libexec/resproxy-route-apply", str(core))
    script = script.replace("/usr/bin/ucode", str(projection))
    script = script.replace("/usr/libexec/resproxy-session-state", shared_helper)
    install(helper, script)
    env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", MOCK_STATE=str(state),
               MOCK_CONFIG=str(config), SHARED_SID=SHARED)

    def call(*arguments, succeeds=True, executable=helper):
        result = subprocess.run([str(executable), *arguments], env=env, text=True, capture_output=True)
        assert (result.returncode == 0) == succeeds, result
        return json.loads(result.stdout) if succeeds else None

    sid_a, sid_b, sid_c = (call("create")["session"] for _ in range(3))
    assert sid_a != sid_b
    data = json.loads(state.read_text())
    grants = data["sessions"][sid_a]
    assert grants["uci"] == [["resproxy", "read"], ["resproxy", "write"]]
    assert all(["uci", method] not in grants["ubus"] for method in ("apply", "confirm", "rollback", "commit"))
    route_a, route_b = {"id": REQUEST_A, "route": "A"}, {"id": REQUEST_B, "route": "B"}
    data["drafts"].update({sid_a: {"resproxy": route_a}, sid_b: {"resproxy": route_b}})
    state.write_text(json.dumps(data))

    call("apply", SHARED, REQUEST_A, succeeds=False)
    call("apply", sid_a, REQUEST_B, succeeds=False)
    state.write_text(json.dumps({**data, "drafts": {**data["drafts"], sid_a: {"resproxy": {**route_a, "invalid_rules": True}}}}))
    assert call("apply", sid_a, REQUEST_A)["status"] == "invalid-rules"
    assert json.loads(config.read_text()) == original and not json.loads(state.read_text())["applies"]
    state.write_text(json.dumps(data))
    assert call("apply", sid_a, REQUEST_A)["status"] == "ok"
    assert json.loads(config.read_text()) == route_a
    assert call("snapshot", sid_a)["status"] == "dirty"
    call("rollback", sid_b, REQUEST_A, succeeds=False)
    assert call("rollback", sid_a, REQUEST_A)["status"] == "ok"
    assert json.loads(config.read_text()) == original
    assert call("restored", sid_a)["status"] == "applied"
    assert call("apply", sid_a, REQUEST_A)["status"] == "ok"
    assert call("confirm", sid_a, REQUEST_A)["status"] == "ok"
    assert call("apply", sid_b, REQUEST_B)["status"] == "conflict"
    assert call("snapshot", sid_b)["status"] == "dirty"
    assert call("restored", sid_b)["status"] == "superseded"
    assert json.loads(config.read_text()) == route_a
    assert call("snapshot", sid_c)["values"] == route_a
    data = json.loads(state.read_text())
    assert data["applies"] == [sid_a, sid_a]
    assert data["drafts"][sid_b]["resproxy"] == route_b
    assert data["drafts"][SHARED] == {"resproxy": "sibling", "network": "saved_during_apply"}
    data["drafts"][sid_c] = {"resproxy": route_b}
    data["active"] = SHARED
    state.write_text(json.dumps(data))
    assert call("apply", sid_c, REQUEST_B)["status"] == "busy"
    assert call("restored", sid_c)["status"] == "applied"
    data = json.loads(state.read_text())
    assert data.pop("active") == SHARED
    state.write_text(json.dumps(data))
    assert call("apply", sid_c, REQUEST_B)["status"] == "ok"
    assert call("rollback", sid_c, REQUEST_B)["status"] == "ok"
    assert json.loads(config.read_text()) == route_a
    config.write_text(json.dumps(route_a | {"sources": {"own": "before rename"}}))
    local, foreign, source_edit = (call("create")["session"] for _ in range(3))
    data = json.loads(state.read_text())
    data["drafts"].update({local: {"resproxy": route_b}, foreign: {"resproxy": route_b},
                            source_edit: {"resproxy": route_b | {"sources": {}}}})
    state.write_text(json.dumps(data))
    merged = {"sources": {"own": "renamed", "new": "added"}, "dns_mode": "wan"}
    config.write_text(json.dumps(route_a | merged))
    assert call("snapshot", local)["values"] == route_b | merged
    assert call("snapshot", source_edit)["status"] == "dirty"
    assert call("apply", local, REQUEST_B)["status"] == "ok"
    assert call("confirm", local, REQUEST_B)["status"] == "ok"
    assert json.loads(config.read_text()) == route_b | merged
    assert call("apply", foreign, REQUEST_B)["status"] == "conflict"
    obsolete = call("create")["session"]
    data = json.loads(state.read_text())
    data["drafts"][obsolete] = {"resproxy": route_a | {"selected_sources": ["own"]}}
    state.write_text(json.dumps(data))
    config.write_text(json.dumps(route_b | {"sources": {"new": "added"}}))
    assert call("apply", obsolete, REQUEST_A)["status"] == "conflict"
    data = json.loads(state.read_text())
    data["drafts"][obsolete] = {"resproxy": route_a}
    state.write_text(json.dumps(data))
    assert call("snapshot", obsolete)["values"] == route_a | {"sources": {"new": "added"}}

    route_timer = call("create")["session"]
    source_timer = call(executable=auth)["session"]
    data = json.loads(state.read_text())
    data["drafts"][route_timer] = {"resproxy": route_a}
    data["drafts"][source_timer] = {"resproxy": {"sources": {"timer": "new"}}}
    data["active"] = SHARED
    state.write_text(json.dumps(data))
    assert call("apply", source_timer, executable=auth)["status"] == "busy"
    data = json.loads(state.read_text())
    assert data.pop("active") == SHARED
    state.write_text(json.dumps(data))
    for status in (4, 5):
        assert call("apply", route_timer, REQUEST_A)["status"] == "ok"
        assert call("apply", source_timer, executable=auth)["status"] == "busy"
        data = json.loads(state.read_text())
        config.write_text(data["rollback"])
        data.pop("active")
        data["empty_rollback_status"] = status
        state.write_text(json.dumps(data))
        assert call("rollback", route_timer, REQUEST_A)["status"] == "ok"
        assert call("restored", route_timer)["status"] == "applied"
        assert call("apply", source_timer, executable=auth)["status"] == "ok"
        data = json.loads(state.read_text())
        config.write_text(data["rollback"])
        data.pop("active")
        state.write_text(json.dumps(data))
        assert call("rollback", source_timer, executable=auth)["status"] == "ok"

    source_rebase = call(executable=auth)["session"]
    source_unsafe = call(executable=auth)["session"]
    data = json.loads(state.read_text())
    data["drafts"][source_rebase] = {"resproxy": {"sources": {"draft": "new"}}}
    data["drafts"][source_unsafe] = {"resproxy": {"enabled": "0"}}
    state.write_text(json.dumps(data))
    toggled = json.loads(config.read_text()) | {"enabled": "1", "dns_proxy_provider": "google"}
    config.write_text(json.dumps(toggled))
    assert call("apply", source_unsafe, executable=auth)["status"] == "conflict"
    assert call("apply", source_rebase, executable=auth)["status"] == "ok"
    assert json.loads(config.read_text()) == toggled | {"sources": {"draft": "new"}}
    assert call("rollback", source_rebase, executable=auth)["status"] == "ok"
    assert json.loads(config.read_text()) == toggled
    assert call("apply", source_rebase, executable=auth)["status"] == "ok"
    assert call("confirm", source_rebase, executable=auth)["status"] == "ok"
    assert json.loads(config.read_text())["enabled"] == "1"
    assert json.loads(config.read_text())["dns_proxy_provider"] == "google"

    overview = call(executable=auth)["session"]
    source_waiting = call(executable=auth)["session"]
    data = json.loads(state.read_text())
    data["drafts"][overview] = {"resproxy": {"enabled": "0"}}
    data["drafts"][source_waiting] = {"resproxy": {"sources": {"after": "switch"}}}
    state.write_text(json.dumps(data))
    assert call("apply", overview, executable=auth)["status"] == "ok"
    assert call("apply", source_waiting, executable=auth)["status"] == "busy"
    assert call("confirm", overview, executable=auth)["status"] == "ok"
    assert call("apply", source_waiting, executable=auth)["status"] == "ok"
    assert call("rollback", source_waiting, executable=auth)["status"] == "ok"
    assert json.loads(config.read_text())["enabled"] == "0"

    # Open both editors while another editor owns a provisional revision.
    # If either reaches rpcd Apply, the timer expires exactly in that gap.
    for owner_is_route in (False, True):
        owner_executable = helper if owner_is_route else auth
        owner = call(*(('create',) if owner_is_route else ()), executable=owner_executable)["session"]
        owner_id = (REQUEST_A,) if owner_is_route else ()
        baseline = config.read_text()
        data = json.loads(state.read_text())
        data["drafts"][owner] = {"resproxy": route_a if owner_is_route else {"enabled": "1"}}
        state.write_text(json.dumps(data))
        assert call("apply", owner, *owner_id, executable=owner_executable)["status"] == "ok"
        source_late = call(executable=auth)["session"]
        route_late = call("create")["session"]
        data = json.loads(state.read_text())
        data["drafts"][source_late] = {"resproxy": {"sources": {"during": "other apply"}}}
        data["drafts"][route_late] = {"resproxy": route_b | {"route": "late edit"}}
        data["auto_rollback_on_next_apply"] = owner
        state.write_text(json.dumps(data))
        assert call("apply", source_late, executable=auth)["status"] == "busy"
        assert call("apply", route_late, REQUEST_B)["status"] == "busy"
        assert call("snapshot", route_late)["status"] == "dirty"
        data = json.loads(state.read_text())
        assert data.pop("active") == owner
        assert data.pop("auto_rollback_on_next_apply") == owner
        config.write_text(data["rollback"])
        state.write_text(json.dumps(data))
        assert config.read_text() == baseline
        if owner_is_route:
            assert call("apply", source_late, executable=auth)["status"] == "conflict"
        else:
            assert call("apply", source_late, executable=auth)["status"] == "ok"
            assert call("rollback", source_late, executable=auth)["status"] == "ok"
            assert call("apply", route_late, REQUEST_B)["status"] == "ok"
            assert call("rollback", route_late, REQUEST_B)["status"] == "ok"
        assert config.read_text() == baseline
print("Route isolation, rollback ownership and stale session conflicts passed")

with tempfile.TemporaryDirectory(prefix="xroute-route-poll-") as folder:
    tmp = Path(folder)
    core, helper, log = (tmp / name for name in ("resproxyd", "route-apply", "calls"))
    install(core, '#!/bin/sh\nprintf "%s\\n" "$*" >> "$MOCK_CALLS"\n'
            'printf \'{"id":"%s","status":"superseded"}\\n\' "$2"\n')
    script = (ROOT / "files/resproxy-route-apply").read_text()
    install(helper, script.replace("/var/run/resproxy", str(tmp)).replace("/usr/bin/resproxyd", str(core)))
    env = dict(os.environ, MOCK_CALLS=str(log))

    def poll(operation):
        return json.loads(subprocess.check_output([helper, operation, REQUEST_A], env=env))

    with socket.socket(socket.AF_UNIX) as controller:
        controller.bind(str(tmp / "reload.sock"))
        (tmp / "route-apply-ready").write_text(REQUEST_B + "\n")
        assert poll("poll") == {"id": REQUEST_A, "status": "pending"}
        assert not log.exists(), "waiting for this revision started an expensive status command"
        # Explicit ownership and a matching hint both verify against the daemon.
        assert poll("status")["status"] == "superseded"
        (tmp / "route-apply-ready").write_text(REQUEST_A + "\n")
        assert poll("poll")["status"] == "superseded"
        assert log.read_text().splitlines() == [f"route-apply-status {REQUEST_A}"] * 2
    (tmp / "reload.sock").unlink()
    (tmp / "route-apply-ready").unlink()
    assert poll("poll")["status"] == "superseded"
print("Pending polls avoid redundant status probes and always verify terminal outcomes")
