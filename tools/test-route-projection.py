#!/usr/bin/env python3
"""Exercise the production route projector with a controlled UCI snapshot."""

import copy
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
UCODE = os.getenv("UCODE", "ucode")
PROJECTOR = ROOT / "files/resproxy-route-projection.uc"


def section(kind, index, **options):
    return {".type": kind, ".index": index, **options}


with tempfile.TemporaryDirectory(prefix="xroute-projection-") as directory:
    tmp = Path(directory)
    config = tmp / "committed"
    received = tmp / "check-input"
    checker = tmp / "checker"
    checker.write_text(f"#!/bin/sh\ncat > {shlex.quote(str(received))}\nexit \"$CHECK_STATUS\"\n")
    checker.chmod(0o700)
    projector = tmp / "projection.uc"
    projector.write_text(PROJECTOR.read_text()
                         .replace("import { cursor } from 'uci';", "")
                         .replace("cursor().get_all(ARGV[0])", "json(readfile(ARGV[0]))")
                         .replace("/usr/bin/resproxyd route-draft-check-sources", shlex.quote(str(checker))))

    def project(values, previous="", staged=None, status=0, mode=None):
        config.write_text(json.dumps(values))
        received.unlink(missing_ok=True)
        result = subprocess.run(
            [UCODE, projector, config, mode or ("check" if staged is not None else ""), previous],
            input=json.dumps({"values": staged}), capture_output=True, text=True,
            env=dict(os.environ, CHECK_STATUS=str(status)),
        )
        assert result.returncode in (0, 1, 2), (result.returncode, result.stderr)
        request = json.loads(received.read_text()) if received.exists() else None
        return result, request

    committed = {
        "main": section("main", 0, enabled="0"),
        "profile": section("policy", 1, name="Before", selection_order=["location:0123456789abcdef"]),
        "source-a": section("subscription", 2, id="cascade-test"),
        "source-b": section("subscription", 3, id="other"),
        "path-a": section("cascade", 4, id="cascade-test"),
        "path-b": section("system_vpn", 5, id="vpn-test"),
    }
    baseline, _ = project(committed)
    previous = baseline.stdout.splitlines()[0]
    updated = copy.deepcopy(committed)
    del updated["source-a"]
    staged = copy.deepcopy(updated)
    staged["profile"]["name"] = "Draft rename"
    result, request = project(updated, previous, staged)
    assert result.returncode == 0 and request is None

    # A route explicitly bound to another source needs no catalog when that
    # other source survives, including when the service is disabled.
    staged["profile"].update(selection_source="other", selection_order=["region:europe"])
    result, request = project(updated, previous, staged)
    assert result.returncode == 0 and request is None
    staged["profile"]["selection_source"] = "cascade-test"
    result, request = project(updated, previous, staged)
    assert result.returncode == 2 and request is None

    # Identical strings from distinct namespaces have different meanings.
    del staged["profile"]["selection_source"]
    staged["profile"]["connection_target"] = "cascade-test"
    result, request = project(updated, previous, staged)
    assert result.returncode == 0 and request is None
    del updated["path-a"]
    del staged["path-a"]
    result, request = project(updated, previous, staged)
    assert result.returncode == 2 and request is None

    del staged["profile"]["connection_target"]
    staged["profile"]["selection_order"] = "city:DE:M%C3%BCnchen\tregion:europe  country:DE"
    result, request = project(updated, previous, staged, status=1)
    assert result.returncode == 2
    assert request == {
        "removed": ["cascade-test"], "surviving": ["other"], "subscription_selectors": [],
        "selectors": [{
            "order": ["city:DE:M%C3%BCnchen", "region:europe", "country:DE"],
            "filter": {"subscription": "", "countries": [], "protocols": [], "include": "", "exclude": ""},
        }],
    }
    staged["profile"]["selection_order"] = ["subscription:cascade%2dtest"]
    result, request = project(updated, previous, staged)
    assert result.returncode == 0 and request["subscription_selectors"] == ["subscription:cascade%2dtest"]

    staged["profile"]["selection_order"] = ["subscription:cascade-test"]
    result, request = project(updated, previous, staged)
    assert result.returncode == 2 and request is None

    staged["main"]["package_policy"] = "path:subscription:cascade-test"
    result, request = project(updated, previous, staged)
    assert result.returncode == 2 and request is None

    before, _ = project(committed, mode="source")
    toggled = copy.deepcopy(committed)
    toggled["main"].update(enabled="1", route_enabled="1", dns_proxy_provider="google")
    staged = copy.deepcopy(toggled)
    staged["source-a"]["name"] = "My draft"
    after, request = project(toggled, staged=staged, mode="source-check")
    assert after.returncode == 0 and after.stdout == before.stdout and request is None
    staged["main"]["enabled"] = "0"
    result, _ = project(toggled, staged=staged, mode="source-check")
    assert result.returncode == 2
    staged["main"]["enabled"] = "1"
    staged["main"]["dns_proxy_provider"] = "quad9"
    staged["main"]["dns_uncommitted"] = "1"
    result, _ = project(toggled, staged=staged, mode="source-check")
    assert result.returncode == 2
    staged["main"].pop("dns_uncommitted")
    staged["main"].pop("dns_proxy_provider")
    result, _ = project(toggled, staged=staged, mode="source-check")
    assert result.returncode == 2
    toggled["source-b"]["name"] = "Another tab renamed this"
    after, _ = project(toggled, mode="source")
    assert after.returncode == 0 and after.stdout != before.stdout
    toggled["source-b"].pop("name")
    toggled["profile"]["selection_order"] = ["country:RU"]
    after, _ = project(toggled, mode="source")
    assert after.returncode == 0 and after.stdout != before.stdout

    ticket = "e" * 32
    valid = copy.deepcopy(committed)
    valid["main"]["route_apply_id"] = ticket
    valid["first_rule"] = section("rule", 6, id="first")
    valid["second_rule"] = section("rule", 7, id="second")
    valid["profile"]["rule_refs"] = ["first@pool@list@inherit", " second@wan  "]
    result, _ = project(committed, ticket, valid, mode="route-apply")
    assert result.returncode == 0
    result, _ = project(committed, "a" * 32, valid, mode="route-apply")
    assert result.returncode == 1
    valid["profile"]["rule_refs"] = "first@proxy first@wan"
    result, _ = project(committed, ticket, valid, mode="route-apply")
    assert result.returncode == 2
    valid["profile"]["rule_refs"] = ["first", "missing"]
    result, _ = project(committed, ticket, valid, mode="route-apply")
    assert result.returncode == 2
    valid["profile"].pop("rule_refs")
    valid["profile"].update(routing_mode="except", rules="first second")
    result, _ = project(committed, ticket, valid, mode="route-apply")
    assert result.returncode == 0
    valid["profile"]["rules"] += " missing"
    result, _ = project(committed, ticket, valid, mode="route-apply")
    assert result.returncode == 2

print("Route projection preserves isolated drafts and checks lost source dependencies by type")
print("Source draft scope preserves committed Overview and DNS edits and rejects overlapping changes")
print("Route Apply validates current and legacy rule references while routing is disabled")
