#!/usr/bin/env python3
"""Exercise the bounded status client against a local controller fixture."""
import json
from datetime import datetime
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
REQUEST = "9" * 32
OTHER = "8" * 32

with tempfile.TemporaryDirectory(prefix="xroute-receipt-") as temp:
    temp = Path(temp)
    path, client = temp / "reload.sock", temp / "route-receipt"
    subprocess.run([os.environ.get("CC", "cc"), "-Wall", "-Wextra", "-Werror",
                    f'-DROUTE_CONTROL_ROOT="{temp}"', ROOT / "files/resproxy-route-receipt.c",
                    "-o", client], check=True)
    assert subprocess.run([client, "invalid"], timeout=5).returncode == 1
    assert subprocess.run([client, "--wait", "../invalid"], timeout=5).returncode == 1
    assert subprocess.run([client, REQUEST], timeout=5).returncode == 2

    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(5)
        for requested in (REQUEST, ""):
            process = subprocess.Popen([client, *([requested] if requested else [])], stdout=subprocess.PIPE)
            peer, _ = listener.accept()
            with peer, peer.makefile("rb") as body:
                request = json.loads(body.readline(300))
                assert request["operation"] == "route-apply-status"
                assert request["route_apply_id"] == requested
                expected = {"status": "applied", "route_apply": {"id": requested, "status": "applied"}}
                encoded = (json.dumps(expected) + "\n").encode()
                peer.sendall(encoded[:10])
                peer.sendall(encoded[10:])
                stdout, _ = process.communicate(timeout=5)
                assert process.returncode == 0 and json.loads(stdout) == expected

        process = subprocess.Popen([client, REQUEST], stdout=subprocess.PIPE)
        peer, _ = listener.accept()
        with peer:
            peer.sendall(b"x" * 2048)
            stdout, _ = process.communicate(timeout=5)
            assert process.returncode == 1 and stdout == b""

        process = subprocess.Popen([client, REQUEST], stdout=subprocess.PIPE)
        peer, _ = listener.accept()
        with peer, peer.makefile("rb") as body:
            assert body.readline(300)
            stdout, _ = process.communicate(timeout=5)
            assert process.returncode != 0 and stdout == b""

        # Start late in a second, where a whole-second deadline loses most
        # of its final second. The existing CLI's full three seconds matter.
        time.sleep((0.75 - time.time() % 1) % 1)
        started = time.time()
        process = subprocess.Popen([client, REQUEST], stdout=subprocess.PIPE)
        peer, _ = listener.accept()
        with peer, peer.makefile("rb") as body:
            request = json.loads(body.readline(300))
            subsecond = request["deadline"].partition(".")[2]
            assert len(subsecond) == 10 and subsecond[:-1].isdigit() and subsecond[-1] == "Z"
            deadline = datetime.fromisoformat(request["deadline"]).timestamp()
            assert deadline >= started + 2.95
            time.sleep(2.5)
            peer.sendall(b'{"status":"applied"}\n')
            stdout, _ = process.communicate(timeout=5)
            assert process.returncode == 0 and json.loads(stdout)["status"] == "applied"

        receipt_hint = temp / "route-apply-ready"
        receipt_hint.write_text(OTHER + "\n")
        with subprocess.Popen([client, "--wait", REQUEST], stdout=subprocess.PIPE) as watcher:
            time.sleep(.1)
            assert watcher.poll() is None, "a hint for another revision released the wait"
            (temp / "unrelated").touch()
            time.sleep(.1)
            assert watcher.poll() is None, "an unrelated file released the wait"
            next_hint = temp / "candidate"
            next_hint.write_text(REQUEST + "\n")
            next_hint.replace(receipt_hint)
            stdout, _ = watcher.communicate(timeout=3)
            assert watcher.returncode == 0 and not stdout

        # An already published hint is recognized even when there is no
        # event after this process arms its watches.
        assert subprocess.run([client, "--wait", REQUEST], timeout=3).returncode == 0
        receipt_hint.unlink()
        with subprocess.Popen([client, "--wait", REQUEST], stdout=subprocess.PIPE) as watcher:
            time.sleep(.1)
            workers = temp / "route-apply-workers"
            workers.mkdir()
            (workers / REQUEST).touch()
            stdout, _ = watcher.communicate(timeout=3)
            assert watcher.returncode == 0 and not stdout

        # Missing wake-up hints remain pending and no watch calls the
        # authoritative socket itself.
        (workers / REQUEST).unlink()
        receipt_hint.symlink_to('/dev/null')
        result = subprocess.run([client, "--wait", REQUEST], capture_output=True, timeout=3)
        assert result.returncode == 3 and not result.stdout
        listener.settimeout(.1)
        try:
            unexpected, _ = listener.accept()
        except TimeoutError:
            pass
        else:
            unexpected.close()
            raise AssertionError("marker watcher connected to the authoritative socket")

print("Exact route receipt client handles absent, delayed and bounded fragmented replies")
