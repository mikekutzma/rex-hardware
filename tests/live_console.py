"""Opt-in, read/query-only test for the documented ws2812B-64 demo.

Creates its own Rex session, uses a transient allowlist, queries only the named
USB device; never installs remote files, resets intentionally, or flashes.
"""

import argparse
import contextlib
import json
import os
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from rex_hardware.core import devices
from rex_hardware.share import rex

REMOTE = """import json, os, pathlib, socket, struct, time
path = pathlib.Path(os.environ.get('XDG_RUNTIME_DIR', '/run/user/%d' % os.getuid())) / 'rex-hardware' / 'matrix-smoke.sock'
def connect(op):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(8); s.connect(str(path)); s.sendall(op)
    data = bytearray()
    while not data.endswith(b'\\n'):
        b = s.recv(1)
        if not b: raise RuntimeError('closed before ack')
        data += b
    return s, json.loads(data)
s, state = connect(b'S'); s.close(); assert state['state'] == 'available', state
s, state = connect(b'O'); assert state.get('opened'), state
with s:
    other, state = connect(b'O'); other.close(); assert 'busy' in state['error'], state
    baud = struct.pack('!I', 115200)
    s.sendall(b'\\xff\\xfa\\x2c\\x01' + baud + b'\\xff\\xf0')
    data = bytearray()
    def until(marker):
        end = time.monotonic() + 8
        while marker not in data and time.monotonic() < end:
            chunk = s.recv(4096)
            if not chunk: break
            data.extend(chunk)
        assert marker in data, 'expected reply not received'
    until(b'\\xff\\xfa\\x2c\\x65' + baud + b'\\xff\\xf0')
    s.sendall(b'?'); until(b'matrix-demo: GPIO4 frame sent')
print('Linux -> Mac -> board: baud 115200 acknowledged; exclusive lease; matrix-demo query answered')
"""


def main():
    p = argparse.ArgumentParser()
    for arg in ("host", "ssh", "device"):
        p.add_argument("--" + arg, required=True)
    args = p.parse_args()
    (d,) = [p for p in devices() if p["path"] == args.device]
    if (d["vid"], d["pid"]) != (0x303A, 0x1001) or not d["serial"]:
        raise SystemExit("expected the explicitly selected Espressif USB Serial/JTAG device")
    host = json.loads(sp.check_output(rex(args.host, "whoami", "--json")))["host_id"]
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        rule = {
            "vid": d["vid"],
            "pid": d["pid"],
            "serial": d["serial"],
            "host": args.host,
            "host_id": host,
            "ssh": args.ssh,
        }
        config = Path(tmp) / "config.toml"
        config.write_text(
            "[device.matrix-smoke]\n" + "\n".join(f"{k} = {json.dumps(v)}" for k, v in rule.items())
        )
        session = json.loads(
            sp.check_output(rex(args.host, "new", "Hardware smoke test", "--json"))
        )["session_id"]
        stack.callback(sp.run, rex(args.host, "kill", session), check=True)
        share = sp.Popen(
            [sys.executable, "-m", "rex_hardware.cli", "share", "matrix-smoke", session],
            env=dict(os.environ, REX_HARDWARE_CONFIG=str(config)),
            stdout=sp.PIPE,
        )

        def stop():
            share.terminate()
            share.wait(10)
            share.stdout.close()

        stack.callback(stop)
        assert json.loads(share.stdout.readline())["state"] == "sharing"
        split = json.loads(
            sp.check_output(
                rex(
                    args.host,
                    "split",
                    "-s",
                    session,
                    "--shell=none",
                    "--focus=false",
                    "--keep-open",
                    "--json",
                    "--wait",
                    "--",
                    "python3",
                    "-c",
                    REMOTE,
                ),
                timeout=25,
            )
        )
        capture = sp.check_output(
            rex(
                args.host,
                "capture",
                "-s",
                session,
                "-b",
                split["block_ids"][0],
                "--trim",
                "--unwrap",
            ),
            text=True,
        )
        assert "matrix-demo query answered" in capture, capture
        print(capture.strip())
        # Closing the dedicated session, not the SSH client, should end sharing.
        sp.run(rex(args.host, "kill", session), check=True)
        share.wait(timeout=12)
        assert share.returncode == 0
        share.stdout.close()
        stack.pop_all()


if __name__ == "__main__":
    main()
