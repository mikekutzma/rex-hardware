"""Optional Mac supervisor. Attachment grants an account-wide share, not a pane sandbox."""

import json
import signal
import subprocess as sp
import sys
import time

from .bridge import log
from .core import alias, devices, match, rules
from .share import rex, stop_child


def sessions(clients, label):
    matches = [
        c
        for c in clients
        if c["connection_state"] == "connected"
        and c["info"].get("kind") == "app"
        and c["info"].get("platform") == "macos"
        and c["info"].get("label") == label
    ]
    return sorted(matches[0].get("session_ids", [])) if len(matches) == 1 else []


def watch(name):
    rule = rules()[alias(name)]
    label = rule.get("auto_client")
    if not label:
        raise ValueError("watch requires an explicit auto_client label in the device allowlist")
    child = None
    active = held = None
    delay, retry = 2, 0

    def stop(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    try:
        while True:
            try:
                clients = json.loads(
                    sp.check_output(rex(rule["host"], "client", "ls", "--json"), timeout=12)
                )["clients"]
                attached = sessions(clients, label)
            except (OSError, sp.SubprocessError, ValueError) as e:
                log("attachment_unknown", message=str(e))
                attached = []
            if child and child.poll() is not None:
                if child.returncode == 0:
                    held = active  # Explicit disconnect: don't immediately re-share.
                else:
                    retry = time.monotonic() + delay
                    delay = min(60, 2 * delay)
                child = None
            if child and active not in attached:
                stop_child(child)
                child = None
            if held not in attached:
                held = None
            if attached and not (child or held) and time.monotonic() >= retry:
                try:
                    match(rule, devices())
                except ValueError:
                    pass
                else:
                    active = attached[0]
                    child = sp.Popen(
                        [sys.executable, "-m", "rex_hardware.cli", "share", name, active],
                        stdin=sp.DEVNULL,
                    )
            time.sleep(2)
    finally:
        if child:
            stop_child(child)
