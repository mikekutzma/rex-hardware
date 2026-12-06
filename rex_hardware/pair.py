"""Enroll one serial identity with local Mac consent. Never opens the device."""

import fcntl
import json
import os
import re
import subprocess
import tempfile
import tomllib

from .core import alias, config_path, devices, match, rules

# USB metadata is passed as argv, never interpolated into AppleScript source.
PICK = """on run argv
    set picked to choose from list (items 2 thru -1 of argv) with title "Rex Hardware" with prompt ("Choose a USB device for " & item 1 of argv) OK button name "Next"
    if picked is false then return ""
    return item 1 of picked
end run"""
ALLOW = """on run argv
    try
        set msg to "Device: " & item 1 of argv & return & "Host: " & item 2 of argv & return & return & "Once shared, this Linux account can send commands or reprogram the device." & return & return & "Save it under this name (lowercase letters, digits, - or _):"
        set answer to display dialog msg with title "Allow USB hardware" default answer (item 3 of argv) buttons {"Cancel", "Allow device"} default button "Allow device" cancel button "Cancel"
        return text returned of answer
    on error number -128
        return ""
    end try
end run"""


def ask(script, *args):
    result = subprocess.run(
        ["/usr/bin/osascript", "-e", script, "--", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise ValueError(result.stderr.strip() or "Mac pairing dialog failed")
    return result.stdout.removesuffix("\n")


def route(config, host_id):
    routes = {(r["host"], r["ssh"]) for r in config.values() if r["host_id"] == host_id}
    if len(routes) != 1:
        raise ValueError(
            "Pairing needs one unambiguous, already trusted Rex/SSH destination for this host"
        )
    host, ssh = routes.pop()
    return {"host_id": host_id, "host": host, "ssh": ssh}


def identity(device):
    return {k: device[k] for k in ("vid", "pid", "serial")}


def known(config, host_id, usb):
    return any(
        r["host_id"] == host_id and all(r.get(k) == v for k, v in usb.items())
        for r in config.values()
    )


def candidates(config, host_id, inventory):
    choices = {}
    for device in inventory:
        usb = identity(device)
        if not usb["serial"] or known(config, host_id, usb):
            continue
        try:
            match(usb, inventory)
        except ValueError:
            continue
        label = f"{device['product'] or 'USB serial'} · {usb['vid']:04x}:{usb['pid']:04x} · {usb['serial']}"
        choices[f"{len(choices) + 1}. " + " ".join(label.split())] = device
    return choices


def persist(name, usb, trusted):
    path = config_path().resolve(strict=True)
    # Separate lock survives atomic replacement; don't truncate comments or other profiles.
    with path.with_suffix(path.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = path.read_bytes()
        config = tomllib.loads(old.decode())["device"]
        if route(config, trusted["host_id"]) != trusted:
            raise ValueError("Trusted destination changed during pairing; try again")
        if alias(name) in config or known(config, trusted["host_id"], usb):
            raise ValueError(
                "Alias or USB device already registered; existing configuration unchanged"
            )
        match(usb, devices())
        fields = "\n".join(
            f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in (usb | trusted).items()
        )
        updated = old + f"\n[device.{name}]\n{fields}\n".encode()
        tomllib.loads(updated.decode())
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            try:
                tmp.write(updated)
                tmp.flush()
                os.fsync(tmp.fileno())
                os.replace(tmp.name, path)
            finally:
                if os.path.exists(tmp.name):
                    os.unlink(tmp.name)


def pair(host_id):
    config = rules()
    trusted = route(config, host_id)
    choices = candidates(config, host_id, devices())
    if not choices:
        raise ValueError(
            "No new USB serial device with a unique serial number. Plug it in, or select an already paired alias."
        )
    picked = ask(PICK, trusted["host"], *choices)
    if not picked:
        return {}
    device = choices[picked]
    stem = re.sub("[^a-z0-9]+", "-", (device["product"] or "board").lower()).strip("-")[:32]
    if not stem or not stem[0].isalpha():
        stem = "board"
    suggested, n = stem, 1
    while suggested in config:
        n += 1
        suggested = f"{stem}-{n}"
    name = ask(ALLOW, picked, trusted["host"], suggested)
    if not name:
        return {}
    persist(name, identity(device), trusted)
    return {"alias": name}
