import json
import os
import re
import socket
import stat
import tomllib
from pathlib import Path

from serial.tools.list_ports import comports


def alias(value):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", value):
        raise ValueError("expected lowercase device alias (up to 40 characters)")
    return value


def devices():
    return [
        {
            "path": p.device,
            "vid": p.vid,
            "pid": p.pid,
            "serial": p.serial_number,
            "location": p.location,
            "product": p.product,
        }
        for p in comports()
        if p.vid is not None and p.pid is not None
    ]


def match(rule, inventory):
    if not rule.get("serial") or not all(isinstance(rule.get(k), int) for k in ("vid", "pid")):
        raise ValueError("allowlist requires numeric vid, pid and a nonempty serial number")
    found = [
        d
        for d in inventory
        if all(d[k] == rule[k] for k in ("vid", "pid", "serial"))
        and ("location" not in rule or rule["location"] == d["location"])
    ]
    if len(found) != 1:
        raise ValueError("device absent" if not found else "ambiguous USB identity")
    return found[0]


def config_path():
    root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return Path(os.environ.get("REX_HARDWARE_CONFIG", root / "rex-hardware/config.toml"))


def rules():
    with config_path().open("rb") as f:
        return tomllib.load(f)["device"]


def private(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise ValueError(f"unsafe directory: {path} (must be owned by you, mode 0700)")
    return path


def runtime():
    base = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    return private(private(base) / "rex-hardware")


def endpoint(name):
    return runtime() / (alias(name) + ".sock")


def line(sock, limit=4096):
    data = bytearray()
    while len(data) < limit:
        b = sock.recv(1)
        if not b:
            raise OSError("connection lost before acknowledgement")
        if b == b"\n":
            return json.loads(data)
        data.extend(b)
    raise ValueError("oversize acknowledgement")


def reply(sock, **fields):
    sock.sendall(json.dumps(fields, separators=(",", ":")).encode() + b"\n")


def request(name, op, cls=socket.socket):
    sock = cls(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(5)
        sock.connect(str(endpoint(name)))
        sock.sendall(op)
        result = line(sock)
        if "error" in result:
            raise OSError(result["error"])
        return sock, result
    except BaseException:
        sock.close()
        raise
