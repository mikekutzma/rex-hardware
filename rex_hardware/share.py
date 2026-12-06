import contextlib
import json
import os
import re
import select
import shlex
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import threading
from pathlib import Path

from .bridge import Bridge
from .core import alias, rules

# Only the Linux standard library is required to reserve the endpoint. The
# remote command lives exactly as long as its SSH stdin (including Mac crashes).
RESERVE = """import fcntl, json, os, pathlib, select, stat, subprocess, sys
os.umask(0o077)
identity = json.loads(subprocess.check_output(['rex', '--autostart=false', 'whoami', '--json'], timeout=10))
if identity['host_id'] != sys.argv[2]: sys.exit('SSH destination is not the pinned Rex server')
base = pathlib.Path(os.environ.get('XDG_RUNTIME_DIR', '/run/user/%d' % os.getuid()))
root = base / 'rex-hardware'
for directory in (base, root):
    if directory == root: root.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        sys.exit('unsafe runtime directory')
name = sys.argv[1]
with (root / (name + '.lock')).open('a') as lock:
    try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: sys.exit('alias already shared; disconnect its owner first')
    path = root / (name + '.sock')
    if path.is_socket(): path.unlink()
    waiter = subprocess.Popen(['rex', '--autostart=false', 'wait', sys.argv[3]],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        print(path, flush=True)
        while waiter.poll() is None:
            if select.select([sys.stdin], [], [], .25)[0]: break
        if waiter.returncode is not None: print('CLOSED' if waiter.returncode == 0 else 'LOST', flush=True)
    finally:
        if path.is_socket(): path.unlink()
        waiter.terminate()
        try: waiter.wait(2)
        except subprocess.TimeoutExpired: waiter.kill(); waiter.wait()
"""


def rex(host, *args):
    executable = shutil.which("rex")
    if not executable and sys.platform == "darwin":
        bundled = Path.home() / (
            "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/"
            "Rex Server.app/Contents/MacOS/rex"
        )
        if bundled.is_file() and os.access(bundled, os.X_OK):
            executable = str(bundled)
    if not executable:
        raise FileNotFoundError(
            "Rex CLI unavailable: install the Rex CLI or put rex on the helper's PATH"
        )
    return [executable, "--autostart=false", "-S", host, *args]


def stop_child(p):
    if p.stdin:
        p.stdin.close()
    if p.poll() is None:
        try:
            p.wait(1)
        except sp.TimeoutExpired:
            p.terminate()
            try:
                p.wait(3)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
    if p.stdout:
        p.stdout.close()


def serve(name, session, ready=None, bridge_class=Bridge):
    rule = rules()[alias(name)]
    host, dest = rule["host"], rule["ssh"]
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", dest):
        raise ValueError("ssh must be a host or user@host (use ssh_config for custom ports)")
    if not re.fullmatch(r"session:[0-9a-fA-F-]+", session):
        raise ValueError("use a full session ID on the trusted server")
    identity = json.loads(sp.check_output(rex(host, "whoami", "--json"), timeout=15))
    if identity["host_id"] != rule["host_id"]:
        raise ValueError("Rex host identity differs from pinned host_id")
    sp.run(
        rex(host, "session", "inspect", session, "--json"),
        stdout=sp.DEVNULL,
        check=True,
        timeout=15,
    )
    with (
        tempfile.TemporaryDirectory(prefix="rexhw-", dir="/tmp") as tmp,
        contextlib.ExitStack() as stack,
    ):
        path = Path(tmp) / "serial"
        server = stack.enter_context(bridge_class(path, rule))
        ssh = [
            "ssh",
            "-T",
            "-S",
            tmp + "/ctl",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oForwardAgent=no",
            "-oForwardX11=no",
            "-oConnectTimeout=8",
            "-oPermitLocalCommand=no",
            "-oServerAliveInterval=10",
            "-oServerAliveCountMax=2",
            "-oControlPersist=no",
        ]
        effective = sp.check_output([*ssh, "-G", dest], timeout=10)
        if any(
            row.split(b" ", 1)[0] in (b"localforward", b"remoteforward", b"dynamicforward")
            for row in effective.splitlines()
        ):
            raise ValueError("use an SSH destination without preconfigured forwards")
        master = sp.Popen(
            [
                *ssh,
                "-M",
                "-oClearAllForwardings=yes",
                dest,
                shlex.join(["python3", "-u", "-c", RESERVE, name, rule["host_id"], session]),
            ],
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            bufsize=0,
        )
        stack.callback(stop_child, master)
        if not select.select([master.stdout], [], [], 15)[0]:
            raise TimeoutError("remote socket reservation timed out")
        remote = master.stdout.readline(1024).decode().strip()
        if not re.fullmatch(r"/[a-zA-Z0-9_./-]+/" + re.escape(name) + r"\.sock", remote):
            raise OSError("remote reservation failed (see SSH diagnostics)")
        sp.run([*ssh, "-O", "forward", "-R", f"{remote}:{path}", dest], check=True, timeout=15)
        if select.select([master.stdout], [], [], 0)[0]:
            raise OSError("remote reservation ended before share was ready")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(server.shutdown)
        stack.callback(server.stop.set)
        if ready is not None:
            os.write(ready, b"1")
            os.close(ready)
        print(json.dumps({"state": "sharing", "alias": name}), flush=True)
        while not server.stop.wait(0.25):
            if select.select([master.stdout], [], [], 0)[0]:
                if master.stdout.readline(16) == b"CLOSED\n":
                    break
                raise OSError(
                    "SSH or Rex connection lost; interrupted data may be lost. Share again."
                )


def start(name, session):
    # The palette gets a readiness acknowledgement, not just a detached PID.
    r, w = os.pipe()
    with os.fdopen(r, "rb") as rx, tempfile.TemporaryFile() as errors:
        try:
            child = sp.Popen(
                [
                    sys.executable,
                    "-m",
                    "rex_hardware.cli",
                    "share",
                    name,
                    session,
                    "--ready-fd",
                    str(w),
                ],
                pass_fds=(w,),
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=errors,
                start_new_session=True,
            )
        finally:
            os.close(w)
        if not select.select([rx], [], [], 65)[0] or not rx.read(1):
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
            child.wait(timeout=10)
            errors.seek(0)
            raise OSError(errors.read(4096).decode(errors="replace") or "share startup timed out")
    print(json.dumps({"state": "sharing", "alias": name}))
