import argparse
import base64
import contextlib
import datetime as dt
import json
import os
import select
import signal
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path

from .coord import marker, tool_active
from .core import alias, devices, match, request, rules
from .protocol_rfc2217 import Serial
from .share import rex, serve, start


def url(name):
    return f"rfc2217://{alias(name)}:0"


def opened(name, baud):
    port = Serial(None, baudrate=baud, timeout=0.05)
    port.port = url(name)
    port.dtr = port.rts = False
    port.open()
    return port


def usb_serial_jtag(status):
    return (status["vid"], status["pid"]) == (0x303A, 0x1001)


def authorize_reset(name):
    sock, state = request(name, b"S")
    sock.close()
    if state["state"] != "available":
        raise OSError(state["state"])
    if state.get("reset") != "esp-uart-en" or usb_serial_jtag(state):
        raise ValueError("reset requires an explicitly configured ESP UART EN/RTS wiring profile")


def pulse_en(port):
    port.dtr = False
    port.rts = True
    try:
        time.sleep(0.1)
    finally:
        port.rts = False


def record(f, event, data=None):
    if f:
        row = {"time": dt.datetime.now(dt.UTC).isoformat(), "event": event}
        if data is not None:
            row["base64"] = base64.b64encode(data).decode("ascii")
        print(json.dumps(row), file=f, flush=True)


def stream(a):
    wait = a.command == "wait"
    with contextlib.ExitStack() as stack:
        log = (
            stack.enter_context(open(a.log, "x", opener=lambda p, flags: os.open(p, flags, 0o600)))
            if a.log
            else None
        )
        intent = None
        if not wait:
            stack.enter_context(marker(a.alias, "monitor", exclusive=True))
            intent = stack.enter_context(marker(a.alias, "tool"))

        def acquire():
            port = opened(a.alias, a.baud)
            record(log, "open")
            return port

        p = None
        interactive = not wait and sys.stdin.isatty()
        if interactive:
            fd = sys.stdin.fileno()

            def terminate(*_):
                raise SystemExit(143)

            stack.callback(signal.signal, signal.SIGTERM, signal.signal(signal.SIGTERM, terminate))
            settings = termios.tcgetattr(fd)
            stack.callback(termios.tcsetattr, fd, termios.TCSADRAIN, settings)
            tty.setraw(fd)
        if wait:
            if a.reset:
                authorize_reset(a.alias)
            p = stack.enter_context(acquire())
            if a.reset:
                record(log, "reset")
                pulse_en(p)
            pattern = a.pattern.encode()
            deadline = time.monotonic() + a.timeout
            if a.send is not None:
                p.write(a.send.encode())
                record(log, "tx", a.send.encode())
        tail = b""
        try:
            while True:
                if intent is not None and tool_active(intent):
                    if p is not None:
                        p.close()
                        p = None
                        record(log, "suspended_possible_data_loss")
                        print(
                            "Monitor suspended for tool; input discarded.",
                            file=sys.stderr,
                            flush=True,
                        )
                    if interactive and select.select([fd], [], [], 0.1)[0]:
                        if b"\x1d" in os.read(fd, 4096):
                            return 0
                    else:
                        time.sleep(0.1)
                    continue
                if p is None:
                    try:
                        p = acquire()
                    except OSError as e:
                        if not a.follow or "busy" in str(e):
                            raise
                        print(f"Waiting for hardware: {e}", file=sys.stderr, flush=True)
                        if interactive and select.select([fd], [], [], 1)[0]:
                            if b"\x1d" in os.read(fd, 4096):
                                return 0
                        elif not interactive:
                            time.sleep(1)
                        continue
                    if interactive:
                        termios.tcflush(fd, termios.TCIFLUSH)
                    print("Monitor connected. Ctrl-] to close.", file=sys.stderr, flush=True)
                try:
                    data = p.read(min(8192, p.in_waiting) or 1)
                except OSError:
                    if wait or not a.follow:
                        raise
                    record(log, "interruption_possible_data_loss")
                    print("Connection interrupted; data may be lost.", file=sys.stderr, flush=True)
                    p.close()
                    p = None
                    continue
                if data:
                    record(log, "rx", data)
                    if wait:
                        tail += data
                        if pattern in tail:
                            print(json.dumps({"matched": a.pattern}))
                            return 0
                        tail = tail[-len(pattern) :]
                    else:
                        sys.stdout.buffer.write(data)
                        sys.stdout.buffer.flush()
                if wait and time.monotonic() >= deadline:
                    print(json.dumps({"error": "timeout"}), file=sys.stderr)
                    return 2
                if interactive and select.select([fd], [], [], 0)[0]:
                    raw = os.read(fd, 4096)
                    chunk, esc, _ = raw.partition(b"\x1d")
                    if chunk:
                        p.write(chunk)
                        record(log, "tx", chunk)
                    if esc or not raw:
                        return 0
        except OSError:
            record(log, "interruption_possible_data_loss")
            raise
        finally:
            if p is not None and not wait:
                p.close()
            record(log, "close")


def rex_config(remote_cli):
    paths = (
        Path(__file__).with_name("rex-hardware.lua"),
        Path(sys.executable).with_name("rex-hardware"),
        Path(remote_cli),
    )
    if not all(p.is_absolute() and all(ord(c) >= 32 for c in str(p)) for p in paths):
        raise ValueError("use an absolute Linux path for --remote-cli (no ~ or control characters)")
    if not paths[0].is_file():
        raise FileNotFoundError("installed package is missing its Rex Lua module")
    module, local, remote = (json.dumps(str(p), ensure_ascii=False) for p in paths)
    return f"dofile({module}).setup {{\n  local_cli = {local},\n  remote_cli = {remote},\n}}"


def usb_reset_args(args):
    # esptool can't look up the USB PID of a URL. Only replace its automatic choice.
    defaults = ("default-reset", "default_reset")
    for i in reversed(range(len(args))):
        option, equals, mode = args[i].partition("=")
        if option != "--before":
            continue
        if equals and mode in defaults:
            return [*args[:i], "--before=usb-reset", *args[i + 1 :]]
        if not equals and i + 1 < len(args) and args[i + 1] in defaults:
            return [*args[: i + 1], "usb-reset", *args[i + 2 :]]
        return args
    if os.environ.get("ESPTOOL_BEFORE", "default-reset") in defaults:
        return ["--before", "usb-reset", *args]
    return args


def command(a):
    if a.command == "rex-config":
        print(rex_config(a.remote_cli))
    elif a.command == "discover":
        print(json.dumps(devices(), indent=2))
    elif a.command == "profile":
        selected = [d for d in devices() if d["path"] == a.device]
        if len(selected) != 1:
            raise ValueError("select one USB callout path from discover")
        d = selected[0]
        fields = {k: d[k] for k in ("vid", "pid", "serial")}
        match(fields, devices())
        identity = json.loads(subprocess.check_output(rex(a.host, "whoami", "--json"), timeout=15))
        fields.update(host=a.host, host_id=identity["host_id"], ssh=a.ssh)
        print(f"[device.{alias(a.alias)}]")
        for k, v in fields.items():
            print(f"{k} = {json.dumps(v, ensure_ascii=False)}")
    elif a.command == "pair":
        from .pair import pair

        print(json.dumps(pair(a.host_id)))
    elif a.command == "choices":
        inventory = devices()
        choices = []
        for name, rule in rules().items():
            if rule["host_id"] == a.host_id:
                try:
                    if not a.all:
                        match(rule, inventory)
                except ValueError:
                    continue
                choices.append(alias(name))
        print(json.dumps(choices))
    elif a.command == "list":
        from .core import runtime

        print(json.dumps(sorted(p.stem for p in runtime().glob("*.sock") if p.is_socket())))
    elif a.command == "watch":
        from .watch import watch

        watch(a.alias)
    elif a.command in ("share", "start"):
        if a.command == "start":
            start(a.alias, a.session)
        else:

            def terminate(*_):
                raise SystemExit(0)

            signal.signal(signal.SIGTERM, terminate)
            serve(a.alias, a.session, a.ready_fd)
    elif a.command in ("disconnect", "status"):
        sock, result = request(a.alias, b"D" if a.command == "disconnect" else b"S")
        sock.close()
        print(json.dumps(result))
    elif a.command == "reset":
        authorize_reset(a.alias)
        with opened(a.alias, a.baud) as port:
            pulse_en(port)
        print(json.dumps({"reset": a.alias}))
    elif a.command == "port":
        print(url(a.alias))
    elif a.command in ("wait", "monitor"):
        return stream(a)
    elif a.command == "esptool":
        try:
            import esptool
        except ImportError as e:
            raise ValueError("install the esp extra to run esptool") from e
        import serial

        sock, status = request(a.alias, b"S")
        sock.close()
        if status.get("state") not in ("available", "busy"):
            raise OSError(status["state"])
        args = esptool.expand_file_arguments(a.args[1:] if a.args[:1] == ["--"] else a.args)
        if any(x.startswith("@") for x in args):
            raise ValueError("nested esptool argument files are not supported")
        if any(x == "--port" or x.startswith(("--port=", "-p")) for x in args):
            raise ValueError("the alias selects the port; do not pass a second port to esptool")
        with marker(a.alias, "tool", exclusive=True):
            deadline = time.monotonic() + 3
            while status["state"] == "busy" and time.monotonic() < deadline:
                time.sleep(0.1)
                sock, status = request(a.alias, b"S")
                sock.close()
            if status["state"] != "available":
                raise OSError(f"{a.alias}: {status['state']}; active lease was not revoked")
            if usb_serial_jtag(status):
                args = usb_reset_args(args)
            # A disconnected port ends the lease. Never restart a write on a new one.
            attempts = esptool.ESPLoader.WRITE_FLASH_ATTEMPTS
            esptool.ESPLoader.WRITE_FLASH_ATTEMPTS = 1
            serial.protocol_handler_packages.insert(0, "rex_hardware")
            try:
                esptool.main(["--port", url(a.alias), *args])
            except esptool.FatalError as e:
                raise OSError(str(e)) from e
            finally:
                serial.protocol_handler_packages.remove("rex_hardware")
                esptool.ESPLoader.WRITE_FLASH_ATTEMPTS = attempts


def main():
    parser = argparse.ArgumentParser(prog="rex-hardware")
    cmds = parser.add_subparsers(dest="command", required=True)
    for name in (
        "discover",
        "rex-config",
        "profile",
        "pair",
        "choices",
        "list",
        "share",
        "start",
        "watch",
        "status",
        "port",
        "disconnect",
        "reset",
        "monitor",
        "wait",
        "esptool",
    ):
        p = cmds.add_parser(name)
        if name in ("pair", "choices"):
            p.add_argument("host_id")
            if name == "choices":
                p.add_argument("--all", action="store_true")
        elif name == "rex-config":
            p.add_argument("--remote-cli", required=True, help="absolute path to the CLI on Linux")
        elif name not in ("list", "discover"):
            p.add_argument("alias", type=alias)
        if name == "profile":
            for flag in ("--host", "--ssh", "--device"):
                p.add_argument(flag, required=True)
        if name in ("share", "start"):
            p.add_argument("session")
        if name == "share":
            p.add_argument("--ready-fd", type=int, help=argparse.SUPPRESS)
        if name in ("monitor", "wait", "reset"):
            p.add_argument("--baud", type=int, default=115200)
        if name in ("monitor", "wait"):
            p.add_argument("--log", help="create a new private JSONL log")
        if name == "monitor":
            p.add_argument(
                "--follow", action="store_true", help="reopen after hardware or transport loss"
            )
        if name == "wait":
            p.add_argument("--pattern", required=True)
            p.add_argument(
                "--reset",
                action="store_true",
                help="explicitly pulse configured UART EN after taking lease",
            )
            p.add_argument("--send", help="UTF-8 console input after opening and before waiting")
            p.add_argument("--timeout", type=float, default=10)
        if name == "esptool":
            p.add_argument("args", nargs=argparse.REMAINDER)
    try:
        return command(parser.parse_args()) or 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
