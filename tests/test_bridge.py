import contextlib
import hashlib
import io
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import serial

from rex_hardware.bridge import Bridge
from rex_hardware.cli import main, opened, url
from rex_hardware.coord import marker, tool_active
from rex_hardware.core import alias, endpoint, match, request
from rex_hardware.watch import sessions

DEVICE = {
    "vid": 0x10C4,
    "pid": 0xEA60,
    "serial": "fixture",
    "path": "/sim/port",
    "location": "usb-1",
}


class FakePort:
    baudrate = 9600
    bytesize = 8
    parity = "N"
    stopbits = 1
    xonxoff = rtscts = cts = dsr = ri = cd = rts = dtr = False

    def __init__(self):
        self.sock, self.firmware = socket.socketpair()
        self.firmware.settimeout(3)
        self.fileno = self.sock.fileno
        self.read = self.sock.recv
        self.write = self.sock.send

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()
        self.firmware.close()

    def reset_input_buffer(self):
        pass

    reset_output_buffer = reset_input_buffer


class S3Rom(FakePort):
    """Minimal ESP32-S3 ROM for an uncompressed, no-stub write and verify."""

    def __init__(self):
        super().__init__()
        self.write = self.receive
        self.pending = b""
        self.controls = [(False, False)]
        self.flash = bytearray()
        self.verified = False

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        if name in ("dtr", "rts") and self.controls[-1] != (self.dtr, self.rts):
            self.controls.append((self.dtr, self.rts))

    def receive(self, data):
        self.pending += data
        while self.pending.count(b"\xc0") >= 2:
            _, packet, self.pending = self.pending.split(b"\xc0", 2)
            self.respond(packet.replace(b"\xdb\xdc", b"\xc0").replace(b"\xdb\xdd", b"\xdb"))
        return len(data)

    def respond(self, packet):
        op, body = packet[1], packet[8:]
        value, result = 0, b""
        if op == 0x08:  # SYNC
            value = 1
            self.boot_controls = self.controls.copy()
        elif op == 0x14:  # GET_SECURITY_INFO: chip ID 9
            result = struct.pack("<12xII", 9, 0)
        elif op == 0x0A:  # READ_REG: USB Serial/JTAG console, 4 MiB SPI flash
            address = struct.unpack("<I", body)[0]
            value = {0x3FCEF14C: 4, 0x60002058: 0x1640EF}.get(address, 0)
        elif op == 0x02:  # FLASH_BEGIN
            self.offset = struct.unpack_from("<I", body, 12)[0]
        elif op == 0x03:  # FLASH_DATA
            self.flash.extend(body[16:])
        elif op == 0x13:  # SPI_FLASH_MD5
            offset, size = struct.unpack_from("<II", body)
            self.verified = offset == self.offset
            result = hashlib.md5(self.flash[:size]).hexdigest().encode()
        result += bytes(4)
        response = struct.pack("<BBHI", 1, op, len(result), value) + result
        escaped = response.replace(b"\xdb", b"\xdb\xdd").replace(b"\xc0", b"\xdb\xdc")
        self.firmware.sendall((b"\xc0" + escaped + b"\xc0") * (8 if op == 0x08 else 1))


class Hardware(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(contextlib.ExitStack())
        root = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
        stack.enter_context(
            patch.dict(os.environ, XDG_RUNTIME_DIR=root, ESPTOOL_BEFORE="default-reset")
        )
        self.inventory = [DEVICE.copy()]
        self.ports = []

        def fake(d):
            self.ports.append(FakePort())
            return self.ports[-1]

        self.bridge = stack.enter_context(
            Bridge(endpoint("demo"), DEVICE, fake, lambda: self.inventory)
        )
        threading.Thread(
            target=self.bridge.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()
        stack.callback(self.bridge.shutdown)
        stack.callback(self.bridge.stop.set)

    def status(self):
        conn, data = request("demo", b"S")
        conn.close()
        return data["state"]

    def test_binary_controls_exclusion_hotplug(self):
        self.assertEqual(self.status(), "available")
        self.assertFalse(self.ports)
        with opened("demo", 57600) as port:
            target = self.ports[-1]
            self.assertEqual(target.baudrate, 57600)
            self.assertEqual(self.status(), "busy")
            with self.assertRaisesRegex(OSError, "busy"):
                request("demo", b"O")
            port.baudrate = 230400
            port.dtr = True
            port.rts = True
            self.assertEqual((target.baudrate, target.dtr, target.rts), (230400, True, True))
            port.dtr = port.rts = False
            self.assertFalse(target.dtr or target.rts)
            payload = bytes(range(256)) * 4
            target.firmware.sendall(payload)
            with patch.object(port, "_reconfigure_port") as configure:
                port.timeout = 3
                with self.assertRaises(ValueError):
                    port.timeout = -1
                configure.assert_not_called()
            self.assertEqual(port.read(len(payload)), payload)
            port.write(payload)
            buf = b""
            while len(buf) < len(payload):
                buf += target.firmware.recv(2048)
            self.assertEqual(buf, payload)
            self.inventory.clear()
            target.firmware.shutdown(socket.SHUT_RDWR)
            port.read(1)
            with self.assertRaises(OSError):
                port.read(1)
        self.assertEqual(self.status(), "device absent")
        with self.assertRaisesRegex(OSError, "absent"):
            request("demo", b"O")
        self.inventory.append(dict(DEVICE, path="/sim/new-path"))
        with opened("demo", 9600):
            self.assertEqual(len(self.ports), 2)

    def test_no_ambiguous_or_weak_identity(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            match(DEVICE, [DEVICE, DEVICE])
        with self.assertRaisesRegex(ValueError, "serial number"):
            match(dict(DEVICE, serial=""), self.inventory)
        for bad in ("../x", "-o", "a/b", "esp\nx"):
            with self.assertRaises(ValueError):
                alias(bad)
        root = Path(os.environ["XDG_RUNTIME_DIR"]) / "rex-hardware"
        root.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "unsafe directory"):
            endpoint("demo")

    def test_wait_has_one_lease_and_private_lossless_log(self):
        logfile = Path(os.environ["XDG_RUNTIME_DIR"]) / "run.jsonl"

        def firmware():
            import time

            end = time.monotonic() + 3
            while not self.ports and time.monotonic() < end:
                time.sleep(0.01)
            peer = self.ports[0].firmware
            if peer.recv(1) == b"?":
                peer.sendall(b"\xffBOOT_OK\x00")

        worker = threading.Thread(target=firmware)
        worker.start()
        with (
            patch(
                "sys.argv",
                [
                    "rex-hardware",
                    "wait",
                    "demo",
                    "--pattern",
                    "BOOT_OK",
                    "--send",
                    "?",
                    "--log",
                    str(logfile),
                ],
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(main(), 0)
        worker.join(3)
        rows = [json.loads(s) for s in logfile.read_text().splitlines()]
        self.assertEqual([r["event"] for r in rows if r["event"] != "rx"], ["open", "tx", "close"])
        self.assertEqual(logfile.stat().st_mode & 0o777, 0o600)
        import base64

        received = b"".join(base64.b64decode(r["base64"]) for r in rows if r["event"] == "rx")
        self.assertIn(b"\xffBOOT_OK", received)

    def test_reset_is_opt_in_and_refuses_native_usb(self):
        with (
            patch("sys.argv", ["rex-hardware", "reset", "demo"]),
            contextlib.redirect_stderr(io.StringIO()),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(main(), 1)
            self.assertFalse(self.ports)
            self.bridge.reset = "esp-uart-en"
            self.assertEqual(main(), 0)
            self.assertFalse(self.ports[-1].rts or self.ports[-1].dtr)
            self.bridge.resolve = lambda: dict(DEVICE, vid=0x303A, pid=0x1001)
            self.assertEqual(main(), 1)
            self.assertEqual(len(self.ports), 1)

    def test_tool_intent_cannot_be_stolen(self):
        with marker("demo", "tool") as observer:
            self.assertFalse(tool_active(observer))
            with marker("demo", "tool", exclusive=True):
                self.assertTrue(tool_active(observer))
                with (
                    self.assertRaisesRegex(OSError, "another tool"),
                    marker("demo", "tool", exclusive=True),
                ):
                    pass
            self.assertFalse(tool_active(observer))

    def test_monitor_suspends_then_resumes_without_stealing_tool_bytes(self):
        logfile = Path(os.environ["XDG_RUNTIME_DIR"]) / "monitor.jsonl"
        proc = subprocess.Popen(
            [sys.executable, "-m", "rex_hardware.cli", "monitor", "demo", "--log", str(logfile)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        def until(predicate):
            deadline = time.monotonic() + 5
            while not predicate():
                self.assertIsNone(proc.poll())
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.02)

        try:
            until(lambda: logfile.exists() and '"open"' in logfile.read_text())
            with marker("demo", "tool", exclusive=True):
                until(lambda: self.status() == "available")
                with opened("demo", 230400) as p:
                    p.write(b"private transfer")
                    self.assertEqual(self.ports[-1].firmware.recv(100), b"private transfer")
            until(lambda: logfile.read_text().count('"open"') == 2)
        finally:
            proc.send_signal(signal.SIGINT)
            _, errors = proc.communicate(timeout=5)
        self.assertEqual(proc.returncode, 130, errors)
        self.assertIn("suspended_possible_data_loss", logfile.read_text())

    def test_watcher_ignores_ambiguous_or_offline_clients(self):
        app = {
            "info": {"label": "test", "platform": "macos", "kind": "app"},
            "connection_state": "connected",
            "session_ids": ["b", "a"],
        }
        self.assertEqual(sessions([app], "test"), ["a", "b"])
        self.assertEqual(sessions([app, app], "test"), [])
        self.assertEqual(sessions([dict(app, connection_state="lost")], "test"), [])

    def test_native_usb_write_flash(self):
        self.bridge.resolve = lambda: dict(DEVICE, vid=0x303A, pid=0x1001)
        board = S3Rom()
        self.bridge.opener = lambda d: board
        image = Path(os.environ["XDG_RUNTIME_DIR"]) / "firmware.bin"
        image.write_bytes(bytes(range(256)) * 8)
        args = ["--connect-attempts", "1", "--no-stub", "write-flash", "0x10000", str(image)]
        with (
            patch("sys.argv", ["rex-hardware", "esptool", "demo", *args]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(main(), 0, errors.getvalue())
        self.assertEqual(
            board.boot_controls,
            [(False, False), (True, False), (True, True), (False, True), (False, False)],
        )
        self.assertEqual(board.offset, 0x10000)
        self.assertEqual(board.flash, image.read_bytes())
        self.assertTrue(board.verified)
        self.assertEqual(self.status(), "available")

    def test_native_usb_manual_boot_and_argument_file(self):
        self.bridge.resolve = lambda: dict(DEVICE, vid=0x303A, pid=0x1001)
        board = S3Rom()
        self.bridge.opener = lambda d: board
        args = Path(os.environ["XDG_RUNTIME_DIR"]) / "args"
        with (
            patch("sys.argv", ["rex-hardware", "esptool", "demo", f"@{args}"]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            args.write_text("--port /dev/other flash-id")
            self.assertEqual(main(), 1)
            self.assertIn("second port", errors.getvalue())
            args.write_text("--before no-reset --after no-reset --no-stub flash-id")
            self.assertEqual(main(), 0, errors.getvalue())
        self.assertEqual(board.controls, [(False, False)])

    def test_esptool_reset_selection_and_cleanup(self):
        import esptool

        original = esptool.ESPLoader.WRITE_FLASH_ATTEMPTS
        handlers = serial.protocol_handler_packages.copy()

        def fail(argv):
            self.assertEqual(esptool.ESPLoader.WRITE_FLASH_ATTEMPTS, 1)
            raise esptool.FatalError("lost device")

        for vid, args, expected in (
            (0x10C4, [], []),
            (0x303A, [], ["--before", "usb-reset"]),
            (0x303A, ["--before", "default_reset"], ["--before", "usb-reset"]),
            (0x303A, ["--before=default-reset"], ["--before=usb-reset"]),
            (0x303A, ["--before", "no-reset"], ["--before", "no-reset"]),
            (0x303A, ["--before=no-reset-no-sync"], ["--before=no-reset-no-sync"]),
        ):
            self.bridge.resolve = lambda vid=vid: dict(DEVICE, vid=vid, pid=0x1001)

            with (
                self.subTest(vid=vid, args=args),
                patch("sys.argv", ["rex-hardware", "esptool", "demo", *args, "flash-id"]),
                patch("esptool.main", side_effect=fail) as run,
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                self.assertEqual(main(), 1)
                run.assert_called_once_with(["--port", url("demo"), *expected, "flash-id"])
                self.assertIn("lost device", errors.getvalue())
                self.assertEqual(serial.protocol_handler_packages, handlers)
                self.assertEqual(esptool.ESPLoader.WRITE_FLASH_ATTEMPTS, original)

    def test_real_esptool_read_reg_over_simulated_rom(self):
        from esptool.loader import ESPLoader

        with patch.object(
            serial, "protocol_handler_packages", ["rex_hardware", *serial.protocol_handler_packages]
        ):
            loader = ESPLoader(url("demo"), 115200)
            self.addCleanup(loader._port.close)
            board = self.ports[-1].firmware
            errors = []

            def reply():
                try:
                    frame = bytearray(board.recv(1))
                    while len(frame) < 2 or frame[-1] != 0xC0:
                        byte = board.recv(1)
                        if not byte or len(frame) > 1024:
                            raise AssertionError("incomplete or oversized ROM frame")
                        frame += byte
                    self.assertEqual(
                        frame, b"\xc0" + struct.pack("<BBHII", 0, 10, 4, 0, 0x40000000) + b"\xc0"
                    )
                    board.sendall(
                        b"\xc0" + struct.pack("<BBHI", 1, 10, 4, 0x12345678) + bytes(4) + b"\xc0"
                    )
                except (AssertionError, OSError) as e:
                    errors.append(e)

            worker = threading.Thread(target=reply)
            worker.start()
            try:
                value = loader.read_reg(0x40000000, timeout=2)
            finally:
                worker.join(4)
                if errors:
                    raise errors[0]
            self.assertEqual(value, 0x12345678)
