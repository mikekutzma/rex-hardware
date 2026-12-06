import fcntl
import json
import os
import select
import socketserver
import sys
import termios
import threading
import time

import serial
from serial.rfc2217 import PortManager

from .core import devices, match, reply


def log(event, **data):
    print(json.dumps(dict(event=event, **data)), file=sys.stderr, flush=True)


def physical(device):
    port = serial.Serial(port=None, baudrate=115200, timeout=0, write_timeout=3, exclusive=True)
    port.port = device["path"]
    port.dtr = port.rts = False
    port.open()
    try:
        fcntl.ioctl(port.fileno(), termios.TIOCEXCL)
        return port
    except BaseException:
        port.close()
        raise


class Writer:
    def __init__(self, sock):
        self.write = sock.sendall


def relay(conn, port, stop):
    manager = PortManager(port, Writer(conn))
    next_poll = 0
    while not stop.is_set():
        ready, _, _ = select.select([conn, port], [], [], 0.25)
        if conn in ready:
            data = conn.recv(8192)
            if not data:
                return
            payload = b"".join(manager.filter(data))
            if payload and port.write(payload) != len(payload):
                raise OSError("short serial write")
        if port in ready:
            payload = port.read(8192)
            if not payload:
                raise OSError("serial device disconnected")
            conn.sendall(b"".join(manager.escape(payload)))
        if time.monotonic() >= next_poll:
            manager.check_modem_lines()
            next_poll = time.monotonic() + 1


class Connection(socketserver.BaseRequestHandler):
    def handle(self):
        conn, server = self.request, self.server
        conn.settimeout(5)
        opened = False
        try:
            op = conn.recv(1)
            if op == b"D":
                reply(conn, stopping=True)
                server.stop.set()
                return
            if op == b"S":
                try:
                    d = server.resolve()
                except ValueError as e:
                    reply(conn, state=str(e))
                else:
                    reply(
                        conn,
                        state="busy" if server.lease.locked() else "available",
                        vid=d["vid"],
                        pid=d["pid"],
                        reset=server.reset,
                    )
                return
            if op != b"O":
                return
            if not server.lease.acquire(blocking=False):
                reply(conn, error="device busy; stop the monitor or other tool first")
                return
            try:
                d = server.resolve()
                with server.opener(d) as port:
                    if server.resolve() != d or (
                        isinstance(port, serial.Serial)
                        and not os.path.samestat(os.stat(d["path"]), os.fstat(port.fileno()))
                    ):
                        raise OSError("USB identity changed during open")
                    reply(conn, opened=True)
                    opened = True
                    log("lease_open")
                    relay(conn, port, server.stop)
            finally:
                server.lease.release()
                if opened:
                    log("lease_closed", possible_data_loss=True)
        except (OSError, ValueError, KeyError) as e:
            log("connection_error", message=str(e))
            if not opened:
                try:
                    reply(conn, error=str(e))
                except OSError:
                    pass


class Bridge(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, rule, opener=physical, inventory=devices):
        self.reset = rule.get("reset")
        self.stop = threading.Event()
        self.lease = threading.Lock()
        self.resolve = lambda: match(rule, inventory())
        self.opener = opener
        super().__init__(str(path), Connection)
