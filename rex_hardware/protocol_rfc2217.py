"""Process-local RFC2217 client for an SSH streamlocal socket (pySerial 3.5).

pySerial has no connection-factory hook. Load its unmodified protocol engine
with an isolated socket namespace; never patch the process-wide socket module.
"""

import errno
import importlib.util
import socket
from types import SimpleNamespace

import serial.rfc2217

from .core import alias, request


class UnixSocket(socket.socket):
    def shutdown(self, how):
        try:
            super().shutdown(how)
        except OSError as e:
            if e.errno != errno.ENOTCONN:
                raise

    def setsockopt(self, level, opt, value):
        if (level, opt) != (socket.IPPROTO_TCP, socket.TCP_NODELAY):
            super().setsockopt(level, opt, value)


def connect(address, timeout):
    name, port = address
    if port != 0:
        raise ValueError("expected logical port rfc2217://ALIAS:0, not a TCP address")
    sock, _ = request(alias(name), b"O", UnixSocket)
    sock.settimeout(timeout)
    return sock


spec = importlib.util.spec_from_file_location("_rexhw_rfc2217", serial.rfc2217.__file__)
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)
engine.socket = SimpleNamespace(
    create_connection=connect,
    IPPROTO_TCP=socket.IPPROTO_TCP,
    TCP_NODELAY=socket.TCP_NODELAY,
    SHUT_RDWR=socket.SHUT_RDWR,
    timeout=socket.timeout,
    error=socket.error,
)


class Serial(engine.Serial):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.is_open:
            # serial_for_url constructs a closed port. Start idle, even for --before no-reset.
            self.dtr = self.rts = False

    @engine.Serial.timeout.setter
    def timeout(self, seconds):
        # RFC2217 reads time out on the local queue. Renegotiating all port settings
        # twice per ROM command can leave the chip's USB watchdog running too long.
        if seconds is not None and seconds < 0:
            raise ValueError("Not a valid timeout")
        self._timeout = seconds
