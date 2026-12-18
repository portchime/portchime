"""Exercise the same disposable TCP service directly and through Portchime."""

import base64
import hashlib
import ipaddress
import os
import socket
import socketserver
import threading
import time
from contextlib import contextmanager
from functools import cache

TIMEOUT = 15
SIZE = 64 << 20
GET = b"GET / HTTP/1.1\r\n"
HEADERS = b"Host: fixture.invalid\r\nConnection: close\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
UPGRADE = b"GET /ws HTTP/1.1\r\n"
WS_HEADERS = (
    b"Host: fixture.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
)


@cache
def payload():
    # Repeated blocks can conceal duplication or reordering across buffer boundaries.
    return hashlib.shake_128(b"Portchime transfer").digest(SIZE)


def _expect(reader, expected):
    if reader.read(len(expected)) != expected:
        raise RuntimeError("unexpected fixture bytes")


def _eof(reader):
    if reader.read(1):
        raise RuntimeError("expected TCP EOF")


def _upgrade(key):
    digest = hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
    return (
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\nSec-WebSocket-Accept: "
        + base64.b64encode(digest)
        + b"\r\n\r\n"
    )


def _mask(data, key):
    return bytes(value ^ key[i % 4] for i, value in enumerate(data))


def _websocket(sock, reader):
    _expect(reader, WS_HEADERS)
    key = reader.read(24)
    _expect(reader, b"\r\n\r\n")
    sock.sendall(_upgrade(key))
    for opcode in (0x82, 0x88):
        _expect(reader, bytes([opcode]))
        size = reader.read(1)
        if not size or not 0x80 < size[0] < 0xFE:
            raise RuntimeError("expected a masked, short WebSocket frame")
        length = size[0] & 0x7F
        mask = reader.read(4)
        data = reader.read(length)
        if len(mask) != 4 or len(data) != length:
            raise RuntimeError("truncated WebSocket frame")
        sock.sendall(bytes([opcode, length]) + _mask(data, mask))


class _Handler(socketserver.StreamRequestHandler):
    timeout = TIMEOUT

    def handle(self):
        sock, reader = self.request, self.rfile
        request = reader.readline(64)
        if request == GET:
            _expect(reader, HEADERS)
            sock.sendall(RESPONSE)
        elif request == UPGRADE:
            _websocket(sock, reader)
        elif request == b"download\n":
            sock.settimeout(self.server.download_timeout)
            sock.sendall(payload())
        elif request == b"upload\n":
            body = reader.read(SIZE)
            if len(body) != SIZE:
                raise RuntimeError("short upload")
            _eof(reader)
            # The first receipt ends timing. Only the second proves byte equality.
            sock.sendall(b"received\n")
            if body != payload():
                raise RuntimeError("upload bytes differ")
            sock.sendall(b"verified\n")
        elif request == b"latency\n":
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            _expect(reader, b"ping")
            sock.sendall(b"po")
            sock.sendall(b"ng")
        elif request == b"partial\n":
            _expect(reader, b"upload prefix")
            sock.sendall(b"download prefix")
            # A killed process can leave its peer waiting for a transport timeout.
            sock.settimeout(60)
            try:
                reader.read(1)
            except ConnectionResetError:
                self.server.record_reset()
            else:
                raise RuntimeError("expected reset after partial upload")
        elif request == b"client-fin\n":
            _eof(reader)
            sock.sendall(b"after client EOF")
        elif request == b"target-fin\n":
            sock.sendall(b"before target EOF")
            sock.shutdown(socket.SHUT_WR)
            _expect(reader, b"after target EOF")
            _eof(reader)
        elif request == b"echo\n":
            while chunk := reader.read1(16384):
                sock.sendall(chunk)
        else:
            raise RuntimeError("unexpected fixture request")


class Target(socketserver.ThreadingTCPServer):
    """Count accepts before reading anything, including an empty or aborted request."""

    def __init__(self, ip="127.0.0.1", *, download_timeout=TIMEOUT):
        self.download_timeout = download_timeout
        address = ipaddress.ip_address(ip)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("expected a single fixture interface")
        self.address_family = (
            socket.AF_INET if address.version == 4 else socket.AF_INET6
        )
        self._lock = threading.Lock()
        self._accepts = 0
        self._resets = 0
        self._failed = False
        self._worker = threading.Thread(target=self.serve_forever, args=(0.05,))
        payload()
        super().__init__((ip, 0), _Handler)
        self.address = self.server_address[:2]

    def __enter__(self):
        self._worker.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.shutdown()
        self._worker.join()
        # server_close joins the handlers, including the one checking trailing bytes
        # after the client has already observed the target's write half closing.
        self.server_close()
        if exc_type is None and self._failed:
            raise RuntimeError("TCP target rejected an exchange")

    def get_request(self):
        request = super().get_request()
        with self._lock:
            self._accepts += 1
        return request

    @property
    def accepts(self):
        with self._lock:
            return self._accepts

    def record_reset(self):
        with self._lock:
            self._resets += 1

    @property
    def resets(self):
        with self._lock:
            return self._resets

    def handle_error(self, request, client_address):
        # socketserver's default handler logs the raw exception and client address.
        with self._lock:
            self._failed = True


@contextmanager
def _client(address):
    with (
        socket.create_connection(address, TIMEOUT) as sock,
        sock.makefile("rb") as reader,
    ):
        yield sock, reader


def http(address):
    with _client(address) as (sock, reader):
        sock.sendall(GET + HEADERS)
        _expect(reader, RESPONSE)
        _eof(reader)


def _exchange(address, request, response):
    sock = socket.create_connection(address, TIMEOUT)
    try:
        sock.sendall(request)
        with sock.makefile("rb") as reader:
            _expect(reader, response)
        return sock
    except BaseException:
        sock.close()
        raise


def echo(address):
    return _exchange(address, b"echo\nhello", b"hello")


def partial(address):
    sock = _exchange(address, b"partial\nupload prefix", b"download prefix")
    sock.settimeout(60)
    return sock


def latency(address):
    """Time a fresh connection through the last byte of a two-write reply."""
    start = time.perf_counter()
    with _client(address) as (sock, reader):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"latency\n")
        sock.sendall(b"ping")
        _expect(reader, b"pong")
        elapsed = time.perf_counter() - start
        _eof(reader)
    if elapsed >= TIMEOUT:
        raise TimeoutError("latency probe exceeded the deadline")
    return elapsed


def upload(address):
    """Time a fresh connection through acknowledgment of exactly 64 MiB and EOF."""
    body = payload()
    start = time.perf_counter()
    with _client(address) as (sock, reader):
        sock.sendall(b"upload\n")
        sock.sendall(body)
        sock.shutdown(socket.SHUT_WR)
        _expect(reader, b"received\n")
        elapsed = time.perf_counter() - start
        _expect(reader, b"verified\n")
        _eof(reader)
    if elapsed >= TIMEOUT:
        raise TimeoutError("upload exceeded the transfer deadline")
    return elapsed


def transfer(address, *, slow=False, deadline=TIMEOUT):
    """Return seconds through EOF for exactly 64 MiB, excluding generation and comparison."""
    expected = payload()
    received = bytearray(SIZE)
    remaining = memoryview(received)
    start = time.perf_counter()
    with socket.create_connection(address, deadline) as sock:
        sock.sendall(b"download\n")
        if slow:
            if sock.recv_into(remaining, 1) != 1:
                raise RuntimeError("download did not start")
            remaining = remaining[1:]
            # Leave the download unread while two other streams exchange fresh bytes.
            time.sleep(0.15)
            with echo(address) as live, live.makefile("rb") as reader:
                http(address)
                live.sendall(b"still connected")
                _expect(reader, b"still connected")
        while remaining:
            if time.perf_counter() - start >= deadline:
                raise TimeoutError("download exceeded the transfer deadline")
            count = sock.recv_into(remaining)
            if not count:
                raise RuntimeError("short download")
            remaining = remaining[count:]
        if sock.recv(1):
            raise RuntimeError("excess download bytes")
        elapsed = time.perf_counter() - start
    if elapsed >= deadline:
        raise TimeoutError("download exceeded the transfer deadline")
    if received != expected:
        raise RuntimeError("download bytes differ")
    return elapsed


def exercise(address, *, download_timeout=TIMEOUT):
    """Return the expected number of TCP accepts for a complete live run."""
    http(address)
    with _client(address) as (sock, reader):
        key = base64.b64encode(os.urandom(16))
        sock.sendall(UPGRADE + WS_HEADERS + key + b"\r\n\r\n")
        _expect(reader, _upgrade(key))
        for opcode, data in [(0x82, os.urandom(32)), (0x88, b"\x03\xe8")]:
            mask = os.urandom(4)
            sock.sendall(bytes([opcode, 0x80 | len(data)]) + mask + _mask(data, mask))
            _expect(reader, bytes([opcode, len(data)]) + data)
        _eof(reader)
    with _client(address) as (sock, reader):
        sock.sendall(b"client-fin\n")
        sock.shutdown(socket.SHUT_WR)
        _expect(reader, b"after client EOF")
        _eof(reader)
    with _client(address) as (sock, reader):
        sock.sendall(b"target-fin\n")
        _expect(reader, b"before target EOF")
        _eof(reader)
        sock.sendall(b"after target EOF")
        sock.shutdown(socket.SHUT_WR)
    transfer(address, slow=True, deadline=download_timeout)
    return 7
