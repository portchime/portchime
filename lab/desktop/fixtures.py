"""Loopback targets driven synchronously so private terminals never fork from a worker thread."""

import base64
import secrets
import select
import socket
from contextlib import contextmanager
from dataclasses import dataclass

from lab.forward.fixture import UPGRADE, WS_HEADERS, _mask, _upgrade

LOCAL = ("127.0.0.1", 0)
TIMEOUT = 5


def marker(label):
    return f"{label}-{secrets.token_hex(6)}".encode("ascii")


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("Incomplete fixture message")
        data.extend(chunk)
    return bytes(data)


def expect(sock, data):
    if read(sock, len(data)) != data:
        raise RuntimeError("Unexpected fixture bytes")


def expect_closed(sock):
    try:
        if sock.recv(1):
            raise RuntimeError("Unexpected data after revocation")
    except ConnectionResetError:
        pass


def frame(payload):
    if not 0 < len(payload) < 126:
        raise ValueError("Expected a short WebSocket payload")
    mask = secrets.token_bytes(4)
    return bytes([0x82, 0x80 | len(payload)]) + mask + _mask(payload, mask)


class Target:
    """Keep one listener through every policy change, including host restart."""

    def __init__(self):
        self.listener = socket.create_server(LOCAL)
        self.listener.settimeout(TIMEOUT)
        self.address = self.listener.getsockname()
        self.accepts = 0
        self.receipts = []

    def close(self):
        self.listener.close()

    def accept(self):
        sock, _ = self.listener.accept()
        self.accepts += 1
        sock.settimeout(TIMEOUT)
        return sock

    def check_accepts(self, expected, wait=0.1):
        # Even an empty connection that closed before the check is queued for accept.
        queued = select.select([self.listener], [], [], wait)[0]
        if queued:
            self.accept().close()
        if queued or self.accepts != expected:
            raise RuntimeError(
                f"Expected {expected} target accepts, saw {self.accepts}"
            )

    @contextmanager
    def connect(self, forward=None):
        with (
            socket.create_connection(forward or self.address, TIMEOUT) as client,
            self.accept() as peer,
        ):
            yield Connection(client, peer, self.accepts, self.receipts)


@dataclass
class Connection:
    client: socket.socket
    peer: socket.socket
    number: int
    receipts: list

    def record(self, received, expected):
        if received != expected:
            raise RuntimeError("Unexpected marker at the target")
        self.receipts.append((self.number, received))

    def check_live(self):
        # After a complete round trip, neither side should have data or EOF queued.
        if select.select([self.client, self.peer], [], [], 0)[0]:
            raise RuntimeError("Unexpected data or closure before revocation")

    def upgrade(self):
        key = base64.b64encode(secrets.token_bytes(16))
        request = UPGRADE + WS_HEADERS + key + b"\r\n\r\n"
        self.client.sendall(request)
        expect(self.peer, request)
        self.peer.sendall(_upgrade(key))
        expect(self.client, _upgrade(key))

    def echo(self, payload):
        self.client.sendall(frame(payload))
        expect(self.peer, bytes([0x82, 0x80 | len(payload)]))
        mask = read(self.peer, 4)
        received = _mask(read(self.peer, len(payload)), mask)
        self.record(received, payload)
        header = bytes([0x82, len(received)])
        self.peer.sendall(header + received)
        expect(self.client, header + payload)

    def http(self, payload, expected_id):
        headers = b" HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n"
        self.client.sendall(b"GET /" + payload + headers)
        expect(self.peer, b"GET /")
        received = read(self.peer, len(payload))
        expect(self.peer, headers)
        self.record(received, payload)
        response = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(received)}\r\n"
            f"X-Connection-ID: {self.number}\r\n\r\n"
        ).encode("ascii")
        self.peer.sendall(response + received)
        expect(self.client, response + payload)
        if self.number != expected_id:
            raise RuntimeError("HTTP used a replacement target connection")

    def check_revoked(self, payload):
        # Readiness must precede the probe. Otherwise the probe itself could
        # cause a late close and conceal an early acknowledgment.
        ready = select.select([self.peer], [], [], 0)[0]
        try:
            self.client.sendall(frame(payload))
            outcome = "local write completed"
        except (BrokenPipeError, ConnectionResetError):
            outcome = "local socket already closed"
        # The previous echo drained exactly one frame. Even one more byte fails.
        expect_closed(self.peer)
        expect_closed(self.client)
        if not ready:
            raise RuntimeError("Revoke acknowledged before target closure")
        return outcome
