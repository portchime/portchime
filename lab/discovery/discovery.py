"""Synthetic, single-owner discovery. No transport, trust, or storage API."""

import math
import os
import secrets
import subprocess
from collections import deque
from dataclasses import dataclass

from records import (
    BROWSE,
    MAX_BYTES,
    MDNS_PORT,
    Link,
    Record,
    Route,
    announcement,
    local,
    parse_announcement,
    require,
)

MAX_INPUTS = 128
MAX_MATCHES = 8
ROUTE_SECONDS = 15
LIFETIME = 300
DIGITS = "Check the digits on the other screen."
NETWORK = "Check the code and network"
CLOCKS = "Check the code and both clocks"
MANUAL = "Enter address"


def check_digit(body):
    values = [int(d) * (1 if i % 2 else 2) for i, d in enumerate(body)]
    return str(-sum(v - 9 if v > 9 else v for v in values) % 10)


def validate(entry):
    if len(entry) > 64:
        raise ValueError(DIGITS)
    digits = entry.replace(" ", "")
    if (
        len(digits) != 10
        or not digits.isascii()
        or not digits.isdigit()
        or check_digit(digits[:9]) != digits[-1]
    ):
        raise ValueError(DIGITS)
    prefix = digits[:3].encode()
    if not local(prefix):
        raise ValueError(NETWORK)
    return prefix


def temporary_key():
    # Discard the private half. No peer can authenticate or open a session here.
    def openssl(*args, data=b""):
        return subprocess.run(
            ["openssl", *args],
            input=data,
            capture_output=True,
            check=True,
            timeout=3,
            env={"PATH": os.environ["PATH"], "OPENSSL_CONF": os.devnull},
        ).stdout

    der = openssl(
        "pkey", "-pubout", "-outform", "DER", data=openssl("genpkey", "-algorithm", "ED25519")
    )
    require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100"))
    return der[12:]


def opaque():
    return (
        secrets.token_bytes(16)
        .hex()
        .translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
        .encode()
    )


@dataclass(frozen=True)
class Time:
    wall: float
    elapsed: float

    def checked(self):
        require(math.isfinite(self.wall) and math.isfinite(self.elapsed))
        require(self.wall > 0 and self.elapsed >= 0)
        return self


class Window:
    def __init__(self, now, seconds):
        self.last = now.checked()
        self.wall = now.wall + seconds
        self.elapsed = now.elapsed + seconds

    def shorten(self, expiry, now):
        self.wall = min(self.wall, expiry)
        self.elapsed = min(self.elapsed, now.elapsed + expiry - now.wall)

    def live(self, now):
        if now is None or not (
            self.last.elapsed <= now.elapsed < self.elapsed
            and self.last.wall <= now.wall < self.wall
        ):
            self.elapsed = -1
            return False
        self.last = now
        return True


class Replies:
    """Shared across reissues on this link. The source table has at most eight entries."""

    def __init__(self):
        self.sent = []
        # Independent queues keep multicast noise out of the manual lookup budget.
        self.browse = deque()
        self.manual = deque()

    def admit(self, now, manual):
        times = self.manual if manual else self.browse
        while times and times[0] <= now - 1:
            times.popleft()
        if len(times) >= MAX_INPUTS:
            return False
        times.append(now)
        return True

    def allow(self, now, source):
        self.sent = [(t, ip) for t, ip in self.sent if t > now - 1]
        if len(self.sent) >= 8 or sum(ip == source for _, ip in self.sent) >= 2:
            return False
        self.sent.append((now, source))
        return True


@dataclass(frozen=True)
class Packet:
    interface: str
    source: Route
    payload: bytes


def incoming(link, packet):
    require(packet.interface == link.name and 0 < len(packet.payload) <= MAX_BYTES)
    link.check(packet.source)


def advertised(link, packet):
    incoming(link, packet)
    require(packet.source.port == MDNS_PORT)
    record, goodbye = parse_announcement(packet.payload)
    require(record.route.ip == packet.source.ip)
    return record, goodbye


class Inviter:
    def __init__(self, link: Link, pairing_port, multicast, *, limiter: Replies):
        self.link = link
        self.route = Route(link.ip, pairing_port)
        self.multicast = multicast
        self.limiter = limiter
        self.record = self.code = None
        self.stopped = False

    def show(self, clock, occupied=()):
        require(not self.stopped and self.record is None)
        available = {f"{i:03}".encode() for i in range(100)}
        for index, number in enumerate(occupied):
            require(index < MAX_INPUTS and local(number))
            available.discard(number)
        if not available:
            raise ValueError(MANUAL)
        prefix = secrets.choice(sorted(available))
        body = prefix.decode() + "".join(str(secrets.randbelow(10)) for _ in range(6))
        key = temporary_key()
        self.names = (opaque(), opaque())
        self.contribution = secrets.token_bytes(32)
        now = clock().checked()
        self.record = Record(
            prefix, secrets.token_bytes(16), int(now.wall) + LIFETIME, key, self.route
        )
        self.window = Window(now, LIFETIME)
        self.window.shorten(self.record.expiry, now)
        self.code = body + check_digit(body)

    def withdraw(self, reason):
        require(reason in ("cancel", "expired", "claim", "reissue", "shutdown", "conflict"))
        if reason == "shutdown":
            self.stopped = True
        record = self.record
        self.record = self.code = self.contribution = None
        if record and self.multicast:
            return announcement(record, *self.names, goodbye=True)
        return None

    def live(self, now):
        return self.record is not None and self.window.live(now)

    def tick(self, now):
        if not self.live(now):
            return self.withdraw("expired")
        return None

    def announce(self, now):
        if self.multicast and self.live(now):
            return announcement(self.record, *self.names)
        return None

    def reply(self, packet, now, *, manual=False):
        if not self.live(now) or not self.limiter.admit(now.elapsed, manual):
            return None
        try:
            incoming(self.link, packet)
        except ValueError:
            return None
        if not manual:
            if not self.multicast or packet.source.port != MDNS_PORT or packet.payload != BROWSE:
                return None
        elif packet.payload != b"\x02" + self.record.prefix:
            return None
        if self.limiter.allow(now.elapsed, packet.source.ip):
            return self.record.encode() if manual else self.announce(now)
        return None

    def conflict(self, packet, now):
        if not self.live(now) or not self.multicast or not self.limiter.admit(now.elapsed, False):
            return None
        try:
            record, goodbye = advertised(self.link, packet)
        except ValueError:
            return None
        if (
            not goodbye
            and record.prefix == self.record.prefix
            and record.encode()[:60] != self.record.encode()[:60]
        ):
            return self.withdraw("conflict")
        return None

    def claim(self, hint, now):
        # This only models consumption of the live listing, even if the goodbye is lost.
        if not self.live(now) or hint != self.record:
            return False, None
        return True, self.withdraw("claim")


class Finder:
    def __init__(self, link):
        self.link = link
        self.pending = None

    def start(self, entry, now, manual=None):
        prefix = validate(entry)
        destination = self.link.manual(*manual) if manual is not None else None
        return self._start(prefix, now, destination)

    def scan(self, now):
        return self._start(None, now, None)

    def _start(self, prefix, now, destination):
        require(self.pending is None)
        self.pending = Search(self.link, prefix, now, destination)
        return b"\x02" + prefix if destination else BROWSE

    def cancel(self):
        if self.pending is not None:
            self.pending.failure = NETWORK
            self.pending.matches.clear()
            self.pending = None

    def finish(self, now):
        require(self.pending is not None)
        try:
            return self.pending.finish(now)
        finally:
            self.cancel()


class Search:
    def __init__(self, link, prefix, now, destination):
        self.link = link
        self.prefix = prefix
        self.destination = destination
        self.window = Window(now, ROUTE_SECONDS)
        self.timeout = NETWORK
        self.count = 0
        self.matches = []
        self.occupied = set()
        self.failure = None

    def receive(self, packet, now):
        if self.failure:
            return
        if not self.window.live(now):
            self.failure = self.timeout
            return
        if self.count == MAX_INPUTS:
            self.failure = MANUAL
            return
        self.count += 1
        try:
            if self.destination:
                if packet.interface != self.link.name or packet.source != self.destination:
                    return
                incoming(self.link, packet)
                record = Record.decode(packet.payload)
                require(record.route.ip == self.destination.ip)
                require(record.prefix == self.prefix and not self.matches)
                goodbye = False
            else:
                record, goodbye = advertised(self.link, packet)
        except ValueError:
            if self.destination:
                self.failure = NETWORK
            return
        if self.prefix is None:
            # Another inviter's clock cannot prove this prefix is free.
            if not goodbye:
                self.occupied.add(record.prefix)
            return
        if record.prefix != self.prefix:
            return
        if goodbye:
            self.failure = NETWORK
        elif not 0 < record.expiry - int(now.wall) <= LIFETIME:
            self.failure = CLOCKS
        elif record in self.matches:
            return
        elif len(self.matches) == MAX_MATCHES:
            self.failure = MANUAL
        else:
            if record.expiry <= self.window.wall:
                self.timeout = CLOCKS
            self.window.shorten(record.expiry, now)
            self.matches.append(record)

    def finish(self, now):
        if self.failure:
            raise ValueError(self.failure)
        if not self.window.live(now):
            raise ValueError(self.timeout)
        if self.prefix is None:
            return self.occupied
        if not self.matches:
            raise ValueError(NETWORK)
        first = self.matches[0].encode()[:60]
        if any(record.encode()[:60] != first for record in self.matches):
            raise ValueError(MANUAL)
        return tuple(self.matches)
