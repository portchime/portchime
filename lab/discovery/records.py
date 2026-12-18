"""One synthetic DNS-SD dialect and its identical numeric UDP record."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_interface
from struct import pack, unpack_from

MAX_BYTES = 512
SERVICE = b"\x08_pc-pair\x04_udp\x05local\x00"
BROWSE = pack("!6H", 0, 0, 1, 0, 0, 0) + SERVICE + pack("!HH", 12, 1)
MDNS_PORT = 5353
Address = IPv4Address | IPv6Address


def require(condition):
    if not condition:
        raise ValueError("Invalid discovery data")


def local(prefix):
    return len(prefix) == 3 and prefix.isdigit() and prefix.startswith(b"0")


@dataclass(frozen=True)
class Route:
    ip: Address
    port: int

    def __post_init__(self):
        require(type(self.port) is int and 1 <= self.port <= 65535)
        ip = self.ip
        require(not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved))
        if ip.version == 6:
            require(ip.scope_id is None and ip.ipv4_mapped is None and not ip.is_link_local)
        else:
            require(ip.packed[0] != 0)


@dataclass(frozen=True)
class Link:
    name: str
    source: str
    other_local: tuple[Address, ...] = ()

    def __post_init__(self):
        require(self.name and "/" in self.source)
        interface = ip_interface(self.source)
        require(getattr(interface, "scope_id", None) is None)
        self.check(Route(interface.ip, 1), remote=False)

    @property
    def ip(self):
        return ip_interface(self.source).ip

    def check(self, route, *, remote=True):
        network = ip_interface(self.source).network
        ip = route.ip
        require(ip in network)
        if ip.version == 4:
            require(ip not in (network.network_address, network.broadcast_address))
            require(ip.is_link_local == self.ip.is_link_local)
        if remote:
            require(ip != self.ip and ip not in self.other_local)
        else:
            require(ip == self.ip)
        return route

    def manual(self, address, port):
        require(isinstance(address, str) and 0 < len(address) <= 45)
        return self.check(Route(ip_address(address), port))


@dataclass(frozen=True)
class Record:
    prefix: bytes
    invitation: bytes
    expiry: int
    public_key: bytes
    route: Route

    def __post_init__(self):
        require(local(self.prefix))
        require(len(self.invitation) == 16 and len(self.public_key) == 32)
        require(0 < self.expiry < 2**64)

    def encode(self):
        return (
            b"\x02"
            + self.prefix
            + self.invitation
            + pack("!Q", self.expiry)
            + self.public_key
            + bytes([self.route.ip.version])
            + self.route.ip.packed
            + pack("!H", self.route.port)
        )

    @classmethod
    def decode(cls, data):
        require(len(data) in (67, 79) and data[0] == 2)
        require(data[60] == (4 if len(data) == 67 else 6))
        route = Route(ip_address(data[61:-2]), unpack_from("!H", data, -2)[0])
        return cls(data[1:4], data[4:20], unpack_from("!Q", data, 20)[0], data[28:60], route)


def announcement(record, instance, target, *, goodbye=False):
    require(re.fullmatch(b"[a-p]{32}", instance) and re.fullmatch(b"[a-p]{32}", target))
    require(instance != target)
    name = b"\x20" + instance + SERVICE
    host = b"\x20" + target + b"\x05local\x00"

    def rr(owner, kind, value):
        rr_class = 1 if kind == 12 else 0x8001
        return owner + pack("!HHIH", kind, rr_class, int(not goodbye), len(value)) + value

    ip = record.route.ip
    return (
        pack("!6H", 0, 0x8400, 0, 1, 0, 3)
        + rr(SERVICE, 12, name)
        + rr(name, 33, pack("!HHH", 0, 0, record.route.port) + host)
        + rr(name, 16, b"\x3fpc=" + record.encode()[:60])
        + rr(host, 1 if ip.version == 4 else 28, ip.packed)
    )


def parse_announcement(data):
    # Fixed owner lengths and order keep the fixture independent of the system
    # responder. Canonical equality also checks aliases, TTLs, and trailing bytes.
    require(0 < len(data) <= MAX_BYTES)
    offset = 12

    def field(owner_size):
        nonlocal offset
        offset += owner_size
        require(offset + 10 <= len(data))
        ttl, size = unpack_from("!IH", data, offset + 4)
        offset += 10
        offset += size
        require(offset <= len(data))
        return ttl, data[offset - size : offset]

    ttl, name = field(len(SERVICE))
    _, srv = field(33 + len(SERVICE))
    _, txt = field(33 + len(SERVICE))
    _, packed_ip = field(40)
    require(ttl in (0, 1) and len(srv) == 46 and len(txt) == 64)
    family = ip_address(packed_ip).version
    record = Record.decode(txt[4:] + bytes([family]) + packed_ip + srv[4:6])
    require(data == announcement(record, name[1:33], srv[7:39], goodbye=ttl == 0))
    return record, ttl == 0
