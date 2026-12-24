"""Independent allowlist for the disposable Linux links. Never report packet bodies."""

import os
from collections import Counter
from ipaddress import ip_address
from struct import pack, unpack_from


def check(ok, stage):
    if not ok:
        raise RuntimeError(stage)


def public_bytes(record):
    return (
        pack(
            "!B3s16sQ32sB",
            2,
            record.prefix,
            record.invitation,
            record.expiry,
            record.public_key,
            record.route.ip.version,
        )
        + record.route.ip.packed
        + record.route.port.to_bytes(2)
    )


SERVICE = bytes.fromhex("085f70632d70616972045f756470056c6f63616c00")
QUESTION = bytes.fromhex("000000000001000000000000") + SERVICE + bytes.fromhex("000c0001")


def listing(record, names, *, goodbye=False):
    instance, machine = names
    for label in names:
        check(len(label) == 32 and all(97 <= c <= 112 for c in label), "opaque label")
    check(instance != machine, "independent labels")
    owner = b" " + instance + SERVICE
    target = b" " + machine + b"\x05local\x00"
    ttl = int(not goodbye).to_bytes(4)
    route = record.route
    kind = b"\x00\x01" if route.ip.version == 4 else b"\x00\x1c"
    return (
        bytes.fromhex("000084000000000100000003")
        + SERVICE
        + bytes.fromhex("000c0001")
        + ttl
        + b"\x006"
        + owner
        + owner
        + bytes.fromhex("00218001")
        + ttl
        + b"\x00."
        + bytes(4)
        + route.port.to_bytes(2)
        + target
        + owner
        + bytes.fromhex("00108001")
        + ttl
        + b"\x00@?pc="
        + public_bytes(record)[:60]
        + target
        + kind
        + b"\x80\x01"
        + ttl
        + len(route.ip.packed).to_bytes(2)
        + route.ip.packed
    )


class Attempts:
    """Count Python socket attempts even when the kernel would reject the call."""

    def __init__(self):
        self.allowed = None
        self.total = self.rejected = self.writes = 0

    def audit(self, event, args):
        if event in (
            "os.mkdir",
            "os.symlink",
            "os.link",
            "os.rename",
            "os.remove",
            "os.truncate",
            "os.rmdir",
            "sqlite3.connect",
        ):
            self.writes += 1
            raise RuntimeError("unexpected storage operation")
        if event == "open":
            path, _, flags = args
            # OpenSSL receives synthetic input over an anonymous pipe.
            if (
                not isinstance(path, int)
                and path != os.devnull
                and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC)
            ):
                self.writes += 1
                raise RuntimeError("named file write")
        if event in ("socket.sendto", "socket.sendmsg", "socket.connect") or event.startswith(
            "socket.get"
        ):
            self.total += 1
            if event != "socket.sendto" or self.allowed != args:
                self.rejected += 1
                raise RuntimeError("unplanned network attempt")
            self.allowed = None


def datagram(frame, *, selected=True):
    # Both test interfaces are Ethernet. Exclude only link maintenance from UDP evidence.
    kind = int.from_bytes(frame[12:14])
    data = frame[14:]
    if kind == 0x0806:
        check(selected, "ARP on unselected link")
        return None
    if kind == 0x0800:
        if data[9] == 2:
            return None
        check(
            data[0] == 0x45 and data[9] == 17 and not int.from_bytes(data[6:8]) & 0x3FFF,
            "unexpected IPv4 traffic",
        )
        src, dst, hops, udp = data[12:16], data[16:20], data[8], data[20:]
        check(int.from_bytes(data[2:4]) == len(data), "IPv4 length")
    else:
        check(kind == 0x86DD, "unexpected Ethernet frame")
        if data[6] == 58 and data[40] in (135, 136):
            check(selected, "neighbor resolution on unselected link")
            return None
        if (data[6] == 58 and data[40] in (133, 143)) or (
            data[6] == 0 and data[40] == 58 and data[48] in (131, 132, 143)
        ):
            return None
        check(
            data[6] == 17 and int.from_bytes(data[4:6]) == len(data) - 40, "unexpected IPv6 traffic"
        )
        src, dst, hops, udp = data[8:24], data[24:40], data[7], data[40:]
    sport, dport, length = unpack_from("!HHH", udp)
    check(length == len(udp) and 8 < length <= 520, "UDP length")
    return (ip_address(src), sport, ip_address(dst), dport, hops, udp[8:])


class Trace:
    def __init__(self, interface, capture):
        self.interface = interface
        self.capture = capture
        self.expected = Counter()
        self.control = self.other_control = 0

    def verify(self):
        actual = Counter()
        for _ in range(256):
            try:
                frame, (device, _, direction, *_) = self.capture.recvfrom(2048)
            except BlockingIOError:
                break
            selected = device == self.interface
            packet = datagram(frame, selected=selected)
            if packet is None:
                if selected:
                    self.control += 1
                else:
                    self.other_control += 1
            else:
                check(selected, "traffic on unselected interface")
                actual[direction == 4, packet] += 1
        else:
            raise RuntimeError("capture overflow")
        # Linux SOL_PACKET / PACKET_STATISTICS reports drops since the last read.
        _, drops = unpack_from("=II", self.capture.getsockopt(263, 6, 8))
        check(drops == 0 and actual == self.expected, "missing, extra, or changed packet")
        check(self.other_control == 0, "control on unselected link")
        return actual.total()
