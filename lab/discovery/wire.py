"""Linux only. Create both ends of each virtual link in fresh, unnamed namespaces."""

import os
import select
import signal
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from ipaddress import ip_address
from pathlib import Path
from struct import pack

sys.path.insert(0, str(Path(__file__).resolve().parent))
from discovery import Finder, Inviter, Packet, Replies, Time
from evidence import QUESTION, Attempts, Trace, check, listing, public_bytes
from records import Link, Route

PAIR_PORT = 40701
LOOKUP_PORT = 40702
CLIENT_PORT = 40703
GROUP = {4: ip_address("224.0.0.251"), 6: ip_address("ff02::fb")}
ATTEMPTS = Attempts()


def clock():
    return Time(time.time(), time.clock_gettime(time.CLOCK_BOOTTIME))


def ip(*args):
    subprocess.run(["ip", *args], check=True, timeout=2, capture_output=True)


def devices():
    return {name for _, name in socket.if_nameindex()}


@contextmanager
def isolated(mode):
    # Never configure the caller's namespace. A nested unshare is mandatory even
    # under the outer guest wrapper. The holder exits on pipe EOF or parent exit.
    with ExitStack() as stack:
        home = stack.enter_context(open("/proc/self/ns/net", "rb", buffering=0))
        os.unshare(os.CLONE_NEWNET)
        stack.callback(os.setns, home.fileno(), os.CLONE_NEWNET)
        check(devices() == {"lo"}, "initial namespace")
        holder = stack.enter_context(
            subprocess.Popen(
                [
                    "/usr/bin/unshare",
                    "--net",
                    "--",
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    "import sys\nprint('ready', flush=True)\nsys.stdin.read(1)",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        )
        stack.callback(holder.stdin.close)
        check(holder.stdout.readline() == b"ready\n", "peer namespace")
        peer = stack.enter_context(open(f"/proc/{holder.pid}/ns/net", "rb", buffering=0))
        check(
            os.fstat(peer.fileno()).st_ino != os.stat("/proc/self/ns/net").st_ino, "separate peers"
        )
        for base in ("pair", "idle"):
            ip(
                "link",
                "add",
                base + "1",
                "type",
                "veth",
                "peer",
                "name",
                base + "2",
                "netns",
                str(holder.pid),
            )
        peers = []
        for i in (1, 2):
            if i == 2:
                os.setns(peer.fileno(), os.CLONE_NEWNET)
            selected, unused = f"pair{i}", f"idle{i}"
            check(devices() == {"lo", selected, unused}, "unexpected interface")
            for device in (selected, unused):
                ip("link", "set", device, "addrgenmode", "none")
                ip("link", "set", device, "up")
            ip("address", "add", f"198.51.100.{i}/30", "dev", unused)
            ip("address", "add", f"192.0.2.{i}/30", "dev", selected)
            ip("-6", "address", "add", f"fd00:6::{i}/64", "dev", selected, "nodad")
            peer_socket = Peer(stack, selected, i)
            peers.append(peer_socket)
            if (mode == "inviter" and i == 2) or (mode == "joiner" and i == 1):
                continue
            for family in (4, 6):
                if mode != "manual":
                    peer_socket.listen(family, True)
                if mode in ("manual", "both"):
                    peer_socket.listen(family, False)
        yield peers


class Peer:
    def __init__(self, stack, name, index):
        self.name = name
        self.index = index
        self.stack = stack
        self.limiter = Replies()
        self.sockets = {}
        self.interface = socket.if_nametoindex(name)
        self.links = {4: Link(name, f"192.0.2.{index}/30"), 6: Link(name, f"fd00:6::{index}/64")}
        capture = stack.enter_context(
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        )
        capture.setblocking(False)
        self.trace = Trace(name, capture)

    def listen(self, family, multicast):
        link = self.links[family]
        port = 5353 if multicast else (LOOKUP_PORT if self.index == 1 else CLIENT_PORT)
        af = socket.AF_INET if family == 4 else socket.AF_INET6
        sock = self.stack.enter_context(socket.socket(af, socket.SOCK_DGRAM))
        self.sockets[family, multicast] = sock
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.name.encode() + b"\0")
        sock.settimeout(1)
        if family == 4:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
            if multicast:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, link.ip.packed)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
                sock.setsockopt(
                    socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, GROUP[4].packed + link.ip.packed
                )
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 1)
            if multicast:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, self.interface)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
                sock.setsockopt(
                    socket.IPPROTO_IPV6,
                    socket.IPV6_JOIN_GROUP,
                    GROUP[6].packed + pack("=I", self.interface),
                )
        wildcard = "0.0.0.0" if family == 4 else "::"
        sock.bind((wildcard if multicast else str(link.ip), port))

    def transmit(self, other, family, multicast, payload, expected):
        sock = self.sockets[family, multicast]
        destination = GROUP[family] if multicast else other.links[family].ip
        port = 5353 if multicast else (CLIENT_PORT if self.index == 1 else LOOKUP_PORT)
        address = (str(destination), port)
        if family == 6 and multicast:
            address += (0, self.interface)
        check(payload == expected and 0 < len(payload) <= 512, "public fields")
        packet = (
            self.links[family].ip,
            sock.getsockname()[1],
            destination,
            port,
            255 if multicast else 1,
            expected,
        )
        self.trace.expected[True, packet] += 1
        other.trace.expected[False, packet] += 1
        ATTEMPTS.allowed = (sock, address)
        check(
            sock.sendto(payload, address) == len(payload) and ATTEMPTS.allowed is None,
            "audited send",
        )

    def read(self, family, multicast, expected):
        data, source = self.sockets[family, multicast].recvfrom(513)
        check(data == expected and (len(source) == 2 or source[3] == 0), "received datagram")
        return Packet(self.name, Route(ip_address(source[0]), source[1]), data)


def exercise(host, guest, family, mode):
    multicast = mode != "manual"
    owner = Inviter(host.links[family], PAIR_PORT, multicast, limiter=host.limiter)
    finder = Finder(guest.links[family])
    if mode == "joiner":
        query = finder.start("000 000 0000", clock())
        guest.transmit(host, family, True, query, QUESTION)
        finder.cancel()
        return

    occupied = ()
    if multicast:
        scan = Finder(host.links[family])
        host.transmit(guest, family, True, scan.scan(clock()), QUESTION)
        if mode == "both":
            guest.read(family, True, QUESTION)
        sock = host.sockets[family, True]
        until = time.monotonic() + 0.1
        while select.select([sock], [], [], max(0, until - time.monotonic()))[0]:
            data, source = sock.recvfrom(513)
            scan.pending.receive(
                Packet(host.name, Route(ip_address(source[0]), source[1]), data), clock()
            )
            check(scan.pending.failure is None and time.monotonic() < until, "prefix scan")
        occupied = scan.finish(clock())
    owner.show(clock, occupied)
    record = owner.record
    canonical = public_bytes(record)
    if multicast:
        expected = listing(record, owner.names)
        host.transmit(guest, family, True, owner.announce(clock()), expected)
        if mode == "inviter":
            host.transmit(
                guest,
                family,
                True,
                owner.withdraw("shutdown"),
                listing(record, owner.names, goodbye=True),
            )
            return
        guest.read(family, True, expected)
    else:
        check(owner.announce(clock()) is None, "multicast disabled")

    for browse in (True, False) if multicast else (False,):
        address = None if browse else (str(host.links[family].ip), LOOKUP_PORT)
        query = finder.start(owner.code, clock(), address)
        request = QUESTION if browse else b"\x02" + record.prefix
        guest.transmit(host, family, browse, query, request)
        packet = host.read(family, browse, request)
        response = owner.reply(packet, clock(), manual=not browse)
        expected = listing(record, owner.names) if browse else canonical
        host.transmit(guest, family, browse, response, expected)
        finder.pending.receive(guest.read(family, browse, expected), clock())
        check(
            not select.select([guest.sockets[family, browse]], [], [], 0.1)[0],
            "additional candidate",
        )
        (hint,) = finder.finish(clock())
        check(
            hint.encode() == canonical and len(canonical) == (67 if family == 4 else 79),
            "record equality",
        )
    claimed, goodbye = owner.claim(hint, clock())
    check(claimed and owner.reply(packet, clock(), manual=True) is None, "withdrawal")
    if multicast:
        expected = listing(record, owner.names, goodbye=True)
        host.transmit(guest, family, True, goodbye, expected)
        guest.read(family, True, expected)
    else:
        check(goodbye is None, "manual silence")
    check(not owner.claim(hint, clock())[0], "stale claim")


def run(mode):
    before = ATTEMPTS.total
    with isolated(mode) as peers:
        host, guest = peers
        for family in (4, 6):
            exercise(host, guest, family, mode)
        time.sleep(0.15)
        copies = sum(peer.trace.verify() for peer in peers)
        attempts = ATTEMPTS.total - before
        check(
            ATTEMPTS.rejected == ATTEMPTS.writes == 0
            and copies == 2 * attempts
            and attempts == {"both": 14, "inviter": 6, "joiner": 2, "manual": 4}[mode],
            "attempt count",
        )
        print(
            f"{mode} IPv4+IPv6 sends={attempts} verified_udp_copies={copies} "
            f"link_control={sum(p.trace.control for p in peers)} "
            f"other_control={sum(p.trace.other_control for p in peers)} "
            "external_attempts=0 unexpected=0 drops=0 storage_attempts=0",
            flush=True,
        )


if __name__ == "__main__":
    if sys.platform != "linux" or sys.version_info < (3, 12) or not sys.flags.isolated:
        raise SystemExit("Requires isolated Linux CPython 3.12+ (-I -S -B)")
    signal.alarm(45)
    os.environ.clear()
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    sys.addaudithook(ATTEMPTS.audit)
    for scenario in ("both", "manual", "inviter", "joiner"):
        try:
            run(scenario)
        except Exception as error:  # noqa: BLE001 - Keep payloads out of failure reports.
            import traceback

            frames = traceback.extract_tb(error.__traceback__)
            lines = ",".join(f"{Path(f.filename).name}:{f.lineno}" for f in frames)
            stage = str(error) if type(error) is RuntimeError else type(error).__name__
            errno = getattr(error, "errno", None)
            raise SystemExit(f"FAIL {scenario} at {lines} ({stage}, errno={errno})") from None
