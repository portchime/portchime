"""Synthetic controls for observations which would invalidate a Linux run."""

import os
import unittest
from ipaddress import ip_address
from struct import pack
from unittest.mock import Mock, patch

import evidence
import wire
from discovery import Inviter, Packet, Replies
from records import Link, Route
from test_discovery import AT, GUEST, HOST, NAMES, PREFIXES, SAMPLE, answer


def frame(packet):
    src, sport, dst, dport, hops, payload = packet
    udp = pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    if src.version == 4:
        head = pack("!HBBHHHBBH", 0x800, 0x45, 0, 20 + len(udp), 0, 0, hops, 17, 0)
    else:
        head = pack("!HIHBB", 0x86DD, 6 << 28, len(udp), 17, hops)
    return bytes(12) + head + src.packed + dst.packed + udp


class Observer(unittest.TestCase):
    def test_exact_public_fields(self):
        self.assertEqual(evidence.public_bytes(SAMPLE), SAMPLE.encode())
        for goodbye in (False, True):
            expected = evidence.listing(SAMPLE, NAMES, goodbye=goodbye)
            self.assertEqual(expected, answer(goodbye=goodbye).payload)
        with self.assertRaises(RuntimeError):
            evidence.listing(SAMPLE, (NAMES[0], b"private-hostname" * 2))

    def test_public_values_come_from_independent_draws(self):
        owner = Inviter(HOST, 8001, True, limiter=Replies())
        contribution = bytes(range(160, 192))
        # All inputs are distinct. In particular, the expected labels and ID are
        # independent of the values selected by the code under test.
        draws = (bytes(16), bytes([255]) * 16, contribution, bytes(range(16)))
        with (
            patch("discovery.secrets.token_bytes", side_effect=draws),
            patch("discovery.secrets.randbelow", side_effect=[4, 8, 2, 7, 1, 5]),
            patch("discovery.temporary_key", return_value=bytes(range(32))),
        ):
            owner.show(lambda: AT, PREFIXES[1:])
        self.assertEqual(owner.names, NAMES)
        self.assertEqual(owner.record, SAMPLE)
        self.assertTrue(owner.code[3:9] == "482715" and owner.contribution == contribution)
        browse = Packet("pair", Route(GUEST.ip, 5353), evidence.QUESTION)
        manual = Packet("pair", Route(GUEST.ip, 7000), b"\x02000")
        listing = evidence.listing(SAMPLE, NAMES)
        for actual, expected in (
            (owner.announce(AT), listing),
            (owner.reply(browse, AT), listing),
            (owner.reply(manual, AT, manual=True), evidence.public_bytes(SAMPLE)),
            (owner.withdraw("cancel"), evidence.listing(SAMPLE, NAMES, goodbye=True)),
        ):
            self.assertTrue(actual == expected)
            self.assertTrue(b"482715" not in actual and contribution[:8] not in actual)

    def test_unselected_link_address_resolution_fails(self):
        def observe(data):
            capture = Mock()
            trace = evidence.Trace("pair1", capture)
            capture.recvfrom.side_effect = [(data, ("idle1", 0, 4)), BlockingIOError()]
            capture.getsockopt.return_value = pack("=II", 1, 0)
            trace.verify()
            return trace

        v6 = bytes(12) + pack("!HIHBB", 0x86DD, 6 << 28, 24, 58, 255) + bytes(32)
        for bad in (
            bytes(12) + b"\x08\x06" + bytes(28),
            v6 + bytes([135]) + bytes(23),
            v6 + bytes([136]) + bytes(23),
        ):
            with self.assertRaisesRegex(RuntimeError, "unselected link"):
                observe(bad)
        igmp = (
            bytes(12)
            + pack("!HBBHHHBBH", 0x800, 0x45, 0, 28, 0, 0, 1, 2, 0)
            + ip_address("198.51.100.1").packed
            + wire.GROUP[4].packed
            + bytes([0x16, 0, 0, 0])
            + wire.GROUP[4].packed
        )
        for report in (igmp, v6 + bytes([143]) + bytes(23)):
            with self.assertRaisesRegex(RuntimeError, "control on unselected link"):
                observe(report)

    def test_missing_extra_changed_wrong_link_and_dropped(self):
        packet = (ip_address("192.0.2.1"), 5353, wire.GROUP[4], 5353, 255, answer().payload)
        for case in ("valid", "link", "missing", "extra", "alias", "drop", "ttl", "destination"):
            capture = Mock()
            trace = evidence.Trace("pair1", capture)
            trace.expected[True, packet] += 1
            actual = packet
            if case == "alias":
                actual = (*packet[:-1], packet[-1] + b"synthetic.private.local")
            if case == "ttl":
                actual = (*packet[:-2], 1, packet[-1])
            if case == "destination":
                actual = (*packet[:2], ip_address("198.51.100.1"), *packet[3:])
            device = "idle1" if case == "link" else "pair1"
            count = {"extra": 2, "missing": 0}.get(case, 1)
            capture.recvfrom.side_effect = [(frame(actual), (device, 0, 4))] * count + [
                BlockingIOError()
            ]
            capture.getsockopt.return_value = pack("=II", count, int(case == "drop"))
            if case == "valid":
                trace.verify()
            else:
                with self.assertRaises(RuntimeError):
                    trace.verify()
        v6 = (ip_address("fd00:6::1"), 5353, wire.GROUP[6], 5353, 255, evidence.QUESTION)
        self.assertEqual(evidence.datagram(frame(v6)), v6)

    def test_no_profile_write(self):
        audit = evidence.Attempts()
        audit.audit("open", (42, "w", os.O_WRONLY))
        with self.assertRaises(RuntimeError):
            audit.audit("open", ("synthetic-profile", "w", os.O_CREAT | os.O_WRONLY))
        events = (
            "os.mkdir",
            "os.symlink",
            "os.link",
            "os.rename",
            "os.remove",
            "os.truncate",
            "os.rmdir",
            "sqlite3.connect",
        )
        for event in events:
            with self.assertRaises(RuntimeError):
                audit.audit(event, ("synthetic-profile",))
        self.assertEqual(audit.writes, 1 + len(events))

    def test_attempt_even_without_packet(self):
        audit = evidence.Attempts()
        approved = (object(), ("192.0.2.2", 40703))
        audit.allowed = approved
        audit.audit("socket.sendto", approved)
        for event in ("socket.sendto", "socket.sendmsg", "socket.connect", "socket.getaddrinfo"):
            with self.assertRaises(RuntimeError):
                audit.audit(event, (object(), ("198.51.100.1", 53)))
        self.assertEqual((audit.total, audit.rejected), (5, 4))


class SimulatedPeer:
    def __init__(self, index):
        self.limiter = wire.Replies()
        self.name = f"pair{index}"
        self.links = {
            4: Link(self.name, f"192.0.2.{index}/30"),
            6: Link(self.name, f"fd00:6::{index}/64"),
        }
        self.sockets = dict.fromkeys(
            [(family, mode) for family in (4, 6) for mode in (True, False)]
        )
        self.pending = []
        self.sent = 0

    def transmit(self, other, family, multicast, payload, expected):
        evidence.check(payload == expected, "synthetic send")
        sport = (
            5353 if multicast else (wire.LOOKUP_PORT if self.name == "pair1" else wire.CLIENT_PORT)
        )
        other.pending.append(Packet(other.name, Route(self.links[family].ip, sport), payload))
        self.sent += 1

    def read(self, family, multicast, expected):
        packet = self.pending.pop(0)
        evidence.check(packet.payload == expected, "synthetic receive")
        return packet


class SimulatedScenarios(unittest.TestCase):
    def test_both_families(self):
        with (
            patch("wire.select.select", return_value=([], [], [])),
            patch("wire.clock", return_value=wire.Time(1700000000, 3)),
        ):
            for scenario, count in (("both", 14), ("manual", 4), ("inviter", 6), ("joiner", 2)):
                h, g = SimulatedPeer(1), SimulatedPeer(2)
                for family in (4, 6):
                    wire.exercise(h, g, family, scenario)
                self.assertEqual(h.sent + g.sent, count)
                if scenario in ("both", "manual"):
                    self.assertEqual(h.pending + g.pending, [])
