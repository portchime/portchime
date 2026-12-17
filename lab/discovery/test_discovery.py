import json
import unittest
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import patch

from discovery import (
    CLOCKS,
    MANUAL,
    NETWORK,
    Finder,
    Inviter,
    Packet,
    Replies,
    Time,
    check_digit,
    validate,
)
from records import BROWSE, Link, Record, Route, announcement, parse_announcement

HOST = Link("pair", "192.0.2.1/24")
GUEST = Link("pair", "192.0.2.2/24", (ip_address("192.0.2.4"),))
AT = Time(1700000000, 4)
NAMES = (b"a" * 32, b"p" * 32)
LOOKUP = (str(HOST.ip), 7070)
PREFIXES = [f"{n:03}".encode() for n in range(100)]
SAMPLE = Record(b"000", bytes(range(16)), 1700000300, bytes(range(32)), Route(HOST.ip, 8001))
CODE = "000 000 0000"


def later(seconds):
    return Time(AT.wall + seconds, AT.elapsed + seconds)


def answer(record=SAMPLE, *, goodbye=False):
    return Packet(
        "pair", Route(record.route.ip, 5353), announcement(record, *NAMES, goodbye=goodbye)
    )


def manual(record=SAMPLE):
    return Packet("pair", Route(HOST.ip, LOOKUP[1]), record.encode())


def started(address=None, now=AT):
    finder = Finder(GUEST)
    finder.start(CODE, now, address)
    return finder


class Records(unittest.TestCase):
    def test_independent_layout_and_both_paths(self):
        self.assertEqual(
            BROWSE.hex(),
            "000000000001000000000000085f" + "70632d70616972045f756470056c6f63616c00000c0001",
        )
        for ip, route in (
            ("192.0.2.1", "04c00002011f41"),
            ("fd00::1", "06fd0000000000000000000000000000011f41"),
        ):
            record = replace(SAMPLE, route=Route(ip_address(ip), 8001))
            expected = bytes.fromhex(
                "02303030 000102030405060708090a0b0c0d0e0f 000000006553f22c "
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f " + route
            )
            self.assertEqual(record.encode(), expected)
            self.assertEqual(Record.decode(expected), record)
            dns = answer(record).payload
            self.assertIn(b"\x3fpc=" + expected[:60], dns)
            self.assertEqual(parse_announcement(dns), (record, False))
            self.assertEqual(
                parse_announcement(answer(record, goodbye=True).payload), (record, True)
            )

    def test_bad_wire_forms(self):
        raw = SAMPLE.encode()
        for value in (
            raw[:-1],
            raw + b"x",
            b"\x01" + raw[1:],
            raw[:60] + b"\x06" + raw[61:],
            raw[:-2] + b"\0\0",
            raw[:1] + b"100" + raw[4:],
            raw[:1] + b"0xx" + raw[4:],
        ):
            with self.assertRaises(ValueError):
                Record.decode(value)
        dns = answer().payload
        for i in range(len(dns)):
            with self.assertRaises(ValueError):
                parse_announcement(dns[:i])
        for value in (
            dns + b"\0",
            dns + dns[12:],
            dns.replace(b"pc=", b"xx="),
            dns.replace(NAMES[0], b"private-name".ljust(32), 1),
            dns.replace(NAMES[1], b"b" * 32, 1),
            dns.replace(b"local", b"alias", 1),
            dns.replace(b"\x3fpc=", b"\x3epc="),
            dns[:11] + b"\x04" + dns[12:],
            dns[:12] + b"\xc0\x0c" + dns[14:],
            dns + b"label" * 100,
        ):
            with self.assertRaises(ValueError):
                parse_announcement(value)

    def test_numeric_scope_and_source(self):
        for address in (
            "host.local",
            "192.0.2.1:1",
            "192.0.2.01",
            "192.0.2.0",
            "192.0.2.255",
            "192.0.2.2",
            "192.0.2.4",
            "198.51.100.1",
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "224.0.0.251",
            "fd00::1",
            "fe80::1",
            "::ffff:c000:201",
        ):
            with self.assertRaises(ValueError):
                started((address, 1))
        for port in (0, -1, 65536, "53", True):
            with self.assertRaises(ValueError):
                started((LOOKUP[0], port))
        v6 = Link("pair", "fd00::2/64")
        for address in ("fd00::1%pair", "fd01::1", "fe80::1%1", "::1", "::", "ff02::fb", "fd00::2"):
            with self.assertRaises(ValueError):
                v6.manual(address, 1)
        self.assertEqual(v6.manual("fd00::1", 1).port, 1)
        for source in ("fe80::2/64", "fd00::2%pair/64", "192.0.2.255/24"):
            with self.assertRaises(ValueError):
                Link("pair", source)
        ll = Link("chosen", "169.254.1.1/16")
        self.assertEqual(ll.manual("169.254.1.2", 1).ip.version, 4)
        with self.assertRaises(ValueError):
            Link("wrong", "169.253.1.1/8").manual("169.254.1.2", 1)


class Lookups(unittest.TestCase):
    def test_input_before_lookup(self):
        f = Finder(GUEST)
        for value in (
            "",
            CODE[:-1],
            "0000000001",
            CODE + "\n",
            CODE + "\t",
            "０" * 10,
            " " * 100 + CODE,
            "1234567897",
            "1000000008",
            "9999999999",
        ):
            with self.assertRaises(ValueError):
                f.start(value, AT, LOOKUP)
            self.assertIsNone(f.pending)
        self.assertEqual(validate("074 538 0261"), b"074")
        for body in ("000000000", "000000001", "000983127"):
            self.assertEqual(f.start(body + check_digit(body), AT, LOOKUP), b"\x02000")
            with self.assertRaises(ValueError):
                f.start(CODE, AT)
            f.cancel()
            with self.assertRaises(ValueError):
                f.finish(AT)
        self.assertEqual(f.start(CODE, AT), BROWSE)

    def test_wrong_link_source_redirect_and_manual_framing(self):
        for address, packet in ((LOOKUP, manual()), (None, answer())):
            for bad in (
                replace(packet, interface="other"),
                replace(packet, source=Route(HOST.ip, 1234)),
                replace(packet, source=Route(ip_address("192.0.2.3"), packet.source.port)),
                replace(packet, source=Route(GUEST.ip, packet.source.port)),
                replace(packet, payload=packet.payload + b"x"),
            ):
                f = started(address)
                f.pending.receive(bad, AT)
                with self.assertRaises(ValueError):
                    f.finish(AT)
            f = started(address)
            f.pending.receive(packet, AT)
            self.assertEqual(f.finish(AT), (SAMPLE,))
        for bad in (
            replace(SAMPLE, route=Route(ip_address("192.0.2.3"), 8001)),
            replace(SAMPLE, prefix=b"099"),
        ):
            f = started(LOOKUP)
            f.pending.receive(manual(bad), AT)
            with self.assertRaises(ValueError):
                f.finish(AT)
        f = started(LOOKUP)
        for _ in range(2):
            f.pending.receive(manual(), AT)
        with self.assertRaises(ValueError):
            f.finish(AT)

    def test_consensus_and_manual_selection(self):
        second = replace(SAMPLE, route=Route(ip_address("192.0.2.3"), 8002))
        f = started()
        for record in (SAMPLE, second, SAMPLE):
            f.pending.receive(answer(record), AT)
        self.assertEqual(f.finish(AT), (SAMPLE, second))
        for field in (
            {"invitation": bytes(16)},
            {"expiry": SAMPLE.expiry - 1},
            {"public_key": bytes(32)},
        ):
            f = started()
            f.pending.receive(answer(), AT)
            f.pending.receive(answer(replace(second, **field)), AT)
            with self.assertRaisesRegex(ValueError, MANUAL):
                f.finish(AT)
            f.start(CODE, AT, LOOKUP)
            f.pending.receive(manual(), AT)
            self.assertEqual(f.finish(AT), (SAMPLE,))

    def test_no_partial_result_on_either_overflow(self):
        different = answer(replace(SAMPLE, invitation=bytes(16)))
        other = answer(replace(SAMPLE, prefix=b"099"))
        junk = replace(other, payload=bytes(513))
        for matches, noise in ((8, 0), (1, 127)):
            f = started()
            for _ in range(noise // 2):
                f.pending.receive(junk, AT)
            for _ in range(noise - noise // 2):
                f.pending.receive(other, AT)
            for i in range(matches):
                f.pending.receive(answer(replace(SAMPLE, route=Route(HOST.ip, 8001 + i))), AT)
            self.assertEqual(len(f.pending.matches), matches)
            for _ in range(1000):
                f.pending.receive(different, AT)
            self.assertLessEqual(len(f.pending.matches), 8)
            self.assertLessEqual(f.pending.count, 128)
            with self.assertRaisesRegex(ValueError, MANUAL):
                f.finish(AT)

    def test_cancel_discards_buffered_and_late_replies(self):
        f = started()
        abandoned = f.pending
        abandoned.receive(answer(), AT)
        f.cancel()
        f.start(CODE, AT)
        abandoned.receive(answer(), AT)
        with self.assertRaises(ValueError):
            abandoned.finish(AT)
        with self.assertRaisesRegex(ValueError, NETWORK):
            f.finish(AT)

    def test_exact_budgets_are_usable(self):
        f = started()
        for _ in range(120):
            f.pending.receive(replace(answer(), payload=b"?"), AT)
        candidates = tuple(replace(SAMPLE, route=Route(HOST.ip, 8001 + i)) for i in range(8))
        for record in candidates:
            f.pending.receive(answer(record), AT)
        self.assertEqual(f.finish(later(14.999)), candidates)

    def test_duplicate_counts_as_input_without_refreshing_either_deadline(self):
        f = started()
        for _ in range(128):
            f.pending.receive(answer(), AT)
        self.assertEqual(f.pending.matches, [SAMPLE])
        f.pending.receive(answer(), AT)
        with self.assertRaisesRegex(ValueError, MANUAL):
            f.finish(AT)
        for remaining, cutoff, prompt in ((300, 15, NETWORK), (3, 3, CLOCKS)):
            f = started()
            packet = answer(replace(SAMPLE, expiry=int(AT.wall) + remaining))
            f.pending.receive(packet, AT)
            for _ in range(9):
                f.pending.receive(packet, later(cutoff - 0.1))
            with self.assertRaisesRegex(ValueError, prompt):
                f.finish(later(cutoff))

    def test_ninth_route_cannot_hide_behind_agreement(self):
        f = started()
        for i in range(9):
            f.pending.receive(answer(replace(SAMPLE, route=Route(HOST.ip, 8001 + i))), AT)
        with self.assertRaisesRegex(ValueError, MANUAL):
            f.finish(AT)

    def test_one_budget_even_with_noise(self):
        f = started()
        f.pending.receive(answer(), later(1))
        for i in range(2, 15):
            f.pending.receive(replace(answer(), payload=b"?"), later(i))
        with self.assertRaises(ValueError):
            f.finish(later(15))
        for offset in (-300, 300):
            now = Time(AT.wall + offset, AT.elapsed)
            f = started(now=now)
            f.pending.receive(answer(), now)
            with self.assertRaisesRegex(ValueError, CLOCKS):
                f.finish(now)
        f = started()
        f.pending.receive(answer(replace(SAMPLE, expiry=int(AT.wall + 1))), AT)
        with self.assertRaisesRegex(ValueError, CLOCKS):
            f.finish(later(1))

    def test_goodbye_before_or_after_listing(self):
        for sequence in ((True, False), (False, True)):
            f = started()
            for goodbye in sequence:
                f.pending.receive(answer(goodbye=goodbye), AT)
            with self.assertRaisesRegex(ValueError, NETWORK):
                f.finish(AT)


class Lifetime(unittest.TestCase):
    def setUp(self):
        self.owner = Inviter(HOST, 8001, True, limiter=Replies())
        self.request = Packet("pair", Route(GUEST.ip, 7000), b"\x02000")

    def show(self):
        self.owner.show(lambda: AT, PREFIXES[1:])

    def test_occupied_and_exhaustion(self):
        f = Finder(GUEST)
        self.assertEqual(f.scan(AT), BROWSE)
        for p in PREFIXES:
            f.pending.receive(answer(replace(SAMPLE, prefix=p)), AT)
        with self.assertRaisesRegex(ValueError, MANUAL):
            self.owner.show(lambda: AT, f.finish(AT))
        self.assertIsNone(self.owner.code)
        self.show()
        with self.assertRaises(ValueError):
            self.show()
        packet = answer(replace(SAMPLE, route=Route(GUEST.ip, 8002)))
        self.assertTrue(parse_announcement(self.owner.conflict(packet, AT))[1])
        self.assertIsNone(self.owner.code)

    def test_expiry_rollback_sleep_and_uncertain_wake(self):
        for stop in (
            later(300),
            Time(AT.wall + 1, AT.elapsed + 300),
            Time(AT.wall + 300, AT.elapsed + 1),
            Time(AT.wall - 1, AT.elapsed + 1),
            Time(AT.wall + 1, AT.elapsed),
            None,
        ):
            self.show()
            record = self.owner.record
            self.assertEqual(record.expiry, AT.wall + 300)
            self.assertEqual(parse_announcement(self.owner.announce(later(0.5)))[0], record)
            self.assertEqual(parse_announcement(self.owner.tick(stop)), (record, True))
            self.assertFalse(self.owner.claim(record, AT)[0])
        self.show()
        self.assertIsNotNone(self.owner.announce(later(299.999)))
        self.assertIsNone(self.owner.reply(self.request, later(300), manual=True))
        self.assertIsNone(self.owner.announce(AT))

    def test_fractional_issue_ends_at_advertised_second(self):
        self.owner.show(lambda: later(0.75))
        record = self.owner.record
        self.assertEqual(record.expiry, int(AT.wall) + 300)
        self.assertTrue(self.owner.live(later(299.999)))
        self.assertFalse(self.owner.claim(record, later(300))[0])

    def test_consumption_and_lost_goodbye(self):
        for reason in ("cancel", "reissue", "claim", "shutdown"):
            self.show()
            stale = self.owner.record
            if reason == "claim":
                ok, goodbye = self.owner.claim(stale, AT)
                self.assertTrue(ok)
            else:
                goodbye = self.owner.withdraw(reason)
            self.assertEqual(parse_announcement(goodbye), (stale, True))
            self.assertIsNone(self.owner.announce(AT))
            self.assertIsNone(self.owner.reply(self.request, AT, manual=True))
            self.assertFalse(self.owner.claim(stale, AT)[0])
            if reason != "shutdown":
                self.show()
                self.assertFalse(self.owner.claim(stale, AT)[0])
                self.assertTrue(self.owner.live(AT))
                self.owner.withdraw("cancel")
        with self.assertRaises(ValueError):
            self.show()

    def test_reissue_draws_fresh_material_for_reused_prefix(self):
        with patch("discovery.secrets.randbelow", side_effect=[0] * 6 + [1] * 6):
            self.show()
            old, names, contribution = self.owner.record, self.owner.names, self.owner.contribution
            self.assertTrue(self.owner.code.startswith("000000000"))
            self.owner.withdraw("reissue")
            self.show()
            self.assertTrue(self.owner.code.startswith("000111111"))
        self.assertNotEqual(self.owner.record.invitation, old.invitation)
        self.assertNotEqual(self.owner.record.public_key, old.public_key)
        self.assertNotEqual(self.owner.contribution, contribution)
        self.assertTrue(set(names).isdisjoint(self.owner.names))

    def test_manual_suppression_and_load(self):
        self.show()
        for data in (b"", b"\x0200", b"\x02000x", b"\x02001", b"\x01000", bytes(513)):
            self.assertIsNone(
                self.owner.reply(replace(self.request, payload=data), AT, manual=True)
            )
        self.assertIsNone(
            self.owner.reply(replace(self.request, interface="other"), AT, manual=True)
        )
        self.assertIsNone(
            self.owner.reply(replace(self.request, source=Route(HOST.ip, 1)), AT, manual=True)
        )
        results = [self.owner.reply(self.request, AT, manual=True) for _ in range(200)]
        self.assertEqual(sum(bool(r) for r in results), 2)
        self.assertIsNotNone(self.owner.reply(self.request, later(2), manual=True))
        self.assertIsNotNone(self.owner.withdraw("cancel"))

    def test_separate_rolling_work_budgets(self):
        self.show()
        browse = Packet("pair", Route(GUEST.ip, 5353), BROWSE)
        unrelated = replace(browse, payload=b"unrelated")
        for _ in range(1000):
            self.assertIsNone(self.owner.reply(unrelated, AT))
        self.assertEqual(len(self.owner.limiter.browse), 128)
        self.assertEqual(len(self.owner.limiter.sent), 0)
        self.assertIsNotNone(self.owner.reply(self.request, AT, manual=True))
        self.assertIsNone(self.owner.reply(browse, later(0.99)))
        self.assertIsNotNone(self.owner.reply(browse, later(1)))
        self.assertIsNotNone(self.owner.reply(self.request, later(5), manual=True))

    def test_multicast_overload_can_drop_a_conflict_but_cannot_prove_agreement(self):
        self.show()
        peer = replace(SAMPLE, route=Route(GUEST.ip, 8002))
        noise = Packet("pair", Route(GUEST.ip, 5353), b"unrelated")
        for _ in range(128):
            self.assertIsNone(self.owner.reply(noise, AT))
        self.assertIsNone(self.owner.conflict(answer(peer), AT))
        self.assertTrue(self.owner.live(AT))

        joiner = Finder(Link("pair", "192.0.2.3/24"))
        joiner.start(CODE, AT)
        for candidate in (self.owner.record, peer):
            joiner.pending.receive(answer(candidate), AT)
        with self.assertRaisesRegex(ValueError, MANUAL):
            joiner.finish(AT)
        self.assertIsNotNone(self.owner.conflict(answer(peer), later(1)))
        self.assertIsNone(self.owner.code)

    def test_browse_and_manual_share_the_reply_limit(self):
        self.show()
        browse = Packet("pair", Route(GUEST.ip, 5353), BROWSE)
        self.assertIsNotNone(self.owner.reply(browse, AT))
        self.assertIsNotNone(self.owner.reply(self.request, AT, manual=True))
        self.assertIsNone(self.owner.reply(browse, AT))
        self.assertIsNone(self.owner.reply(self.request, AT, manual=True))

    def test_reply_limit_shared_by_both_families(self):
        self.show()
        v6 = Inviter(Link("pair", "fd00::1/64"), 8001, False, limiter=self.owner.limiter)
        v6.show(lambda: AT, PREFIXES[1:])
        for owner, network, expected in ((self.owner, "192.0.2.", 6), (v6, "fd00::", 2)):
            results = []
            for i in range(10, 16):
                request = replace(self.request, source=Route(ip_address(f"{network}{i}"), 7000))
                results.append(owner.reply(request, AT, manual=True))
            self.assertEqual(sum(map(bool, results)), expected)
        self.assertEqual(len(self.owner.limiter.sent), 8)

    def test_browse_requires_group_mode_exact_question_and_source_port(self):
        self.show()
        browse = Packet("pair", Route(GUEST.ip, 5353), BROWSE)
        for bad in (
            replace(browse, payload=BROWSE + b"x"),
            replace(browse, source=Route(GUEST.ip, 5354)),
        ):
            self.assertIsNone(self.owner.reply(bad, AT))
        self.assertIsNotNone(self.owner.reply(browse, AT))
        manual_only = Inviter(HOST, 8001, False, limiter=Replies())
        manual_only.show(lambda: AT, PREFIXES[1:])
        self.assertIsNone(manual_only.reply(browse, AT))
        peer = replace(SAMPLE, route=Route(GUEST.ip, 8002))
        manual_only.conflict(answer(peer), AT)
        self.assertTrue(manual_only.live(AT))

    def test_scan_does_not_reserve_a_withdrawn_prefix(self):
        scanner = Finder(GUEST)
        scanner.scan(AT)
        scanner.pending.receive(answer(goodbye=True), AT)
        self.assertEqual(scanner.finish(AT), set())

    def test_conflict_requires_different_listing_same_prefix_on_this_link(self):
        self.show()
        peer = replace(self.owner.record, route=Route(GUEST.ip, 8002))
        other = replace(peer, invitation=bytes(16))
        for packet in (
            answer(peer),
            answer(replace(other, prefix=b"001")),
            answer(other, goodbye=True),
            replace(answer(other), interface="idle"),
        ):
            self.assertIsNone(self.owner.conflict(packet, AT))
            self.assertTrue(self.owner.live(AT))

    def test_clock_skew_cannot_make_a_prefix_available(self):
        for delta in (0, 301):
            self.show()
            record = replace(SAMPLE, expiry=int(AT.wall) + delta, route=Route(GUEST.ip, 8002))
            scan = Finder(HOST)
            scan.scan(AT)
            scan.pending.receive(answer(record), AT)
            self.assertEqual(scan.finish(AT), {b"000"})
            self.assertIsNotNone(self.owner.conflict(answer(record), AT))
            self.assertIsNone(self.owner.code)
            f = Finder(HOST)
            f.start(CODE, AT)
            f.pending.receive(answer(record), AT)
            with self.assertRaisesRegex(ValueError, CLOCKS):
                f.finish(AT)

    def test_manual_reissue_stale_reply_and_rate_limit(self):
        self.show()
        response = self.owner.reply(self.request, AT, manual=True)
        self.owner.withdraw("reissue")
        self.show()
        f = started(LOOKUP)
        f.pending.receive(replace(manual(), payload=response), AT)
        (old,) = f.finish(AT)
        self.assertFalse(self.owner.claim(old, AT)[0])
        self.assertIsNotNone(self.owner.reply(self.request, AT, manual=True))
        self.assertIsNone(self.owner.reply(self.request, later(0.99), manual=True))
        self.assertIsNotNone(self.owner.reply(self.request, later(1), manual=True))

    def test_rolling_source_and_link_limits(self):
        limit = Replies()
        for source in range(4):
            self.assertTrue(limit.allow(0.9, source))
            self.assertTrue(limit.allow(0.95, source))
            self.assertFalse(limit.allow(1, source))
        self.assertFalse(limit.allow(1.89, 5))
        self.assertTrue(limit.allow(1.91, 1))
        self.assertFalse(limit.allow(1.91, 1))
        self.assertTrue(limit.allow(1.96, 1))
        self.assertLessEqual(len(limit.sent), 8)


class PromptParity(unittest.TestCase):
    """Replay the rehearsal's six synthetic displays and check the discovery states."""

    def test_shared_states_and_local_errors(self):
        expected = json.loads(Path(__file__).with_name("prompts.json").read_text())
        serial = iter(range(6))

        def issue(owner, now):
            body = f"{(74538026 + next(serial) * 963287) % 100000000:09}"
            with (
                patch("discovery.secrets.choice", return_value=body[:3].encode()),
                patch("discovery.secrets.randbelow", side_effect=map(int, body[3:])),
            ):
                owner.show(lambda: now)

        for _ in range(2):
            owner = Inviter(HOST, 8001, True, limiter=Replies())
            seen = {}

            def observe(case, *, consumed=False, inviter=owner, results=seen):
                state = "available" if inviter.code and inviter.record else "ready"
                if consumed:
                    self.assertIsNone(inviter.code)
                    self.assertIsNone(inviter.record)
                    state = "consumed"
                results[case] = state

            observe("ready")
            issue(owner, AT)
            f = Finder(GUEST)
            self.assertIsNone(f.pending)
            observe("prepare")
            observe("issue")
            code = owner.code
            self.assertTrue(code.startswith("0"))
            for case, value in (
                ("incomplete", code[1:]),
                ("tab", "\t" + code),
                ("checksum", code[:-1] + str((int(code[9]) + 1) % 10)),
            ):
                with self.assertRaisesRegex(ValueError, expected[case][1]):
                    f.start(value, AT)
                self.assertIsNone(f.pending)
                observe(case)
            f.start(CODE, AT)
            f.pending.receive(Packet("pair", Route(HOST.ip, 5353), owner.announce(AT)), AT)
            with self.assertRaisesRegex(ValueError, NETWORK):
                f.finish(AT)
            observe("other")
            self.assertIsNotNone(owner.withdraw("cancel"))
            observe("cancel")
            issue(owner, AT)
            self.assertIsNotNone(owner.tick(later(300)))
            observe("expire")
            now = later(300)
            issue(owner, now)
            observe("reissue")
            code = owner.code
            query = f.start(f"{code[:3]} {code[3:6]} {code[6:]}", now)
            reply = owner.reply(Packet("pair", Route(GUEST.ip, 5353), query), now)
            f.pending.receive(Packet("pair", Route(HOST.ip, 5353), reply), now)
            (hint,) = f.finish(now)
            observe("grouped", consumed=owner.claim(hint, now)[0])
            self.assertEqual(seen, {case: state for case, (state, _) in expected.items()})
