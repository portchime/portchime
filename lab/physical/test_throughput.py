"""Keep the transfer probes small enough for a loopback regression run."""

import json
import socket
import unittest
from unittest.mock import patch

import throughput
from throughput import benchmark, fixture

IP = "127.0.0.1"
CONTROL = (IP, 11701)
FORWARD = (IP, 11702)
BODY = bytes(range(256)) * 256


class ThroughputTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(fixture, "SIZE", len(BODY)))
        self.enterContext(patch.object(fixture, "payload", return_value=BODY))

    def test_entire_sequence_verifies_both_directions_and_releases_listener(self):
        with fixture.Target() as target, throughput.direct(IP, IP, 0) as address:
            result = throughput.measure(address, target.address)
            self.assertEqual(target.accepts, throughput.ACCEPTS)
        with self.assertRaises(OSError):
            socket.create_connection(address, timeout=1).close()
        self.assertTrue(result["bytes_verified"])
        self.assertEqual(result["transfer_bytes"], len(BODY))
        for path in ("direct", "forwarded"):
            self.assertEqual(len(result["latency_ms"][path]["samples"]), 30)
            for direction in ("upload", "download"):
                self.assertEqual(len(result[direction][path]["samples"]), 5)
        self.assertNotIn(IP, json.dumps(result, allow_nan=False))

    def test_alternates_paths_and_tests_each_median_before_rounding(self):
        calls = []

        def sample(value):
            def probe(address):
                calls.append(address)
                return 1 if address == CONTROL else value

            return probe

        with (
            patch.object(benchmark, "latency", sample(0.005)),
            patch.object(benchmark, "transfer", sample(2)),
            patch.object(benchmark, "upload", sample(2.0001)),
        ):
            result = throughput.measure(CONTROL, FORWARD)
        self.assertEqual(calls, [CONTROL, FORWARD] * 40)
        self.assertTrue(result["download"]["passed"])
        self.assertFalse(result["upload"]["passed"])
        self.assertFalse(result["passed"])
        self.assertTrue(result["bytes_verified"])
        self.assertEqual(result["latency_ms"]["forwarded"]["median"], 5)
        self.assertEqual(result["download"]["forwarded_over_direct"], 0.5)

    def test_transfer_errors_are_redacted_and_do_not_count_as_successes(self):
        for failure in (TimeoutError, RuntimeError, ConnectionResetError):
            with (
                patch.object(benchmark, "latency", return_value=0.01),
                patch.object(
                    benchmark, "transfer", side_effect=failure("private-marker")
                ),
                self.assertRaises(
                    TimeoutError if failure is TimeoutError else RuntimeError
                ) as error,
            ):
                throughput.measure(CONTROL, FORWARD)
            self.assertNotIn("private-marker", str(error.exception))

    def test_disabled_routes_and_wrong_sources(self):
        for ip in (
            "0.0.0.0",
            "::1",
            "example.invalid",
            "192.0.2.1",
            "224.0.0.1",
            "169.254.0.1",
        ):
            with self.assertRaises(ValueError), throughput.direct(ip, ip, 0):
                self.fail("Invalid route started a listener")
        with self.assertRaises(ValueError):
            throughput.measure(CONTROL, ("10.1.2.3", 1234))
        with self.assertRaises(ValueError):
            throughput.measure(CONTROL, CONTROL)
        with (
            self.assertRaises(RuntimeError),
            throughput.direct(IP, "127.0.0.2", 0) as address,
            socket.create_connection(address, timeout=1) as sock,
        ):
            self.assertEqual(sock.recv(1), b"")

    def test_rejects_unexpected_command(self):
        with (
            self.assertRaises(RuntimeError),
            throughput.direct(IP, IP, 0) as address,
            socket.create_connection(address, timeout=1) as sock,
        ):
            sock.sendall(b"download\n")
            try:
                self.assertEqual(sock.recv(1), b"")
            except ConnectionResetError:
                pass

    def test_corrupt_upload_cannot_receive_the_verification_reply(self):
        with (
            patch.object(benchmark, "ATTEMPTS", 0),
            patch.object(benchmark, "TRANSFERS", 1),
            self.assertRaisesRegex(RuntimeError, "control failed"),
            throughput.direct(IP, IP, 0) as address,
        ):
            fixture.transfer(address)
            with (
                socket.create_connection(address, timeout=1) as sock,
                sock.makefile("rb") as reader,
            ):
                sock.sendall(b"upload\n" + BODY[:-1] + b"x")
                sock.shutdown(socket.SHUT_WR)
                self.assertEqual(reader.read(), b"received\n")

    def test_incomplete_run_and_interruption_close_the_control(self):
        with (
            self.assertRaisesRegex(RuntimeError, "incomplete"),
            throughput.direct(IP, IP, 0),
        ):
            pass
        with (
            self.assertRaises(KeyboardInterrupt),
            throughput.direct(IP, IP, 0) as address,
            socket.create_connection(address, timeout=1) as sock,
        ):
            sock.sendall(b"lat")
            raise KeyboardInterrupt
        with self.assertRaises(OSError):
            socket.create_connection(address, timeout=1).close()

    def test_lifetime_expires_during_blocked_read(self):
        with (
            patch.object(throughput, "LIFETIME", 0.2),
            self.assertRaises(RuntimeError),
            throughput.direct(IP, IP, 0) as address,
            socket.create_connection(address, timeout=2) as sock,
        ):
            sock.sendall(b"lat")
            self.assertEqual(sock.recv(1), b"")


if __name__ == "__main__":
    unittest.main()
