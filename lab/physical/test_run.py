"""Negative controls for the physical test and its shareable evidence."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, mock_open, patch

import run


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.root / "private-marker.json"

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, "-B", run.HERE / "run.py", *args, "--report", self.output],
            capture_output=True,
            timeout=10,
            start_new_session=True,
            check=False,
        )

    def test_bad_address_saves_only_the_failure_class(self):
        cmd = self.invoke("host", "--bind", "private-marker")
        self.assertEqual(cmd.returncode, 1)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        raw = self.output.read_bytes()
        self.assertNotIn(b"private-marker", raw + cmd.stdout + cmd.stderr)
        report = json.loads(raw)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["failure"], "use_numeric_ipv4")
        self.assertEqual(report["stage"], "preflight")
        self.assertNotIn("disposable_store", report["checks"])

    def test_existing_report_and_symlink_are_preserved(self):
        prior = self.root / "prior"
        prior.write_text("keep")
        for linked in (False, True):
            if linked:
                self.output.symlink_to(prior)
            else:
                self.output.write_text("keep")
            self.assertNotEqual(self.invoke("host", "--bind", "0.0.0.0").returncode, 0)
            self.assertEqual(self.output.read_text(), "keep")
            self.output.unlink()

    def test_rejects_implicit_performance_control_and_ambiguous_routes(self):
        for args in (
            ("host", "--bind", ""),
            ("host", "--bind", "0.0.0.0"),
            ("host", "--bind", "127.0.0.1"),
            ("host", "--bind", "192.0.2.1"),
            ("host", "--bind", "10.0.0.1", "--benchmark"),
            ("host", "--bind", "10.0.0.1", "--client", "10.0.0.2"),
            ("client", "--bind", "10.0.0.1", "--host", "10.0.0.1"),
            ("client", "--bind", "127.0.0.1", "--host", "10.0.0.1", "--rehearsal"),
        ):
            with (
                self.subTest(case=args),
                patch.object(sys, "argv", ["run.py", *args, "--report", str(self.output)]),
                self.assertRaises(run.CheckFailed),
                patch.object(socket, "socket", side_effect=AssertionError),
            ):
                run.preflight(run.arguments())

    def test_a_leaked_byte_or_extra_connection_fails_the_target_check(self):
        first, second = socket.socketpair()
        with first, second:
            first.sendall(os.urandom(1))
            with self.assertRaisesRegex(run.CheckFailed, "payload_after_removal"):
                run.closed(second)
            first.shutdown(socket.SHUT_WR)
            run.closed(second)
        with (
            socket.create_server((run.LOCAL, 0)) as target,
            socket.create_connection(target.getsockname()),
            self.assertRaisesRegex(run.CheckFailed, "unexpected_target_accept"),
        ):
            run.quiet(target)

    def test_rejects_untrusted_summary_values_and_exact_threshold_is_allowed(self):
        for sample in (0.0, -1.0, float("nan"), float("inf")):
            with self.assertRaises(run.CheckFailed):
                run.peer_medians(run.MEDIANS.pack(sample, 1, 10, 5, 10, 5))
        self.assertTrue(run.peer_medians(run.MEDIANS.pack(1, 2, 10, 5, 10, 5))["passed"])
        self.assertFalse(run.peer_medians(run.MEDIANS.pack(1, 2, 10, 4.999, 10, 5))["passed"])

    def test_grant_typo_reuses_only_the_remaining_time_and_a_fresh_prompt(self):
        record = Mock(data={"grant_retries": 0})
        terminal = mock_open()
        with (
            socket.create_server((run.LOCAL, 0)) as target,
            patch("builtins.open", terminal),
            patch.object(run.time, "monotonic", side_effect=[10, 11, 31]),
            patch.object(
                run, "cli", side_effect=[run.CheckFailed("invalid_key_format"), b"Granted.\n"]
            ) as grant,
        ):
            destination = run.desktop.address(target)
            run.grant(None, "web", target, record)
        terminal.assert_called_once_with("/dev/tty", "w", encoding="ascii")
        self.assertIn(destination, str(terminal().write.call_args_list))
        self.assertEqual(record.data["grant_retries"], 1)
        self.assertEqual([call.kwargs["limit"] for call in grant.call_args_list], [179, 159])

    def test_retry_only_mistyped_keys_and_honor_cancellation(self):
        for reason, count in [("cancelled", 1), ("preview_expired", 1), ("verify_peer_key", 3)]:
            with (
                self.subTest(reason=reason),
                socket.create_server((run.LOCAL, 0)) as target,
                patch("builtins.open", mock_open()),
                patch.object(run, "cli", side_effect=run.CheckFailed(reason)) as grant,
                self.assertRaisesRegex(run.CheckFailed, reason),
            ):
                run.grant(None, "code", target, Mock(data={"grant_retries": 0}))
            self.assertEqual(grant.call_count, count)

    def test_archive_tree_is_distinct_from_base_revision(self):
        with (
            patch.object(run, "ROOT", self.root),
            patch.object(run, "HERE", self.root / "lab/physical"),
        ):
            for name in (
                "Cargo.lock",
                "crates/portchime/Cargo.toml",
                "ci/desktop.py",
                "ci/pairing.py",
                "lab/forward/fixture.py",
                "lab/forward/benchmark.py",
                "lab/physical/run.py",
                "lab/physical/throughput.py",
            ):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            (self.root / "SOURCE_REVISION").write_text("a" * 40)
            (self.root / "SOURCE_TREE").write_text("b" * 40)
            first = run.source()
            self.assertEqual(first["base_revision"], "a" * 40)
            self.assertEqual(first["source_tree"], "b" * 40)
            (self.root / "SOURCE_TREE").write_text("private-marker")
            (self.root / "lab/physical/run.py").write_text("different")
            second = run.source()
            self.assertIsNone(second["source_tree"])
            self.assertNotEqual(first["source_sha256"], second["source_sha256"])

    def test_a_different_grant_cannot_disappear_while_waiting(self):
        before = {"web": ("service", "original")}
        with (
            patch.object(run, "listing", return_value={"code": ("code", "added")}),
            self.assertRaisesRegex(run.CheckFailed, "unexpected_grant_change"),
        ):
            run.await_grant(None, before, "code")


if __name__ == "__main__":
    unittest.main()
