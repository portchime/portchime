"""Negative controls for the physical test and its shareable evidence."""

import io
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir, closing, contextmanager, nullcontext, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, mock_open, patch

import run


def cleanup_fixture():
    # Run in a child so the harness installs its real handlers without changing
    # the test runner. No sleeps or signals to another process are needed.
    role, outcome, point, name, output = sys.argv[1:]
    target = getattr(signal, name)
    original = signal.getsignal(signal.SIGINT)
    report = Path(output)
    directory = report.with_suffix(".directory")
    store = report.with_suffix(".store")
    cleanup = tempfile.TemporaryDirectory.cleanup

    def dispose_directory(self):
        if point == "directory":
            signal.raise_signal(target)
        cleanup(self)

    @contextmanager
    def disposable_store():
        directory.write_text(str(Path.cwd()))
        store.touch()
        try:
            yield
        finally:
            if point == "store":
                signal.raise_signal(target)
            store.unlink()
            # The terminal can disappear before the final progress message.
            os.close(sys.stdout.fileno())

    def exercise(args, evidence):
        for sig in (signal.SIGHUP, signal.SIGTERM):
            if signal.getsignal(sig) != run.interrupt_once:
                raise AssertionError("Termination handler missing")
        if outcome == "interrupt":
            raise KeyboardInterrupt
        if outcome == "failure":
            raise OSError(28, "private-marker")
        if outcome == "signal":
            signal.raise_signal(target)
            raise AssertionError("Active role ignored a termination signal")

    sys.argv = ["run.py", role, "--bind", run.LOCAL, "--rehearsal", "--report", output]
    with (
        patch.object(run, "preflight", return_value={}),
        patch.object(run, "run_" + role, exercise),
        patch.object(run.desktop, "mac_store", disposable_store),
        patch.object(run.pairing, "private_store", disposable_store),
        patch.object(tempfile.TemporaryDirectory, "cleanup", dispose_directory),
    ):
        result = run.main()
    if Path(directory.read_text()).exists():
        raise AssertionError("Directory remained when main returned")
    if signal.getsignal(signal.SIGINT) != original:
        raise AssertionError("Ctrl-C changed during cleanup")
    return result


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))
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
            ("host", "--bind", "10.0.0.1", "--relay", "http://relay.invalid"),
            ("host", "--bind", "10.0.0.1", "--relay", "https://user@relay.invalid"),
            ("host", "--bind", "10.0.0.1", "--relay", ""),
            (
                *("host", "--bind", "10.0.0.1", "--relay", "https://relay.invalid"),
                *("--benchmark", "--client", "10.0.0.2"),
            ),
        ):
            with (
                self.subTest(case=args),
                patch.object(sys, "argv", ["run.py", *args, "--report", str(self.output)]),
                self.assertRaises(run.CheckFailed),
                patch.object(socket, "socket", side_effect=AssertionError),
            ):
                run.preflight(run.arguments())

    def test_a_relay_run_uses_one_command_and_omits_the_pairing_address(self):
        args, _ = self.report("client")
        code, web = (run.LOCAL, 1), (run.LOCAL, 2)
        for relay, commands in ((None, 2), ("https://relay.invalid", 1)):
            args.relay = relay
            started = []

            @contextmanager
            def forward(args, _started=started, **listeners):
                _started.append(run.open_args(args, listeners))
                yield object()

            with (
                self.subTest(relay=relay),
                patch.object(run, "forward", forward),
                run.forwards(args, code, web) as processes,
            ):
                self.assertEqual(len(set(processes)), commands)
            self.assertEqual(len(started), commands)
            self.assertEqual("--also" in started[0], relay is not None)
            for command in (*started, run.route_args(args)):
                self.assertEqual("--bind" in command, relay is None)

    def test_active_accepts_a_relayed_path_only_in_a_relay_run(self):
        args, _ = self.report("host")
        status = (
            "phone ({}), 2 grants\n  code (0 opening, {} active)\n  web (0 opening, 1 active)\n"
        )
        for relay, path, count, expected in (
            (None, "Direct", 1, "direct"),
            (None, "Relayed", 1, None),
            ("https://relay.invalid", "Relayed", 1, "relayed"),
            ("https://relay.invalid", "Direct", 1, None),
            ("https://relay.invalid", "Disconnected", 1, None),
            ("https://relay.invalid", "Relayed", 2, None),
        ):
            args.relay = relay
            clock = iter(range(0, 1000, 30))
            with (
                self.subTest(relay=relay, path=path, count=count),
                patch.object(run, "cli", return_value=status.format(path, count).encode()),
                patch.object(run.time, "monotonic", lambda clock=clock: next(clock)),
                patch.object(run.time, "sleep"),
            ):
                if expected:
                    self.assertEqual(run.active(args), expected)
                else:
                    with self.assertRaises(run.CheckFailed):
                        run.active(args)

    def test_an_interrupted_probe_cannot_stand_in_for_recovery(self):
        _, report = self.report("client")
        report.data.update(target_accepts={"web": 0}, answered_s={})
        with socket.create_server((run.LOCAL, 0)) as target:
            with socket.create_connection(target.getsockname()) as partial:
                partial.sendall(b"GET /sleep/")
            with ThreadPoolExecutor(1) as pool:
                host = pool.submit(run.resume, target, b"sleep", report, 10)
                run.recover(target.getsockname(), b"sleep", report)
                host.result(10)
        self.assertEqual(report.data["target_accepts"], {"web": 2})
        self.assertEqual(report.data["interrupted_probes"], 1)
        self.assertEqual(list(report.data["answered_s"]), ["sleep"])

    def test_a_step_that_did_not_happen_is_repeated_once_and_then_unverified(self):
        args, report = self.report("client")
        args.rehearsal = False
        report.data["pauses"] = {}
        for name in ("sleep", "switch"):
            with (
                self.subTest(name=name),
                patch.object(run, "confirm") as confirm,
                patch.object(run, "local_address", return_value="10.1.2.3"),
            ):
                run.pause(args, report, name, b"")
            self.assertEqual(confirm.call_count, 2)
            self.assertFalse(report.data["pauses"][name]["verified"])

    def test_the_host_answers_a_repeat_of_a_completed_probe(self):
        _, report = self.report("host")
        report.data.update(target_accepts={"code": 0, "web": 0}, answered_s={})
        with (
            socket.create_server((run.LOCAL, 0)) as code,
            socket.create_server((run.LOCAL, 0)) as web,
            ThreadPoolExecutor(1) as pool,
        ):

            def host():
                run.resume(web, b"sleep", report, 10)
                run.echo_code(code, web, b"sleep", report)
                run.resume(web, b"switch", report, 10, done=[b"sleep"])

            result = pool.submit(host)
            # The client can miss the end of a probe that the host counted.
            for _ in range(2):
                run.recover(web.getsockname(), b"sleep", report)
            with socket.create_connection(code.getsockname()) as ws:
                run.websocket(ws, False)
            for phase in (b"sleep", b"switch"):
                run.recover(web.getsockname(), phase, report)
            result.result(10)
        self.assertEqual(report.data["target_accepts"], {"code": 1, "web": 4})
        self.assertNotIn("interrupted_probes", report.data)

    def test_a_late_success_does_not_count_as_recovery(self):
        _, report = self.report("client")
        report.data["answered_s"] = {}
        with (
            patch.object(run, "probe"),
            patch.object(run.time, "monotonic", side_effect=[0, run.RECOVERY + 1]),
            self.assertRaisesRegex(run.CheckFailed, "forward_did_not_recover"),
        ):
            run.recover(None, b"switch", report)
        self.assertEqual(report.data["answered_s"], {})

    def test_a_relayed_revoke_needs_the_notice_for_that_service(self):
        lost = b"Connection lost. Reconnecting.\nReconnected.\n"
        refused = b"Host refused Open on the active session.\n"
        notice = b"Access to code was removed. The other services are still open.\n"
        for output, expected in (
            (lost + refused + notice, True),
            (lost + notice, False),
            (refused + b"error: access denied\n", None),
            (refused + notice.replace(b"code", b"web"), None),
        ):
            read_fd, write_fd = os.pipe()
            with os.fdopen(read_fd, "rb", buffering=0) as reader, self.subTest(output=output):
                os.write(write_fd, output)
                os.close(write_fd)
                if expected is None:
                    with self.assertRaisesRegex(run.CheckFailed, "revoke_stopped_other_service"):
                        run.service_removed(reader)
                else:
                    self.assertEqual(run.service_removed(reader), expected)

    def test_recovery_has_a_deadline(self):
        _, report = self.report("client")
        report.data["answered_s"] = {}
        with (
            patch.object(run, "RECOVERY", 0.05),
            patch.object(run, "dial", side_effect=ConnectionRefusedError),
            patch.object(run.time, "sleep"),
            self.assertRaisesRegex(run.CheckFailed, "forward_did_not_recover"),
        ):
            run.recover(None, b"switch", report)
        self.assertEqual(report.data["answered_s"], {})

    def test_a_pause_records_sleep_and_an_address_change_without_the_address(self):
        args, report = self.report("client")
        report.data["pauses"] = {}
        with (
            patch.object(run, "confirm"),
            patch.object(run, "local_address", side_effect=["10.1.2.3", "172.20.10.2"]),
            patch.object(run.time, "time", side_effect=[1000, 1310]),
            patch.object(run.time, "monotonic", side_effect=[50, 60] + [61] * 9),
        ):
            args.rehearsal = False
            run.pause(args, report, "sleep", b"private-marker")
        self.assertEqual(
            report.data["pauses"],
            {"sleep": {"slept_s": 300, "address_changed": True, "verified": True}},
        )
        saved = report.stream.getvalue()
        for value in ("10.1.2.3", "172.20.10.2", "private-marker"):
            self.assertNotIn(value, saved)

    def test_the_disposable_keychain_never_locks_or_asks(self):
        if sys.platform != "darwin":
            self.skipTest("macOS only")
        import ctypes

        calls = []

        class Security:
            def __getattr__(self, name):
                def call(*args):
                    calls.append(name)
                    if name == "SecKeychainSetSettings":
                        self.settings = args[1]._obj
                    elif name == "SecKeychainCopySettings":
                        for field, _ in self.settings._fields_:
                            setattr(args[1]._obj, field, getattr(self.settings, field))
                    elif name == "SecKeychainCreate":
                        Path(args[0].decode()).touch()
                    return 0

                setattr(self, name, Mock(side_effect=call))
                return getattr(self, name)

        security = Security()
        with (
            chdir(self.root),
            patch.object(ctypes, "CDLL", return_value=security),
            patch.dict(os.environ),
            run.desktop.mac_store(),
        ):
            self.assertEqual(calls[0], "SecKeychainSetUserInteractionAllowed")
            security.SecKeychainSetUserInteractionAllowed.assert_called_once_with(False)
            self.assertFalse(security.settings.lock_on_sleep)
            self.assertEqual(security.settings.seconds, 0x7FFFFFFF)
        self.assertEqual(calls[-1], "SecKeychainDelete")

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

    def test_mistyped_name_and_stale_preview_require_fresh_cli_approval(self):
        for reason in ("check_device_name", "preview_expired"):
            record = Mock(data={"grant_retries": 0})
            terminal = mock_open()
            with (
                self.subTest(reason=reason),
                socket.create_server((run.LOCAL, 0)) as target,
                patch("builtins.open", terminal),
                patch.object(
                    run, "cli", side_effect=[run.CheckFailed(reason), b"Granted.\n"]
                ) as grant,
            ):
                destination = run.desktop.address(target)
                run.grant(None, "web", target, record)
            self.assertEqual(str(terminal().write.call_args_list).count(destination), 2)
            self.assertEqual(record.data["grant_retries"], 1)
            self.assertEqual(grant.call_args_list, [call(None, "grant", "phone", "web")] * 2)

    def test_cancel_a_fresh_preview_immediately(self):
        for failures in (
            ["cancelled"],
            ["preview_expired", "cancelled"],
            ["check_device_name"] * 3,
        ):
            with (
                self.subTest(failures=failures),
                socket.create_server((run.LOCAL, 0)) as target,
                patch("builtins.open", mock_open()),
                patch.object(
                    run, "cli", side_effect=[run.CheckFailed(x) for x in failures]
                ) as grant,
                self.assertRaisesRegex(run.CheckFailed, failures[-1]),
            ):
                run.grant(None, "code", target, Mock(data={"grant_retries": 0}))
            self.assertEqual(grant.call_count, len(failures))

    def test_bounded_network_requests_survive_long_operator_pause(self):
        args, report = self.report("client")
        before = {"code": ("1" * 32, "2" * 32)}
        line = b"code " + b"1" * 32 + b" " + b"2" * 32 + b"\n"
        after = line + b"web " + b"3" * 32 + b" " + b"4" * 32 + b"\n"
        clock = 0

        def pause(seconds):
            nonlocal clock
            clock += seconds

        def request(*args, **kwargs):
            self.assertEqual(kwargs["timeout"], run.IO)
            output = after if clock > 180 else line
            pause(0.5)
            return subprocess.CompletedProcess(args, 0, output, b"")

        with (
            patch.object(run.time, "monotonic", lambda: clock),
            patch.object(run.time, "sleep", pause),
            patch.object(run.subprocess, "run", request),
        ):
            current = run.await_grant(args, before, "web")
        self.assertEqual(current["code"], before["code"])
        timing = report.data["timing_s"]["preflight"]
        self.assertGreater(timing["peer_wait"], 120)
        self.assertEqual(timing["network"] + timing["peer_wait"], clock)

    def test_grant_poll_retries_keep_one_deadline_and_preserve_counts(self):
        args, report = self.report("client")
        report.stage("grant_code")
        elapsed = 0
        limits = []
        added = {"code": ("service", "new")}
        results = iter(
            [
                "connection_failed",
                "network_timeout",
                {},
                "session_interrupted",
                "connection_failed",
                added,
            ]
        )

        def advance(seconds):
            nonlocal elapsed
            elapsed += seconds

        def listing(args, limit):
            limits.append(limit)
            advance(2)
            result = next(results)
            if isinstance(result, str):
                raise run.CheckFailed(result)
            return result

        with (
            patch.object(run.time, "monotonic", lambda: elapsed),
            patch.object(run.time, "sleep", advance),
            patch.object(run, "listing", listing),
        ):
            self.assertEqual(run.await_grant(args, {}, "code"), added)
        self.assertEqual(limits, [25, 22.5, 20] * 2)
        self.assertEqual(
            report.data["grant_poll_failures"],
            {
                "connection_failed": 2,
                "network_timeout": 1,
                "session_interrupted": 1,
            },
        )

    def test_grant_poll_exhaustion_and_immediate_stop_conditions(self):
        for results, error, reason, attempts in (
            ([run.CheckFailed("connection_failed")] * 3, run.CheckFailed, "connection_failed", 3),
            ([run.CheckFailed("store_unavailable")], run.CheckFailed, "store_unavailable", 1),
            ([run.CheckFailed("cancelled")], run.CheckFailed, "cancelled", 1),
            ([{"other": ("s", "g")}], run.CheckFailed, "unexpected_grant_change", 1),
            ([run.CheckFailed("network_timeout"), KeyboardInterrupt()], KeyboardInterrupt, "", 2),
        ):
            args, report = self.report("client")
            with (
                self.subTest(reason=reason),
                patch.object(run, "listing", side_effect=results) as listing,
                patch.object(run.time, "sleep"),
                self.assertRaisesRegex(error, reason),
            ):
                run.await_grant(args, {}, "code")
            self.assertEqual(listing.call_count, attempts)
            if attempts == 3:
                self.assertEqual(report.data["grant_poll_failures"], {"connection_failed": 3})

    def test_full_list_timeout_does_not_restart_the_network_budget(self):
        args, report = self.report("client")
        elapsed = 0

        def timeout(args, limit):
            nonlocal elapsed
            elapsed += limit
            raise run.CheckFailed("network_timeout")

        with (
            patch.object(run.time, "monotonic", lambda: elapsed),
            patch.object(run, "listing", timeout),
            self.assertRaisesRegex(run.CheckFailed, "network_timeout"),
        ):
            run.await_grant(args, {}, "web")
        self.assertEqual(elapsed, run.IO)
        self.assertEqual(report.data["grant_poll_failures"], {"network_timeout": 1})

    def test_grant_input_does_not_consume_the_command_budget(self):
        _, report = self.report("host")
        child = MagicMock()
        child.__enter__.return_value = child
        child.communicate.side_effect = [
            subprocess.TimeoutExpired("private-marker", 0.05),
            (b"Granted.\n", b""),
        ]
        echo = [0, 0, 0, run.termios.ECHO]
        with (
            patch.object(run.subprocess, "Popen", return_value=child),
            patch.object(run.termios, "tcgetattr", side_effect=[echo, [0] * 4, echo]),
            patch.object(run.time, "monotonic", side_effect=[0, 240, 241]),
        ):
            run.wait_for_input([], Mock(), report, run.IO, pairing_command=False)
        self.assertEqual(report.data["timing_s"]["preflight"], {"operator": 240, "local": 1})

    def report(self, role):
        args = SimpleNamespace(
            role=role,
            rehearsal=True,
            benchmark=False,
            link="unknown",
            bind=run.LOCAL,
            host=run.LOCAL,
            route="private-marker",
            relay=None,
            exe="private-marker",
        )
        return args, run.Report(io.StringIO(), args)

    def test_late_start_and_expiry_require_explicit_reissue(self):
        args, report = self.report("host")
        actions = []

        def issue(*cmd):
            actions.append(cmd[1:3])
            if cmd[1] == "status":
                return b"No paired devices."
            if cmd[2] == "invite" and actions.count(("pair", "invite")) == 1:
                raise run.CheckFailed("code_expired")

        def prepare(record):
            record.record("operator", 300)
            actions.append("ready")

        with patch.object(run, "ready", prepare), patch.object(run, "cli", issue):
            run.pair_devices(args, report)
        attempt = ["ready", ("pair", "invite")]
        self.assertEqual(actions, [*attempt, ("status",), *attempt])
        self.assertEqual(
            [a["outcome"] for a in report.data["pairing_attempts"]],
            ["code_expired", "paired"],
        )
        self.assertEqual(report.data["timing_s"]["pairing"]["operator"], 600)

    def test_expiry_reuses_existing_client_and_never_replays_an_unknown_vote(self):
        args, report = self.report("client")
        with (
            patch.object(Path, "exists", side_effect=[False, True]),
            patch.object(run, "local_save", return_value="not_saved"),
            patch.object(
                run,
                "cli",
                side_effect=[
                    run.CheckFailed("code_expired"),
                    run.CheckFailed("pairing_unconfirmed"),
                ],
            ) as join,
            self.assertRaisesRegex(run.CheckFailed, "pairing_unconfirmed"),
        ):
            run.pair_devices(args, report)
        self.assertEqual(join.call_count, 2)
        self.assertIn("--create-profile", join.call_args_list[0].args)
        self.assertNotIn("--create-profile", join.call_args_list[1].args)
        self.assertEqual(report.data["peer_save"], "unknown")

    def test_network_timeout_preserves_redacted_evidence_after_cleanup(self):
        args, _ = self.report("client")
        args.preflight = False
        args.report = self.output
        disposable = []

        def fail(args, report):
            disposable.append(Path.cwd())
            report.stage("grant_web", local_save="saved")
            with patch.object(
                run.subprocess, "run", side_effect=subprocess.TimeoutExpired("private-marker", 25)
            ):
                run.await_grant(args, {}, "web")

        with (
            patch.object(run, "arguments", return_value=args),
            patch.object(run, "preflight", return_value={}),
            patch.object(run, "run_client", fail),
            patch.object(run.time, "sleep"),
            patch.object(run.desktop, "mac_store", nullcontext),
            patch.object(run.pairing, "private_store", nullcontext),
            patch.object(run.signal, "signal"),
            patch.object(run.os, "umask"),
        ):
            self.assertEqual(run.main(), 1)
        self.assertFalse(disposable[0].exists())
        raw = self.output.read_text()
        self.assertNotIn("private-marker", raw + self.stdout.getvalue())
        result = json.loads(raw)
        self.assertEqual(result["failure"], "network_timeout")
        self.assertEqual(result["cleanup"], "complete")
        self.assertEqual(result["stage"], "grant_web")
        self.assertEqual(result["local_save"], "saved")
        self.assertIn("network", result["timing_s"]["grant_web"])
        self.assertNotIn("grant_web", result["checks"])

    def test_retained_retry_requires_both_cli_events_even_on_connect_reset(self):
        lines = [
            b"error: forward interrupted\n",
            b"Host refused Open on the active session.\n",
            b"error: access denied\n",
        ]
        child = Mock()
        for connect in (ConnectionResetError, None):
            for output, code in (
                (lines, 1),
                (lines[1:], 1),
                (lines[::2], 1),
                (lines[2:], 1),
                (lines, 0),
                (lines[::-1], 1),
                ([], 1),
            ):
                child.returncode = code
                child.communicate.return_value = (b"", b"".join(output))
                with (
                    self.subTest(connect=connect, output=output, code=code),
                    patch.object(run, "dial", side_effect=connect) as dial,
                ):
                    dial.return_value.recv.return_value = b""
                    if output == lines and code == 1:
                        expected = "reset_at_connect" if connect else "connected"
                        self.assertEqual(run.retained_denial(child, None), expected)
                    else:
                        with self.assertRaisesRegex(run.CheckFailed, "retained_session_not_denied"):
                            run.retained_denial(child, None)
        for error in (ConnectionRefusedError, TimeoutError, OSError):
            with patch.object(run, "dial", side_effect=error), self.assertRaises(error):
                run.retained_denial(child, None)
        with patch.object(run, "dial") as dial, self.assertRaisesRegex(run.CheckFailed, "payload"):
            dial.return_value.recv.return_value = b"x"
            run.retained_denial(child, None)

    def test_read_timeout_on_a_connected_retry_is_not_a_denial(self):
        child = Mock(returncode=1)
        with patch.object(run, "dial") as dial, self.assertRaises(TimeoutError):
            dial.return_value.recv.side_effect = TimeoutError
            run.retained_denial(child, None)
        child.communicate.assert_not_called()

    def test_partial_readiness_cannot_block_for_the_rest_of_the_line(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as reader, os.fdopen(write_fd, "wb", buffering=0) as writer:
            writer.write(b"Listen")
            with (
                patch.object(run, "IO", 0.05),
                self.assertRaisesRegex(run.CheckFailed, "network_timeout"),
            ):
                run.wait_for_listener(reader)
            writer.write(b"wrong\n")
            with self.assertRaisesRegex(run.CheckFailed, "forward_not_ready"):
                run.wait_for_listener(reader)

    @contextmanager
    def simulated_forward(self, output):
        # Run the production pipe, readiness, and cleanup code. Only the child
        # executable is substituted so buffering errors remain observable.
        args, _ = self.report("client")
        launch = subprocess.Popen
        script = (
            "import os, time\n" + output + "\n"
            "os.write(2, b'error: forward interrupted\\nHost refused Open on the active session.\\nerror: access denied\\n')\n"
            "raise SystemExit(1)"
        )

        def child(command, **options):
            return launch([sys.executable, "-c", script], **options)

        with (
            patch.object(run.subprocess, "Popen", child),
            run.forward(args, web=(run.LOCAL, 13773)) as process,
        ):
            yield process

    def test_forward_rejects_stalled_or_trickled_readiness_with_one_deadline(self):
        for output in (
            "os.write(1, b'Listen')\ntime.sleep(1.5)\nos.write(1, b'ing.\\n')",
            "for byte in b'Listening.\\n':\n    os.write(1, bytes([byte]))\n    time.sleep(0.15)",
        ):
            with (
                self.subTest(output=output),
                patch.object(run, "IO", 1),
                self.assertRaisesRegex(run.CheckFailed, "network_timeout"),
                self.simulated_forward(output),
            ):
                self.fail("Incomplete readiness reached the application")

    def test_bytes_after_readiness_in_the_same_write_invalidate_denial(self):
        for reset in (ConnectionResetError, None):
            with (
                self.subTest(reset=reset),
                self.simulated_forward("os.write(1, b'Listening.\\nprivate-marker')") as child,
                patch.object(run, "dial", side_effect=reset) as dial,
            ):
                dial.return_value.recv.return_value = b""
                with self.assertRaisesRegex(run.CheckFailed, "retained_session_not_denied"):
                    run.retained_denial(child, None)
                self.assertEqual(child.returncode, 1)

    def test_private_cli_diagnostic_after_a_vote_cannot_trigger_reissue(self):
        args, report = self.report("client")
        result = subprocess.CompletedProcess(
            [],
            1,
            b"",
            b"error: the connection was lost after you approved. Nothing was saved here, "
            b"but the other device may have saved this one. private-marker",
        )
        with (
            patch("builtins.open", return_value=io.BytesIO()),
            patch.object(run.termios, "tcgetattr", return_value=[]),
            patch.object(run.termios, "tcsetattr"),
            patch.object(run, "wait_for_input", return_value=result) as command,
            self.assertRaisesRegex(run.CheckFailed, "pairing_unconfirmed"),
        ):
            run.pair_devices(args, report)
        self.assertEqual(command.call_count, 1)
        self.assertNotIn("private-marker", report.stream.getvalue() + self.stdout.getvalue())
        self.assertEqual(report.data["peer_save"], "unknown")

    def test_local_save_never_infers_success_from_a_peer_row_or_wrong_schema(self):
        with chdir(self.root):
            self.assertEqual(run.local_save("client"), "not_created")
            Path("client").mkdir()
            with closing(run.sqlite3.connect("client/host.sqlite")) as db:
                db.executescript("""
                    PRAGMA user_version = 5;
                    CREATE TABLE peers (label TEXT);
                    CREATE TABLE confirmed_peers (label TEXT);
                """)
                self.assertEqual(run.local_save("client"), "not_saved")
                db.execute("INSERT INTO peers VALUES ('private-marker')")
                db.commit()
                self.assertEqual(run.local_save("client"), "unknown")
                db.execute("INSERT INTO confirmed_peers VALUES ('private-marker')")
                db.commit()
                self.assertEqual(run.local_save("client"), "saved")
                db.execute("PRAGMA user_version = 4")
                self.assertEqual(run.local_save("client"), "unknown")

    def test_terminal_hangup_preserves_final_status_on_both_roles(self):
        for role in ("client", "host"):
            args, _ = self.report(role)
            args.preflight = False
            args.report = self.root / (role + ".json")

            class DeadTerminal:
                def fileno(self):
                    raise OSError("private-marker")

                def write(self, data):
                    raise OSError("private-marker")

            def disconnect(args, report):
                report.stage("pairing")
                sys.stdout = DeadTerminal()
                raise KeyboardInterrupt

            with (
                self.subTest(role=role),
                redirect_stdout(io.StringIO()),
                patch.object(run, "arguments", return_value=args),
                patch.object(run, "preflight", return_value={}),
                patch.object(run, "run_" + role, disconnect),
                patch.object(run, "local_save", return_value="not_saved"),
                patch.object(run.desktop, "mac_store", nullcontext),
                patch.object(run.pairing, "private_store", nullcontext),
                patch.object(run.signal, "signal"),
                patch.object(run.os, "umask"),
            ):
                self.assertEqual(run.main(), 130)
            raw = args.report.read_text()
            self.assertNotIn("private-marker", raw)
            result = json.loads(raw)
            self.assertEqual(result["cleanup"], "complete")
            self.assertEqual(result["status"], "interrupted")
            self.assertEqual(result["failure"], "cancelled")
            self.assertEqual(result["local_save"], "not_saved")

    def test_disposal_error_keeps_original_errno_and_exit_status(self):
        for index, (failure, cleanup, expected_exit, expected_code) in enumerate(
            (
                (OSError(61, "private-marker"), OSError(66, "private-marker"), 1, "system_error"),
                (OSError(61, "private-marker"), SystemExit("private-marker"), 1, "system_error"),
                (KeyboardInterrupt(), OSError(66, "private-marker"), 130, "cancelled"),
            )
        ):
            args, _ = self.report("host")
            args.preflight = False
            args.report = self.root / f"cleanup-{index}.json"

            @contextmanager
            def store(cleanup=cleanup):
                yield
                raise cleanup

            with (
                self.subTest(case=index),
                patch.object(run, "arguments", return_value=args),
                patch.object(run, "preflight", return_value={}),
                patch.object(run, "run_host", side_effect=failure),
                patch.object(run.desktop, "mac_store", store),
                patch.object(run.pairing, "private_store", store),
                patch.object(run.signal, "signal"),
                patch.object(run.os, "umask"),
            ):
                self.assertEqual(run.main(), expected_exit)
            raw = args.report.read_text()
            self.assertNotIn("private-marker", raw)
            result = json.loads(raw)
            self.assertEqual(result["failure"], expected_code)
            self.assertEqual(result["stage"], "setup")
            self.assertEqual(result["status"], "failed" if expected_exit == 1 else "interrupted")
            self.assertEqual(result.get("errno"), 61 if expected_exit == 1 else None)
            self.assertEqual(result["cleanup"], "unconfirmed")

    def test_duplicate_termination_signals_leave_cleanup_and_ctrl_c_available(self):
        # Exercise real signal handling without changing the test runner's handlers.
        script = """
import signal
import run
original = signal.getsignal(signal.SIGINT)
for sig in (signal.SIGHUP, signal.SIGTERM):
    signal.signal(sig, run.interrupt_once)
try:
    signal.raise_signal(signal.SIGHUP)
except KeyboardInterrupt:
    signal.raise_signal(signal.SIGHUP)
    signal.raise_signal(signal.SIGTERM)
    assert signal.getsignal(signal.SIGINT) == original
else:
    raise AssertionError("First hangup was ignored")
"""
        subprocess.run([sys.executable, "-B", "-c", script], cwd=run.HERE, check=True, timeout=10)

    def test_installed_handlers_protect_store_and_directory_disposal(self):
        outcomes = (
            ("success", 0, "passed", None),
            ("interrupt", 130, "interrupted", "cancelled"),
            ("failure", 1, "failed", "system_error"),
            ("signal", 130, "interrupted", "cancelled"),
        )
        for role in ("host", "client"):
            for name in ("SIGHUP", "SIGTERM"):
                for point in ("store", "directory"):
                    for outcome, code, status, failure in outcomes:
                        case = f"{role}-{name}-{point}-{outcome}"
                        with self.subTest(case=case):
                            report = self.root / f"{case}.json"
                            child = subprocess.run(
                                [
                                    sys.executable,
                                    "-B",
                                    "-c",
                                    "from test_run import cleanup_fixture; raise SystemExit(cleanup_fixture())",
                                    role,
                                    outcome,
                                    point,
                                    name,
                                    report,
                                ],
                                cwd=run.HERE,
                                capture_output=True,
                                timeout=10,
                                check=False,
                            )
                            self.assertTrue(report.with_suffix(".directory").exists())
                            root = Path(report.with_suffix(".directory").read_text())
                            self.assertFalse(root.exists(), "Disposable directory remains")
                            self.assertFalse(report.with_suffix(".store").exists(), "Store remains")
                            self.assertEqual(child.returncode, code)
                            self.assertEqual(child.stderr, b"")
                            raw = report.read_bytes()
                            self.assertNotIn(b"private-marker", raw + child.stdout)
                            result = json.loads(raw)
                            self.assertEqual(result["cleanup"], "complete")
                            self.assertEqual(result["status"], status)
                            self.assertEqual(result.get("failure"), failure)
                            self.assertEqual(
                                result.get("errno"), 28 if outcome == "failure" else None
                            )

    def test_cancellation_allows_cli_cleanup_but_bounds_a_stuck_child(self):
        for stuck in (False, True):
            _, report = self.report("host")
            child = MagicMock()
            child.__enter__.return_value = child
            child.poll.side_effect = [None, None if stuck else 0]
            late = subprocess.TimeoutExpired("private-marker", 1) if stuck else (b"", b"")
            child.communicate.side_effect = [KeyboardInterrupt(), late]
            with (
                self.subTest(stuck=stuck),
                patch.object(run.subprocess, "Popen", return_value=child),
                patch.object(run.termios, "tcgetattr", return_value=[0, 0, 0, run.termios.ECHO]),
                self.assertRaises(KeyboardInterrupt),
            ):
                run.wait_for_input([], Mock(), report, run.IO, pairing_command=True)
            child.send_signal.assert_called_once_with(run.signal.SIGINT)
            child.communicate.assert_called_with(timeout=1)
            self.assertEqual(child.kill.called, stuck)

    def test_peer_wait_and_command_wait_have_distinct_timeouts(self):
        _, report = self.report("host")
        target = Mock()
        target.accept.side_effect = TimeoutError
        with self.assertRaisesRegex(run.CheckFailed, "peer_timeout"):
            run.accept(target, "code", report)
        target.settimeout.assert_called_once_with(run.PEER_IO)
        self.assertIn("peer_wait", report.data["timing_s"]["preflight"])
        child = Mock()
        error = subprocess.TimeoutExpired("private-marker", run.IO)
        child.communicate.side_effect = error
        with (
            patch.object(run, "dial", side_effect=ConnectionResetError),
            self.assertRaisesRegex(run.CheckFailed, "network_timeout"),
        ):
            run.retained_denial(child, None)
        self.assertEqual(run.failure_code(error, "unpair"), "command_timeout")

    def test_wrong_code_reissues_without_passing_code_or_host_flag(self):
        args, report = self.report("client")
        with (
            patch.object(run, "local_save", return_value="not_saved"),
            patch.object(run, "cli", side_effect=[run.CheckFailed("wrong_code"), b""]) as command,
        ):
            run.pair_devices(args, report)
        self.assertEqual(command.call_count, 2)
        for invocation in command.call_args_list:
            self.assertEqual(invocation.args[1:4], ("pair", "join", "laptop"))
            self.assertNotIn("--host", invocation.args)
            self.assertNotIn("--address", invocation.args)
        self.assertEqual(report.data["pairing_attempts"][0]["local_save"], "not_saved")
        self.assertEqual(report.data["grant_poll_failures"], {})

    def test_rehearsal_keeps_only_redacted_failure_and_never_overwrites(self):
        reports = self.root / "private-marker"
        command = [
            sys.executable,
            "-B",
            run.HERE / "rehearse.py",
            "--reports",
            reports,
            "--exe",
            self.root / "unbuilt-private-marker",
        ]
        original = None
        for attempt in range(2):
            cmd = subprocess.run(command, capture_output=True, timeout=15, check=False)
            self.assertEqual(cmd.returncode, 1)
            host = reports / "host.json"
            raw = host.read_bytes()
            self.assertNotIn(b"private-marker", raw + cmd.stdout + cmd.stderr)
            self.assertEqual(host.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(raw)["failure"], "build_desktop_first")
            self.assertFalse((reports / "client.json").exists())
            if attempt == 0:
                original = raw
            self.assertEqual(raw, original)

    def test_archive_tree_is_distinct_from_base_revision(self):
        with (
            patch.object(run, "ROOT", self.root),
            patch.object(run, "HERE", self.root / "lab/physical"),
        ):
            for name in (
                "Cargo.lock",
                "crates/portchime/Cargo.toml",
                "crates/portchime/src/enrollment/words.txt",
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
