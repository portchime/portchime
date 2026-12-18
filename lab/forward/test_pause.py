"""Verify that the paused reader check reports every row and always ends."""

import io
import signal
import socket
import struct
import sys
import threading
import time
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import pause
import run
import stalled
from run import LOCAL


class Relay:
    """Stand in for a forward that carries some connections and wedges on others."""

    def __init__(self, target, actions):
        self.listener = socket.create_server((LOCAL, 0))
        self.port = self.listener.getsockname()[1]
        self.target, self.actions, self.sockets = target, actions, []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        for action in self.actions:
            source = self.listener.accept()[0]
            sink = socket.create_connection((LOCAL, self.target))
            self.sockets += [source, sink]
            if action == "carry":
                threading.Thread(target=self.carry, args=(source, sink)).start()
            elif action == "truncate":
                # Ends a partial payload as if it were complete.
                sink.sendall(source.recv(1024, socket.MSG_WAITALL))
                sink.shutdown(socket.SHUT_WR)
            elif action == "reset":
                sink.sendall(source.recv(1024, socket.MSG_WAITALL))
                linger = struct.pack("ii", 1, 0)
                sink.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                sink.close()

    @staticmethod
    def carry(source, sink):
        while chunk := source.recv(1 << 16):
            sink.sendall(chunk)
        sink.shutdown(socket.SHUT_WR)

    def close(self):
        for sock in [self.listener, *self.sockets]:
            sock.close()


class PausedReaderCheck(unittest.TestCase):
    def setUp(self):
        # A check that never returns cannot fail an assertion about its own
        # duration, so let the kernel end it.
        signal.alarm(20)
        self.addCleanup(signal.alarm, 0)

    def status(self, **results):
        """Return the exit status for one forwarded row with each result."""
        row = {"direct": Counter(complete=1), **results}

        def route(name):
            return lambda *_: (["row"], row[name])

        with (
            patch.object(pause, "direct", route("direct")),
            patch.object(pause, "forward", lambda side, *_: route(side)()),
            patch.object(sys, "argv", ["pause.py", "--sizes", "1"]),
            redirect_stdout(io.StringIO()),
        ):
            try:
                pause.main()
            except RuntimeError:
                return 1
            except SystemExit as error:
                return error.code
            return 0

    def test_only_short_payloads_have_their_own_exit_status(self):
        complete = Counter(complete=1)
        self.assertEqual(self.status(app=complete, target=complete), 0)
        short = Counter(short=1)
        self.assertEqual(self.status(app=complete, target=short), pause.SHORT)
        for name in ("corrupt", "stuck", "failed"):
            with self.subTest(name):
                other = Counter({name: 1})
                self.assertEqual(self.status(app=short, target=other), 1)
        self.assertEqual(self.status(direct=short, app=complete, target=complete), 1)

    def check(self, actions, size):
        with socket.create_server((LOCAL, 0)) as listener:
            listener.settimeout(5)
            relay = Relay(listener.getsockname()[1], actions)
            self.addCleanup(relay.close)
            payloads = [b"p" * size] * len(actions)
            start = time.monotonic()
            result = pause.case("app", payloads, 0.4, 0.5, relay.port, listener)
            self.assertLess(time.monotonic() - start, 5)
            return result

    def test_a_wedged_route_keeps_the_finished_rows_and_releases_its_sender(self):
        lines, totals = self.check(["carry", "wedge", "carry"], 16 << 20)
        self.assertEqual(totals, {"complete": 2, "stuck": 1})
        self.assertIn("complete.", lines[0])
        self.assertIn("then timeout", lines[1])
        self.assertNotIn("sender closed", lines[1])
        self.assertIn("complete.", lines[2])

    def test_a_route_that_fails_to_open_still_releases_its_senders(self):
        with socket.create_server((LOCAL, 0)) as listener:
            listener.settimeout(0.5)
            relay = Relay(listener.getsockname()[1], ["wedge"])
            self.addCleanup(relay.close)
            payloads = [b"p" * (16 << 20)] * 2
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                pause.case("app", payloads, 30, 30, relay.port, listener)
            self.assertLess(time.monotonic() - start, 5)

    def test_a_timeout_and_a_reset_after_a_completed_send_differ(self):
        lines, totals = self.check(["wedge", "reset"], 4096)
        self.assertEqual(totals, {"stuck": 1, "short": 1})
        for line in lines:
            self.assertIn("sender closed", line)
        self.assertIn("Read 0 of 4096, then timeout", lines[0])
        self.assertIn("Read 1024 of 4096, then reset", lines[1])

    def test_a_truncated_payload_with_a_clean_end_is_corrupt(self):
        _, totals = self.check(["truncate"], 4096)
        self.assertEqual(totals, {"corrupt": 1})

    def test_results_keep_failures_apart(self):
        for arguments, expected in (
            (("closed", 4, 4, "clean EOF"), "complete"),
            (("closed", 4, 4, "reset"), "complete"),
            (("closed", 3, 4, "reset"), "short"),
            (("closed", 4, 4, "timeout"), "stuck"),
            (("BrokenPipeError", 0, 4, "reset"), "failed"),
            (("BrokenPipeError", 3, 4, "clean EOF"), "corrupt"),
            (("closed", 4, 4, "mismatch"), "corrupt"),
        ):
            with self.subTest(arguments):
                self.assertEqual(pause.classify(*arguments), expected)

    def test_local_pair_rejects_premature_runner_exit(self):
        class FakeProcess:
            def __init__(self, code):
                self.code = code

            def poll(self):
                return self.code

        class FakePipe:
            def __init__(self, replies, code):
                self.replies = iter(replies)
                self.process = FakeProcess(code)
                self.sent = []
                self.finished = False

            def read(self, timeout=45):
                return next(self.replies)

            def send(self, text):
                self.sent.append(text)

            def expect(self, expected, timeout=45):
                actual = self.read(timeout)
                if actual != expected:
                    raise RuntimeError("unexpected lab state")

            def finish(self, timeout=45):
                self.finished = True

        def fake_context(pipe):
            class CM:
                def __enter__(self):
                    return pipe

                def __exit__(self, *exc):
                    return False

            return CM()

        host_pipe = FakePipe(["host-id", "127.0.0.1:1", run.DIRECT, "Rejected 0"], None)
        client_pipe = FakePipe(["client-id", f"{run.DIRECT} 9999"], 0)
        pipes = iter([host_pipe, client_pipe])
        with (
            patch.object(run, "process", lambda _: fake_context(next(pipes))),
            self.assertRaisesRegex(RuntimeError, "client process exited early"),
        ):
            with run.local_pair():
                pass

        # Explicit allow_exit permits only the named killed role (used by crash.py).
        host_pipe = FakePipe(["host-id", "127.0.0.1:1", run.DIRECT, "Rejected 0"], None)
        client_pipe = FakePipe(["client-id", f"{run.DIRECT} 9999"], -9)
        pipes = iter([host_pipe, client_pipe])
        with patch.object(run, "process", lambda _: fake_context(next(pipes))):
            with run.local_pair(allow_exit="client"):
                pass
        self.assertTrue(host_pipe.finished)
        self.assertFalse(client_pipe.finished)

    def test_premature_runner_exit_in_pause_exits_1_not_short(self):
        def failing_forward(side, *_):
            if side == "app":
                return ["row"], Counter(short=1)
            raise RuntimeError("host process exited early")

        with (
            patch.object(pause, "direct", lambda *_: (["row"], Counter(complete=1))),
            patch.object(pause, "forward", failing_forward),
            patch.object(sys, "argv", ["pause.py", "--sizes", "1"]),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(RuntimeError):
                pause.main()

    def test_stalled_exit_status_separates_occupied_from_errors(self):
        with (
            patch.object(stalled, "reset", side_effect=[False, False]),
            patch.object(stalled, "cancel", side_effect=[None, None]),
            patch.object(sys, "argv", ["stalled.py"]),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as exited:
                stalled.main()
            self.assertEqual(exited.exception.code, stalled.OCCUPIED)

        with (
            patch.object(stalled, "reset", side_effect=[False, RuntimeError("clean EOF")]),
            patch.object(stalled, "cancel", side_effect=[None, None]),
            patch.object(sys, "argv", ["stalled.py"]),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(RuntimeError):
                stalled.main()


if __name__ == "__main__":
    unittest.main()
