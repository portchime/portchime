"""Check the retained-listener retry in both loopback runners."""

import select
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from lab.desktop import cli

# The CI runner also runs as a script with its sibling modules on the path.
with patch.object(sys, "path", [str(Path(__file__).resolve().parents[2] / "ci"), *sys.path]):
    import desktop


LISTENER = ("127.0.0.1", 12345)
REFUSAL = b"Host refused Open on the active session.\nerror: access denied\n"
PROOF = b"error: forward interrupted\n" + REFUSAL


class RetainedListenerTests(unittest.TestCase):
    def test_stalled_prefix_times_out_while_the_writer_is_alive(self):
        script = "import os, time\nos.write(1, b'Listen')\ntime.sleep(2)"
        with subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE) as writer:
            try:
                self.assertTrue(select.select([writer.stdout], [], [], 5)[0])
                with patch.object(desktop, "LIMIT", 0.05), self.assertRaisesRegex(SystemExit, "timed out"):
                    desktop.wait_for_listener(writer.stdout)
                self.assertIsNone(writer.poll())
            finally:
                writer.kill()

    def test_partial_reads_share_one_deadline(self):
        stdout = Mock()
        with (
            patch.object(desktop.time, "monotonic", side_effect=[0, 1, 3]),
            patch.object(select, "select", return_value=([stdout], [], [])) as ready,
            patch.object(desktop.os, "read", side_effect=[b"Listen", b"ing.\n"]),
        ):
            desktop.wait_for_listener(stdout)
        self.assertEqual([c.args[3] for c in ready.call_args_list], [desktop.LIMIT - 1, desktop.LIMIT - 3])

    def test_startup_read_cannot_hide_extra_output_from_the_ci_runner(self):
        # The startup line and unexpected output must arrive in the same write.
        script = (
            "import os\n"
            "os.write(1, b'Listening.\\nunexpected\\n')\n"
            f"os.write(2, {PROOF!r})\n"
            "raise SystemExit(1)"
        )
        launch = subprocess.Popen

        def forward_process(args, **options):
            return launch([sys.executable, "-c", script], **options)

        target = Mock()
        target.accept.return_value = MagicMock(), LISTENER
        with (
            patch.object(subprocess, "Popen", side_effect=forward_process),
            patch.object(socket, "create_connection", side_effect=[MagicMock(), ConnectionResetError]),
            desktop.forward("cli", "route", ("service", "grant"), target) as (_, process),
            self.assertRaisesRegex(SystemExit, "Expected interruption"),
        ):
            desktop.denied_retry(LISTENER, process)

    def test_reset_during_connect_or_read_with_host_denial(self):
        for runner in (cli, desktop):
            for phase in ("connect", "read"):
                with self.subTest(runner=runner.__name__, phase=phase):
                    process = Mock(returncode=1)
                    process.communicate.return_value = b"", PROOF
                    with patch.object(socket, "create_connection") as connect:
                        if phase == "connect":
                            connect.side_effect = ConnectionResetError
                        else:
                            retry = connect.return_value.__enter__.return_value
                            retry.recv.side_effect = ConnectionResetError
                        runner.denied_retry(LISTENER, process)
                        connect.assert_called_once_with(LISTENER, runner.LIMIT)
                    process.communicate.assert_called_once_with(timeout=runner.LIMIT)

    def test_reset_alone_does_not_prove_denial(self):
        for runner in (cli, desktop):
            for status, out, err in (
                (1, b"", b"error: access denied\n"),
                (1, b"", b"error: forward interrupted\nerror: access denied\n"),
                (1, b"", REFUSAL),
                (1, b"", b"error: forward interrupted\n"),
                (1, b"unexpected", PROOF),
                (0, b"", PROOF),
            ):
                process = Mock(returncode=status)
                process.communicate.return_value = out, err
                with (
                    self.subTest(runner=runner.__name__, status=status, out=out, err=err),
                    patch.object(socket, "create_connection", side_effect=ConnectionResetError),
                    self.assertRaises(SystemExit),
                ):
                    runner.denied_retry(LISTENER, process)

    def test_unavailable_listener_and_silent_socket_still_fail(self):
        for runner in (cli, desktop):
            process = Mock(returncode=1)
            process.communicate.return_value = b"", PROOF
            for error in (ConnectionRefusedError, socket.timeout):
                with patch.object(socket, "create_connection", side_effect=error), self.assertRaises(error):
                    runner.denied_retry(LISTENER, process)
            retry = MagicMock()
            retry.__enter__.return_value.recv.side_effect = socket.timeout
            with (
                patch.object(socket, "create_connection", return_value=retry),
                self.assertRaises(socket.timeout),
            ):
                runner.denied_retry(LISTENER, process)

    def test_late_bytes_still_fail(self):
        for runner in (cli, desktop):
            process = Mock(returncode=1)
            process.communicate.return_value = b"", PROOF
            retry = MagicMock()
            retry.__enter__.return_value.recv.return_value = b"x"
            with (
                patch.object(socket, "create_connection", return_value=retry),
                self.assertRaises((RuntimeError, SystemExit)),
            ):
                runner.denied_retry(LISTENER, process)
