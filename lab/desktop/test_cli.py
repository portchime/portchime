import sys
import unittest

from lab.desktop import cli


class CommandTests(unittest.TestCase):
    def test_local_denial_cannot_stand_in_for_a_host_reply(self):
        for prefix in (b"", b"error: forward interrupted\n"):
            with self.assertRaisesRegex(SystemExit, "host denial"):
                cli.check_host_denial(1, b"", prefix + b"error: access denied\n")
            cli.check_host_denial(
                1, b"", prefix + b"Host refused Open on the active session.\nerror: access denied\n"
            )

    def test_empty_and_code_only_lists(self):
        self.assertEqual(cli.listing(b""), {})
        service = "1" * 32
        grant = "2" * 32
        line = f"code {service} {grant}\n".encode()
        self.assertEqual(cli.listing(line), {"code": (service, grant)})
        with self.assertRaisesRegex(SystemExit, "Duplicate service"):
            cli.listing(line + line)

    def test_malformed_listing_is_not_an_empty_list(self):
        with self.assertRaisesRegex(SystemExit, "^Invalid service list$"):
            cli.listing(b"private output\n")

    def test_unexpected_output_is_private_and_child_is_reaped(self):
        script = "import time\nprint('private output', flush=True)\ntime.sleep(20)"
        with (
            self.assertRaisesRegex(SystemExit, "^Unexpected startup response$"),
            cli.child([sys.executable, "-c", script]) as process,
        ):
            cli.ready(process, b"Listening.\n")
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)
