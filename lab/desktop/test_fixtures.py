import select
import socket
import unittest
from contextlib import closing

from lab.desktop.fixtures import Target, expect_closed, frame, marker


class FixtureTests(unittest.TestCase):
    def test_simultaneous_targets_and_distinct_receipts(self):
        with (
            closing(Target()) as code,
            closing(Target()) as web,
            code.connect() as ws,
            web.connect() as http,
        ):
            ws.upgrade()
            first = marker("code")
            second = marker("code")
            self.assertNotEqual(first, second)
            ws.echo(first)
            http.http(b"before", 1)
            ws.echo(second)
            http.http(b"after", 1)
            self.assertEqual(code.receipts, [(1, first), (1, second)])
            self.assertEqual(web.receipts, [(1, b"before"), (1, b"after")])
            code.check_accepts(1, 0)
            web.check_accepts(1, 0)

    def test_reconnected_http_200_fails_continuity(self):
        with closing(Target()) as web:
            with web.connect() as first:
                first.http(b"before", 1)
            with (
                web.connect() as replacement,
                self.assertRaisesRegex(RuntimeError, "replacement"),
            ):
                replacement.http(b"after", first.number)
            self.assertEqual(web.receipts, [(1, b"before"), (2, b"after")])
            web.check_accepts(2, 0)

    def test_live_websocket_fails_revocation(self):
        with closing(Target()) as code, code.connect() as ws:
            ws.upgrade()
            ws.echo(b"before")
            with self.assertRaisesRegex(RuntimeError, "data after revocation"):
                ws.check_revoked(marker("after"))

    def test_target_rejects_unmasked_frame(self):
        with closing(Target()) as code, code.connect() as ws:
            ws.upgrade()
            ws.client.sendall(b"\x82\x05wrong")
            with self.assertRaisesRegex(RuntimeError, "Unexpected fixture bytes"):
                ws.echo(b"right")
            self.assertEqual(code.receipts, [])

    def test_wrong_marker_never_enters_report(self):
        with closing(Target()) as code, code.connect() as ws:
            ws.upgrade()
            ws.client.sendall(frame(b"wrong"))
            with self.assertRaisesRegex(RuntimeError, "Unexpected marker"):
                ws.echo(b"right")
            self.assertEqual(code.receipts, [])

    def test_teardown_and_no_new_accept(self):
        with closing(Target()) as code, code.connect() as ws:
            ws.upgrade()
            ws.echo(b"before")
            ws.peer.shutdown(socket.SHUT_WR)
            ws.client.shutdown(socket.SHUT_WR)
            self.assertTrue(select.select([ws.peer], [], [], 1)[0])
            with self.assertRaisesRegex(RuntimeError, "before revocation"):
                ws.check_live()
            ws.check_revoked(marker("after"))
            self.assertEqual(code.receipts, [(1, b"before")])
            code.check_accepts(1, 0)

    def test_even_a_partial_frame_fails(self):
        with closing(Target()) as code, code.connect() as ws:
            ws.upgrade()
            ws.client.sendall(b"\x82")
            ws.client.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(RuntimeError, "data after revocation"):
                ws.check_revoked(marker("after"))

    def test_empty_connection_counts_as_an_accept(self):
        with closing(Target()) as web:
            socket.create_connection(web.address, 1).close()
            with self.assertRaisesRegex(RuntimeError, "saw 1"):
                web.check_accepts(0)

    def test_silence_is_not_teardown(self):
        with closing(Target()) as code, code.connect() as ws:
            ws.upgrade()
            ws.peer.settimeout(0.05)
            with self.assertRaises(socket.timeout):
                expect_closed(ws.peer)
