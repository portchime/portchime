"""Negative controls for the compatibility checks, without a device or service."""

import contextlib
import os
import signal
import socket
import subprocess
import time
import unittest
from pathlib import Path

from isolated import HOST, LAB, CheckFailed, environment, private_home, sandbox, service
from phone import FrameProbe, listen


class FrameProbeTests(unittest.TestCase):
    def test_incomplete_frames_and_close_cannot_prove_traffic(self):
        for wire in (b"\x81", b"\x82\x04abc", b"\x88\x00", b"\x81\x00"):
            with self.subTest(wire=wire):
                probe = FrameProbe(masked=False)
                self.assertFalse(probe.feed(wire))

    def test_mask_direction_is_checked(self):
        self.assertFalse(FrameProbe(masked=True).feed(b"\x81\x01x"))
        self.assertFalse(FrameProbe(masked=False).feed(b"\x81\x81abcdx"))

    def test_control_frames_before_data(self):
        wire = b"\x89\x01a\x8a\x00\x81\x01x"
        self.assertTrue(FrameProbe(masked=False).feed(wire))
        probe = FrameProbe(masked=True)
        for n in b"\x8a\x80abcd\x81\x81abcd":
            self.assertFalse(probe.feed(bytes([n])))
        self.assertTrue(probe.feed(b"x"))

    def test_extended_payload_must_arrive_in_full(self):
        for size, marker, width in ((126, 126, 2), (65536, 127, 8)):
            with self.subTest(size=size):
                probe = FrameProbe(masked=False)
                self.assertFalse(probe.feed(bytes([0x82, marker]) + size.to_bytes(width, "big")))
                self.assertFalse(probe.feed(bytes(size - 1)))
                self.assertTrue(probe.feed(b"x"))


class CleanupTests(unittest.TestCase):
    def test_provider_outliving_server_is_stopped(self):
        with private_home() as home:
            ready = home / "project" / "ready"
            # The helper ignores shutdown and outlives the shell. Its
            # own deadline bounds the test even if cleanup regresses.
            process = None
            try:
                with service(
                    ["/bin/sh", "-c", """(trap '' TERM && touch ready && exec sleep 10) & wait"""],
                    home,
                ) as process:
                    for _ in range(100):
                        if ready.exists():
                            break
                        time.sleep(0.02)
                    self.assertTrue(ready.exists())
                with self.assertRaises(ProcessLookupError):
                    os.killpg(process.pid, 0)
            finally:
                if process is not None:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)


class ProxyTests(unittest.TestCase):
    def test_keep_alive_upgrade_and_cold_restart(self):
        with socket.socket() as target:
            target.bind((HOST, 0))
            target.settimeout(3)
            target.listen()
            with listen(target.getsockname()[1]) as proxy:
                with (
                    socket.create_connection((HOST, proxy.port), timeout=3) as client,
                    target.accept()[0] as server,
                ):
                    server.settimeout(3)
                    with self.assertRaises(CheckFailed):
                        proxy.next_phase(timeout=0)
                    # A status line inside a response body cannot
                    # establish an upgrade, even on a reused socket.
                    body = b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
                    reply = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    upgrade = (
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                    )
                    with client.makefile("rb") as incoming, server.makefile("rb") as outgoing:
                        for part in (reply + body, upgrade[:6], upgrade[6:] + b"\x81\x01x"):
                            server.sendall(part)
                            self.assertEqual(incoming.read(len(part)), part)
                        frame = b"\x81\x81abcdx"
                        client.sendall(frame)
                        self.assertEqual(outgoing.read(len(frame)), frame)
                    self.assertEqual(proxy.counts["http_2xx"], 1)
                    self.assertEqual(proxy.counts["upgrades"], 1)
                    self.assertEqual(proxy.counts["exchanges"], 1)
                    self.assertEqual(proxy.counts["server_bytes"], 3)
                proxy.next_phase()
                self.assertFalse(proxy.counts)


class IsolationTests(unittest.TestCase):
    def test_sandbox_denies_sibling_files_and_non_loopback_connect(self):
        # Both paths must resolve without the sandbox. Otherwise a missing
        # alias could pass for enforcement. No personal file is inspected.
        with private_home() as root, private_home() as sibling:
            canary = sibling / "canary"
            canary.write_bytes(b"fixture")
            alias = Path("/System/Volumes/Data") / canary.relative_to("/")
            self.assertTrue(canary.samefile(alias))
            code = """
import errno
import socket
import sys
from pathlib import Path

Path("inside").touch()
for name in sys.argv[1:]:
    try:
        Path(name).read_bytes()
    except PermissionError:
        continue
    raise SystemExit(1)
try:
    Path(sys.argv[1]).with_name("outside").touch()
except PermissionError:
    pass
else:
    raise SystemExit(2)
with socket.socket() as sock:
    sock.setblocking(False)
    if sock.connect_ex(("192.0.2.1", 9)) != errno.EPERM:
        raise SystemExit(3)
"""
            result = subprocess.run(
                [
                    *sandbox(root, LAB / ".scratch/t3"),
                    "/usr/bin/python3",
                    "-B",
                    "-c",
                    code,
                    canary,
                    alias,
                ],
                env=environment(root),
                cwd=root / "project",
                capture_output=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0)
            self.assertTrue((root / "project/inside").exists())
            self.assertFalse((sibling / "outside").exists())
