"""Count loopback traffic from a designated phone or rehearse with a local client."""

import argparse
import json
import select
import socket
import socketserver
import sys
import threading
import time
from collections import Counter
from contextlib import contextmanager

from httptools import HttpParserUpgrade, HttpResponseParser
from isolated import (
    HOST,
    T3,
    CheckFailed,
    check,
    exchange,
    main,
    private_home,
    request,
    websocket,
)

SCOPES = ("orchestration:read", "access:read")


class FrameProbe:
    """Observe one complete, nonempty data frame without retaining the payload."""

    def __init__(self, *, masked):
        self.masked = masked
        self.header = bytearray()
        self.remaining = 0
        self.data = False
        self.seen = None

    def feed(self, chunk):
        # Read only the opcode and length (at most ten bytes). Count the
        # masking key and payload as they pass, including across TCP reads.
        pos = 0
        while pos < len(chunk) and self.seen is None:
            if self.remaining:
                consumed = min(self.remaining, len(chunk) - pos)
                self.remaining -= consumed
                pos += consumed
                if not self.remaining and self.data:
                    self.seen = True
                continue

            self.header.append(chunk[pos])
            pos += 1
            if len(self.header) < 2:
                continue
            first, second = self.header[:2]
            opcode = first & 0x0F
            size = second & 0x7F
            if bool(second & 0x80) != self.masked or opcode not in (1, 2, 9, 10):
                self.seen = False
                break
            if opcode in (9, 10) and (size > 125 or not first & 0x80):
                self.seen = False
                break
            if size >= 126:
                if len(self.header) < (4 if size == 126 else 10):
                    continue
                size = int.from_bytes(self.header[2:], "big")
            self.data = opcode in (1, 2) and size > 0
            self.remaining = size + (4 if self.masked else 0)
            self.header.clear()
        return self.seen is True


class Observer(socketserver.BaseRequestHandler):
    def handle(self):
        self.counts = self.server.counts
        try:
            with socket.create_connection((HOST, self.server.target), timeout=5) as upstream:
                self.forward(upstream)
        except OSError:
            # A force-stop may reset either leg mid-copy.
            return

    def on_headers_complete(self):
        if 200 <= self.parser.get_status_code() < 300:
            self.counts["http_2xx"] += 1

    def forward(self, upstream):
        client = self.request
        counts = self.counts
        self.parser = HttpResponseParser(self)
        probes = {"client_bytes": FrameProbe(masked=True), "server_bytes": FrameProbe(masked=False)}

        def observe(direction, data):
            if direction in probes and probes[direction].feed(data):
                del probes[direction]
                if not probes:
                    counts["exchanges"] += 1
            counts[direction] += len(data)

        while True:
            ready, _, _ = select.select([client, upstream], [], [], 90)
            if not ready:
                return
            for source in ready:
                chunk = source.recv(16384)
                if not chunk:
                    return
                if source is client:
                    if self.parser is None:
                        observe("client_bytes", chunk)
                    upstream.sendall(chunk)
                    continue

                # A client can reuse a connection for its upgrade. The
                # HTTP parser skips bodies and reports the offset of any
                # WebSocket bytes coalesced with the 101 response.
                if self.parser is None:
                    observe("server_bytes", chunk)
                else:
                    try:
                        self.parser.feed_data(chunk)
                    except HttpParserUpgrade as upgrade:
                        check(self.parser.get_status_code() == 101, "unexpected protocol switch")
                        self.parser = None
                        counts["upgrades"] += 1
                        observe("server_bytes", chunk[upgrade.args[0] :])
                client.sendall(chunk)


class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def process_request(self, request, client_address):
        with self.idle:
            self.active += 1
            self.counts["accepts"] += 1
        super().process_request(request, client_address)

    def shutdown_request(self, request):
        super().shutdown_request(request)
        with self.idle:
            self.active -= 1
            self.idle.notify_all()

    def next_phase(self, timeout=5):
        with self.idle:
            check(
                self.idle.wait_for(lambda: not self.active, timeout), "prior connections still open"
            )
            self.counts = Counter()

    def handle_error(self, request, client_address):
        self.counts["errors"] += 1


@contextmanager
def listen(target, port=0):
    with Proxy((HOST, port), Observer) as proxy:
        proxy.idle = threading.Condition()
        proxy.active = 0
        proxy.counts = Counter()
        proxy.target = target
        proxy.port = proxy.server_address[1]
        worker = threading.Thread(target=proxy.serve_forever, daemon=True)
        worker.start()
        try:
            yield proxy
        finally:
            proxy.shutdown()
            worker.join()


def verify(phase, counts):
    print(
        phase,
        *(
            f"{key}={counts[key]}"
            for key in (
                "accepts",
                "http_2xx",
                "upgrades",
                "exchanges",
                "client_bytes",
                "server_bytes",
            )
        ),
    )
    check(not counts["errors"], "observer error")
    if phase == "removed":
        check(not counts["accepts"], "unexpected connection without mapping")
    else:
        check(
            all(
                counts[key] > 0
                for key in ("http_2xx", "upgrades", "exchanges", "client_bytes", "server_bytes")
            ),
            "missing traffic",
        )


def ping(port, token):
    with websocket(port, token) as ws:
        ws.send(json.dumps({"_tag": "Ping"}))
        check(json.loads(ws.recv(timeout=5))["_tag"] == "Pong", "missing T3 response")


def rehearse(app):
    # The closed host listener models an unavailable route. Only the
    # physical test can detect another route selected by the Android app.
    with listen(app.port) as proxy:
        port = proxy.port
        token = exchange(port, app.credential(*SCOPES), *SCOPES)
        ping(port, token)
        verify("paired", proxy.counts)
        proxy.next_phase()
        ping(port, token)
        verify("reconnected", proxy.counts)
    try:
        request(port, "/.well-known/t3/environment")
    except ConnectionRefusedError:
        print("removed connection refused")
    else:
        raise CheckFailed("closed listener accepted a request")
    with listen(app.port, port) as proxy:
        ping(port, token)
        verify("restored", proxy.counts)
    print("PASS local client only. Physical phone check remains open.")


def physical(app):
    check(sys.stdin.isatty() and sys.stdout.isatty(), "use a private terminal")
    with listen(app.port) as proxy:
        print(f"On the designated test phone only, map tcp:13773 to tcp:{proxy.port}.")
        input("Confirm the new mapping and press Return for the pairing code. ")
        with open("/dev/tty", "w") as terminal:
            print("Pair at http://127.0.0.1:13773 using", app.credential(*SCOPES), file=terminal)
        input("Open the disposable project, confirm it is online, then press Return. ")
        verify("paired", proxy.counts)
        for phase, action in [("cold", "keep"), ("removed", "remove"), ("restored", "restore")]:
            input(f"Force-stop T3 and {action} the mapping. Press Return before launching. ")
            proxy.next_phase()
            print("Launch T3 without pairing again.")
            if phase == "removed":
                input("Press Return once T3 is open to begin the 15-second check. ")
                time.sleep(15)
                input("Confirm the environment is unreachable, then press Return. ")
            else:
                input("Confirm the same project is online, then press Return. ")
            verify(phase, proxy.counts)


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phone", action="store_true", help="guide the private USB test")
    args = parser.parse_args()
    with private_home() as root, T3(root).running() as app:
        if args.phone:
            try:
                physical(app)
            finally:
                print("Remove any mapping created for this test and forget the lab environment.")
        else:
            rehearse(app)


if __name__ == "__main__":
    main(run)
