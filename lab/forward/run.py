"""Run the disposable client, host, and target with private setup pipes."""

import argparse
import ipaddress
import os
import resource
import secrets
import select
import socket
import statistics
import struct
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from benchmark import ACCEPTS, compare
from fixture import Target, exercise, http, partial, payload

DEFAULT = Path(__file__).resolve().parents[2] / "target/release/portchime-forward-lab"
RUNNER = os.getenv("PORTCHIME_LAB", str(DEFAULT))
DIRECT = "Direct X25519MLKEM768"
LOCAL = "127.0.0.1"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Pipe:
    def __init__(self, process):
        self.process = process

    def send(self, text):
        self.process.stdin.write((text + "\n").encode("ascii"))
        self.process.stdin.flush()

    def read(self, timeout=45):
        stream = self.process.stdout
        if not select.select([stream], [], [], timeout)[0]:
            raise TimeoutError("lab process timed out")
        line = stream.readline(512)
        require(line.endswith(b"\n"), "lab process stopped unexpectedly")
        return line.decode("ascii").rstrip()

    def expect(self, expected, timeout=45):
        require(self.read(timeout) == expected, "unexpected lab state")

    def finish(self, timeout=45):
        self.expect("Stopped", timeout)
        require(self.process.wait(timeout=10) == 0, "lab process failed")


@contextmanager
def process(command):
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
    ) as child:
        try:
            yield Pipe(child)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()


@contextmanager
def local_pair(*, allow_exit=None):
    """Start private runners with a test-owned listener for observing target sockets."""
    require(allow_exit in (None, "client", "host"), "invalid allow_exit role")
    with (
        socket.socket() as listener,
        process([RUNNER]) as host,
        process([RUNNER]) as client,
    ):
        listener.bind((LOCAL, 0))
        listener.listen(1024)
        listener.settimeout(10)
        host_id, client_id = host.read(), client.read()
        ids = f"{secrets.randbits(128)} {secrets.randbits(128)}"
        host.send(f"host {client_id} {LOCAL} {ids} {LOCAL}:{listener.getsockname()[1]}")
        client.send(f"client {host_id} {LOCAL} {ids} {host.read()}")
        route, port = client.read().rsplit(" ", 1)
        require(route == DIRECT, "client session")
        host.expect(DIRECT)
        yield host, client, int(port), listener
        for name, peer in (("client", client), ("host", host)):
            if allow_exit == name and peer.process.poll() is not None:
                continue
            require(peer.process.poll() is None, f"{name} process exited early")
            peer.send("stop")
            if peer is host:
                require(host.read().startswith("Rejected "), "missing host count")
            peer.finish()


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def serve(ip, benchmark):
    initial = child_cpu()
    # The target port stays on this machine, including for a remote controller.
    with ExitStack() as stack:
        target = stack.enter_context(Target())
        control = stack.enter_context(Target(ip)) if benchmark else None
        host = stack.enter_context(process([RUNNER]))
        print(host.read(), flush=True)
        setup = input()
        host.send(f"host {setup} {LOCAL}:{target.address[1]}")
        print(host.read(), control.address[1] if control else 0, flush=True)
        for command in sys.stdin:
            if command == "session\n":
                host.expect(DIRECT)
                print(DIRECT, flush=True)
            elif command == "count\n":
                print(
                    target.accepts,
                    control.accepts if control else 0,
                    target.resets,
                    flush=True,
                )
            elif command == "timeouts\n":
                host.send("timeouts")
                print(int(host.read()), flush=True)
            elif command.startswith("replace "):
                host.send(command.strip())
                host.expect("Replaced")
                print("Replaced", flush=True)
            elif command == "stop\n":
                host.send("stop")
                rejected = host.read().split()
                require(
                    len(rejected) == 2 and rejected[0] == "Rejected",
                    "missing handshake count",
                )
                print(int(rejected[1]), flush=True)
                host.finish()
                break
            else:
                raise RuntimeError("unknown lab command")
        else:
            raise RuntimeError("controller disconnected")
    print(f"{child_cpu() - initial:.3f}", flush=True)
    print("Stopped", flush=True)


def diagnostic_setup(runner, peer, ip, role):
    runner.send(f"diagnostic {peer} {ip} {role}")
    # Supply identical local bytes to Rust before the endpoints connect.
    remaining = memoryview(payload())
    while remaining:
        sent = runner.process.stdin.write(remaining)
        require(sent, "short diagnostic input")
        remaining = remaining[sent:]


def diagnostic_host(ip):
    initial = child_cpu()
    with process([RUNNER]) as host:
        print(host.read(), flush=True)
        diagnostic_setup(host, input(), ip, "host")
        print(host.read(), flush=True)
        # Each direction includes a warm-up and five timed transfers.
        host.finish(timeout=30 + 12 * 15)
    print(f"{child_cpu() - initial:.3f}", flush=True)
    print("Stopped", flush=True)


def diagnostic_client(host, client, ip):
    initial = child_cpu()
    pin = host.read()
    host.send(client.read())
    diagnostic_setup(client, pin, ip, host.read())
    for direction in ("download", "upload"):
        rates = [float(client.read()) for _ in range(5)]
        print(f"Transport {direction} MiB/s " + " ".join(f"{r:.6f}" for r in rates))
        print(f"Median {statistics.median(rates):.2f} MiB/s, all bytes equal")
    client.finish()
    client_cpu = child_cpu() - initial
    host_cpu = float(host.read())
    host.finish()
    print(
        f"{DIRECT} - transport CPU seconds (client {client_cpu:.3f}, host {host_cpu:.3f})."
    )


def check_counts(host, expected, direct=0, resets=0, deadline=3):
    # An abort can arrive at the remote target after the local task exits.
    end = time.monotonic() + deadline
    while True:
        host.send("count")
        accepted, baseline, observed = map(int, host.read().split())
        require((accepted, baseline) == (expected, direct), "unexpected target accepts")
        if observed == resets:
            return
        require(
            observed < resets and time.monotonic() < end, "unexpected target resets"
        )
        time.sleep(0.1)


def stall_handshake(host, pin, ip, hint):
    # Relay only the first datagram of a disposable client's handshake. Wait
    # for the host's response so a packet lost before admission cannot pass.
    family = (
        socket.AF_INET if ipaddress.ip_address(ip).version == 4 else socket.AF_INET6
    )
    remote, _, port = hint.rpartition(":")
    destination = (remote.strip("[]"), int(port))
    with socket.socket(family, socket.SOCK_DGRAM) as proxy:
        proxy.bind((ip, 0))
        proxy.settimeout(5)
        address = f"[{ip}]" if family == socket.AF_INET6 else ip
        with process([RUNNER]) as peer:
            peer.read()
            peer.send(f"client {pin} {ip} 0 0 {address}:{proxy.getsockname()[1]}")
            packet, _ = proxy.recvfrom(65536)
            proxy.sendto(packet, destination)
            end = time.monotonic() + 5
            while proxy.recvfrom(65536)[1][:2] != destination:
                require(time.monotonic() < end, "missing handshake reply")
            peer.process.kill()
        end = time.monotonic() + 20
        while True:
            host.send("timeouts")
            if int(host.read()) == 1:
                break
            require(time.monotonic() < end, "missing host handshake timeout")
            time.sleep(0.2)
    check_counts(host, 0)
    print("Stalled handshake - host timed out one attempt with zero target accepts.")


def require_reset(sock):
    try:
        sock.recv(1)
    except ConnectionResetError:
        return
    raise RuntimeError("expected a reset on the incomplete application socket")


def interrupt(host, client, address, ready, accepted):
    # A single application reset must not stop the listener.
    with partial(address) as aborted:
        aborted.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    client.send("drain")
    client.expect("Failed 1")
    http(address)
    check_counts(host, accepted + 2, resets=1)
    print(
        "Application reset - partial upload aborted and another HTTP request succeeded."
    )

    with partial(address) as live:
        client.send("interrupt")
        client.expect("Interrupted")
        require_reset(live)
    accepted += 3
    check_counts(host, accepted, resets=2)
    print("Interrupted - both TCP legs reset after exchanging partial payloads.")

    grant = secrets.randbits(128)
    host.send(f"replace {grant}")
    host.expect("Replaced")
    client.send(f"recover {grant}")
    client.expect(ready)
    host.send("session")
    host.expect(DIRECT)
    check_counts(host, accepted, resets=2)
    http(address)
    check_counts(host, accepted + 1, resets=2)
    print(
        "Recovered - previously working grant denied with zero accepts. Replacement opened once."
    )
    return accepted + 1


def run(args):
    host_command = args.host_command or [sys.executable, "-B", __file__, "--serve"]
    if not args.host_command:
        require(
            args.host == args.client == LOCAL, "remote link requires a host command"
        )
        if args.benchmark:
            host_command.append("--benchmark")
        if args.transport_only:
            host_command.append("--transport-only")
    with process(host_command) as host, process([RUNNER]) as client:
        if args.transport_only:
            return diagnostic_client(host, client, args.client)
        host_id, client_id = host.read(), client.read()
        ids = f"{secrets.randbits(128)} {secrets.randbits(128)}"
        host.send(f"{client_id} {args.host} {ids}")
        hint, port = host.read().split()
        require(
            bool(int(port)) == args.benchmark, "direct control configuration mismatch"
        )
        if args.crash:
            stall_handshake(host, host_id, args.client, hint)
        initial = child_cpu()
        client.send(f"client {host_id} {args.client} {ids} {hint}")
        ready = client.read()
        status, listener = ready.rsplit(" ", 1)
        require(status == DIRECT, "client route or group")
        host.send("session")
        host.expect(DIRECT)
        address = (LOCAL, int(listener))

        check_counts(host, 0)
        print(
            "Denied - wrong peer, wrong pin, classical TLS, wrong protocol, unknown service, and malformed frames. Zero target accepts."
        )
        accepted = exercise(address)
        check_counts(host, accepted)
        print(
            f"{DIRECT} - HTTP 200, masked WebSocket, both half-closes, concurrent streams, and a slow reader. {accepted} target accepts."
        )
        accepted = interrupt(host, client, address, ready, accepted)

        passed = True
        if args.benchmark:
            passed = compare((args.host, int(port)), address)
            check_counts(host, accepted + ACCEPTS, ACCEPTS, resets=2)
        client.send("drain")
        client.expect("Failed 1")
        if args.crash:
            with partial(address) as app:
                start = time.monotonic()
                client.process.kill()
                require(client.process.wait(timeout=5) < 0, "client did not die")
                app.settimeout(5)
                require_reset(app)
                local = time.monotonic() - start
                check_counts(host, accepted + 1, resets=3, deadline=55)
                elapsed = time.monotonic() - start
            print(
                f"Killed client - application reset in {local:.3f} s, target reset in {elapsed:.3f} s."
            )
        else:
            client.send("stop")
            client.finish()
        client_cpu = child_cpu() - initial
        with socket.socket() as check:
            check.settimeout(1)
            require(check.connect_ex(address) != 0, "listener still accepting")
        host.send("stop")
        rejections = int(host.read())
        host_cpu = float(host.read())
        host.finish()
        print(f"Host rejected {rejections} connection attempts.")
        print(
            f"Stopped - listener closed. Runner CPU seconds (client {client_cpu:.3f}, host {host_cpu:.3f})."
        )
        require(passed, "median throughput below 50% of direct TCP")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--benchmark", action="store_true")
    mode.add_argument("--transport-only", action="store_true")
    mode.add_argument("--crash", action="store_true")
    parser.add_argument("--host", default=LOCAL)
    parser.add_argument("--client", default=LOCAL)
    parser.add_argument("--host-command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    for ip in (args.host, args.client):
        address = ipaddress.ip_address(ip)
        require(
            not address.is_unspecified and not address.is_multicast, "invalid interface"
        )
    if args.serve:
        require(
            not sys.stdout.isatty() and not sys.stdin.isatty(), "private pipes required"
        )
        if args.transport_only:
            diagnostic_host(args.host)
        else:
            serve(args.host, args.benchmark)
    else:
        run(args)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, EOFError, ValueError, subprocess.SubprocessError):
        sys.exit("Forward lab failed during setup, transfer, or teardown")
