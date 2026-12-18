"""Compare a direct TCP control with the paired forward on an isolated test link."""

import ipaddress
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "forward"))
try:
    import benchmark
    import fixture
finally:
    sys.path.pop(0)

ACCEPTS = benchmark.ACCEPTS
LIFETIME = 300
PRIVATE = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _ip(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("Expected a numeric IPv4 address") from None
    if not address.is_loopback and not any(address in network for network in PRIVATE):
        raise ValueError("Use a private IPv4 test link")
    return address


def _exchange(sock, command):
    # Only the benchmark's fixed sequence is allowed on the direct link.
    # The general loopback fixture also supports arbitrary-length echo streams.
    sock.settimeout(fixture.TIMEOUT)
    with sock.makefile("rb") as reader:
        fixture._expect(reader, command)
        if command == b"latency\n":
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            fixture._expect(reader, b"ping")
            sock.sendall(b"po")
            sock.sendall(b"ng")
        elif command == b"download\n":
            sock.sendall(fixture.payload())
        else:
            data = reader.read(fixture.SIZE)
            fixture._eof(reader)
            # Match the forwarded fixture's timing boundary and verify every byte.
            sock.sendall(b"received\n")
            if data != fixture.payload():
                raise RuntimeError("Direct upload did not match the fixture")
            sock.sendall(b"verified\n")


class _Control:
    def __init__(self):
        self.stopped = threading.Event()
        self.current = None

    def stop(self):
        self.stopped.set()
        sock = self.current
        if sock is not None:
            # A reader can still be blocked waiting for an incomplete upload.
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

    def serve(self, listener, peer):
        commands = (
            [b"latency\n"] * benchmark.ATTEMPTS
            + [b"download\n"] * benchmark.TRANSFERS
            + [b"upload\n"] * benchmark.TRANSFERS
        )
        with listener:
            listener.settimeout(0.1)
            for command in commands:
                while not self.stopped.is_set():
                    try:
                        sock, remote = listener.accept()
                    except TimeoutError:
                        continue
                    with sock:
                        if remote[0] != peer:
                            raise RuntimeError("Unexpected direct TCP source")
                        self.current = sock
                        if self.stopped.is_set():
                            return False
                        _exchange(sock, command)
                    break
                else:
                    return False
        return True


@contextmanager
def direct(bind_ip, client_ip, port):
    """Serve exactly one comparison on the explicitly selected interface."""
    bind, client = _ip(bind_ip), _ip(client_ip)
    if bind.is_loopback != client.is_loopback:
        raise ValueError("Use two private addresses or two loopback addresses")
    fixture.payload()
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        # A repeat on the same lab port can follow an orderly TCP close.
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((str(bind), port))
        listener.listen(1)
        address = listener.getsockname()
        control = _Control()
        # Limit wall time even if an allowed client keeps a single read alive.
        timer = threading.Timer(LIFETIME, control.stop)
        timer.start()
        try:
            worker = pool.submit(control.serve, listener, str(client))
            yield address
        finally:
            timer.cancel()
            control.stop()
            timer.join()
        try:
            complete = worker.result()
        except (OSError, RuntimeError):
            raise RuntimeError("Direct TCP control failed") from None
        if not complete:
            raise RuntimeError("Direct TCP control incomplete")


def _summary(seconds, units):
    values = [
        t * 1000 if units == "ms" else fixture.SIZE / (1 << 20) / t for t in seconds
    ]
    return {
        "samples": values,
        "median": median(values),
        "slowest": max(values) if units == "ms" else min(values),
    }


def measure(direct_address, forwarded_address):
    """Return only numeric results and verdicts. Keep addresses and fixture bytes local."""
    direct_ip, direct_port = direct_address
    local_ip, local_port = forwarded_address
    if not _ip(local_ip).is_loopback:
        raise ValueError("The forwarded listener must be on loopback")
    paths = ((str(_ip(direct_ip)), direct_port), (str(_ip(local_ip)), local_port))
    if paths[0] == paths[1]:
        raise ValueError("The comparison needs two distinct listeners")

    def compare(probe, count, units):
        try:
            baseline, candidate = benchmark._pairs(paths, probe, count)
        except TimeoutError:
            raise TimeoutError("Transfer or latency probe timed out") from None
        except (OSError, RuntimeError):
            raise RuntimeError("Transfer or byte verification failed") from None
        return {
            "direct": _summary(baseline, units),
            "forwarded": _summary(candidate, units),
        }

    result = {
        "transfer_bytes": fixture.SIZE,
        "latency_ms": compare(benchmark.latency, benchmark.ATTEMPTS, "ms"),
        "throughput_unit": "MiB/s",
    }
    for name, probe in (("download", benchmark.transfer), ("upload", benchmark.upload)):
        metrics = compare(probe, benchmark.TRANSFERS, "MiB/s")
        ratio = metrics["forwarded"]["median"] / metrics["direct"]["median"]
        metrics.update(forwarded_over_direct=ratio, passed=ratio >= 0.5)
        result[name] = metrics
    result["bytes_verified"] = True
    result["passed"] = result["upload"]["passed"] and result["download"]["passed"]
    return result
