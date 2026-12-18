"""Observe both TCP sockets after terminating either disposable forwarding process."""

import argparse
import hashlib
import select
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing

from run import LOCAL, local_pair, require

SIGNALS = (signal.SIGKILL, signal.SIGTERM, signal.SIGINT)
REPLY = hashlib.shake_128(b"complete reply").digest(32 << 10)


def verify(sock, expected, *, eof=False):
    while expected:
        chunk = sock.recv(len(expected))
        require(chunk and expected.startswith(chunk), "payload mismatch")
        expected = expected[len(chunk) :]
    if eof:
        require(sock.recv(1) == b"", "missing clean EOF")


def wait_for_fin(sock):
    # Readiness alone can mean a single byte arrived. Wait for the kernel to
    # report the peer's FIN without consuming any of the queued reply.
    if sys.platform == "linux":
        poll = select.poll()
        poll.register(sock, select.POLLRDHUP)
        events = poll.poll(10_000)
        require(events and events[0][1] & select.POLLRDHUP, "missing reply FIN")
    else:
        event = select.kevent(
            sock,
            filter=select.KQ_FILTER_READ,
            flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
        )
        deadline = time.monotonic() + 10
        with closing(select.kqueue()) as queue:
            events = queue.control([event], 1, 10)
            while events and not events[0].flags & select.KQ_EV_EOF:
                events = queue.control([], 1, max(0, deadline - time.monotonic()))
            require(events and events[0].flags & select.KQ_EV_EOF, "missing reply FIN")


def observe(sockets, start):
    pending = {sock: side for side, sock in sockets.items()}
    results = {}
    while pending:
        remaining = start + 55 - time.monotonic()
        if remaining <= 0:
            break
        ready, _, _ = select.select(list(pending), [], [], remaining)
        for sock in ready:
            try:
                outcome = "extra-data" if sock.recv(1) else "clean-EOF"
            except ConnectionResetError:
                outcome = "reset"
            except OSError:
                outcome = "unexpected-error"
            results[pending.pop(sock)] = (outcome, time.monotonic() - start)
    for side in pending.values():
        results[side] = ("timeout", time.monotonic() - start)
    return results


def connection(stack, port, listener):
    app = stack.enter_context(socket.create_connection((LOCAL, port), 10))
    target = stack.enter_context(listener.accept()[0])
    target.settimeout(10)
    return app, target


def half_closed(stack, port, listener, incomplete):
    completed = {}
    for side in ("application", "target"):
        # Keep two connections in each direction. Both finish the request.
        # Only the connection with a complete reply should end in clean EOF.
        for complete in (False, True):
            app, target = connection(stack, port, listener)
            reader, writer = (app, target) if side == "application" else (target, app)
            reader.sendall(b"request")
            reader.shutdown(socket.SHUT_WR)
            verify(writer, b"request", eof=True)
            if complete:
                writer.sendall(REPLY)
                writer.shutdown(socket.SHUT_WR)
                wait_for_fin(reader)
                completed[side] = reader
            else:
                writer.sendall(b"partial reply")
                verify(reader, b"partial reply")
                incomplete[f"{side}-after-FIN"] = reader
    return completed


def probe(victim, sig):
    with local_pair(allow_exit=victim) as (host, client, port, listener):
        killed, survivor = (client, host) if victim == "client" else (host, client)

        with ExitStack() as stack:
            app, target = connection(stack, port, listener)
            app.sendall(b"incomplete upload")
            verify(target, b"incomplete upload")
            target.sendall(b"incomplete response")
            verify(app, b"incomplete response")
            incomplete = {"application": app, "target": target}
            completed = {}
            if sig == signal.SIGKILL:
                completed = half_closed(stack, port, listener, incomplete)

            start = time.monotonic()
            killed.process.send_signal(sig)
            require(killed.process.wait(timeout=5) == -sig, "wrong process exit")
            results = observe(incomplete, start)
            for reader in completed.values():
                verify(reader, REPLY, eof=True)
            require(survivor.process.poll() is None, "both processes exited")

        return {side: results[side] for side in incomplete}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci", action="store_true", help="run SIGKILL on both roles")
    signals = (signal.SIGKILL,) if parser.parse_args().ci else SIGNALS
    # An ignored SIGINT from a background shell survives exec. A callable
    # handler preserves that behavior here but exec restores the child default.
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        signal.signal(signal.SIGINT, lambda *_: None)

    # Each survivor detects the loss on its own transport timer. Overlap the
    # observation windows using separate keys, listeners, and processes.
    with ThreadPoolExecutor(max_workers=6) as pool:
        cases = [
            (victim, sig, pool.submit(probe, victim, sig))
            for victim in ("client", "host")
            for sig in signals
        ]
        passed = True
        for victim, sig, result in cases:
            try:
                for side, (outcome, elapsed) in result.result().items():
                    print(f"{victim} {sig.name} {side} {outcome} {elapsed:.3f} s")
                    passed &= outcome == "reset"
                if sig == signal.SIGKILL:
                    print(f"{victim} SIGKILL both unread replies verified through EOF")
            except (
                RuntimeError,
                OSError,
                ValueError,
                subprocess.SubprocessError,
            ) as exc:
                # Keep endpoint addresses, IDs, and raw exceptions off the console.
                print(f"{victim} {sig.name} observation failed ({type(exc).__name__})")
                passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
