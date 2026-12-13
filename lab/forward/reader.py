"""Compare TCP abort delivery with a paused reader on local disposable sockets."""

import hashlib
import socket
import struct
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager

from run import LOCAL, local_pair, require

ROUNDS = 30
OBSERVE = 16
PAYLOAD = b"z" * 300_000


def keepalive(sock):
    # Darwin calls the idle timer TCP_KEEPALIVE. Older Python releases omit it.
    idle = (
        getattr(socket, "TCP_KEEPALIVE", 0x10)
        if sys.platform == "darwin"
        else socket.TCP_KEEPIDLE
    )
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for option, seconds in (
        (idle, 5),
        (socket.TCP_KEEPINTVL, 2),
        (socket.TCP_KEEPCNT, 3),
    ):
        sock.setsockopt(socket.IPPROTO_TCP, option, seconds)


@contextmanager
def endpoints(direction, port, listener):
    with ExitStack() as stack:
        app = stack.enter_context(socket.create_connection((LOCAL, port), 10))
        target = stack.enter_context(listener.accept()[0])
        app.settimeout(60)
        target.settimeout(60)
        if direction != "direct":
            app.sendall(b"q")
            require(target.recv(1) == b"q", "missing target marker")
            target.sendall(b"r")
            require(app.recv(1) == b"r", "missing application marker")
        yield (target, app) if direction == "download" else (app, target)


def observe(reader, start):
    count = 0
    while True:
        remaining = OBSERVE - (time.monotonic() - start)
        if remaining <= 0:
            return "timeout", count
        reader.settimeout(remaining)
        try:
            chunk = reader.recv(65536)
        except ConnectionResetError:
            return "reset", count
        except TimeoutError:
            return "timeout", count
        if not chunk:
            return "clean EOF", count
        count += len(chunk)
        require(
            count <= len(PAYLOAD) and chunk == PAYLOAD[: len(chunk)], "unexpected bytes"
        )


def aborts(direction, enable, port, listener, client=None):
    # Keep the observation window independent of the number of lost resets.
    # A stalled reader remains open until its outcome has been recorded.
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=ROUNDS) as pool:
        jobs = []
        for _ in range(ROUNDS):
            sender, reader = stack.enter_context(endpoints(direction, port, listener))
            if enable:
                keepalive(reader)
            sender.sendall(PAYLOAD)
            time.sleep(0.001)
            sender.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
            sender.close()
            jobs.append(pool.submit(observe, reader, time.monotonic()))
        results = [job.result() for job in jobs]
        # Keep the readers open until the runner reports completion. Closing
        # them first can release a stuck forward and conceal the problem.
        pending = False
        if client is not None:
            client.send("drain")
            try:
                client.expect(f"Failed {ROUNDS}", timeout=OBSERVE)
            except TimeoutError:
                pending = True
    counts = Counter(name for name, _ in results)
    print(
        f"{direction} external keepalive {enable} - {counts['reset']} resets, "
        f"{counts['timeout']} timeouts, {counts['clean EOF']} clean EOFs, "
        f"{sum(count < len(PAYLOAD) for _, count in results)} partial payloads",
        flush=True,
    )
    require(not counts["clean EOF"], "abort became clean EOF")
    if client is not None:
        if pending:
            print("Client still had pending work before reader cleanup.", flush=True)
            client.expect(f"Failed {ROUNDS}", timeout=OBSERVE)
        else:
            print(
                f"All {ROUNDS} client forwards finished before reader cleanup.",
                flush=True,
            )
    return counts["timeout"] or pending


def idle_and_slow():
    # Hold a quiet connection longer than the transport loss timer and pause
    # two large transfers longer than the local keepalive probe sequence.
    payload = hashlib.shake_128(b"slow reader").digest(8 << 20)
    with local_pair() as (_, client, port, listener), ExitStack() as stack:
        app, target = stack.enter_context(endpoints("upload", port, listener))
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = []
            for direction in ("download", "upload"):
                writer, reader = stack.enter_context(
                    endpoints(direction, port, listener)
                )
                jobs.append((writer, reader, pool.submit(writer.sendall, payload)))
            start = time.monotonic()
            time.sleep(OBSERVE)
            for writer, reader, job in jobs:
                with reader.makefile("rb") as data:
                    require(
                        data.read(len(payload)) == payload, "slow transfer mismatch"
                    )
                    job.result()
                    writer.shutdown(socket.SHUT_WR)
                    require(data.read(1) == b"", "slow transfer missing EOF")
                reader.sendall(b"ok")
                reader.shutdown(socket.SHUT_WR)
                with writer.makefile("rb") as reply:
                    require(reply.read(3) == b"ok", "slow reverse half failed")
            time.sleep(max(0, 45 - (time.monotonic() - start)))
        app.sendall(b"i")
        app.shutdown(socket.SHUT_WR)
        require(target.recv(1) == b"i" and target.recv(1) == b"", "idle upload")
        target.sendall(b"j")
        target.shutdown(socket.SHUT_WR)
        require(app.recv(1) == b"j" and app.recv(1) == b"", "idle download")
        client.send("drain")
        client.expect("Failed 0")
    print("Idle 45 s and two 8 MiB transfers paused for 16 s - bytes and EOF verified.")


def main():
    with ThreadPoolExecutor(max_workers=1) as pool:
        healthy = pool.submit(idle_and_slow)
        with socket.socket() as listener:
            listener.bind((LOCAL, 0))
            listener.listen()
            listener.settimeout(10)
            for enable in (False, True):
                aborts("direct", enable, listener.getsockname()[1], listener)
        missed = 0
        for direction in ("upload", "download"):
            for enable in (False, True):
                with local_pair() as (_, client, port, listener):
                    missed += aborts(direction, enable, port, listener, client)
        healthy.result()
    require(not missed, "at least one forwarded reader stalled")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f"Reader probe failed ({type(error).__name__})")
