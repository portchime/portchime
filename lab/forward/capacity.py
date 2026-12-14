"""Check all 32 application slots on the same session after interrupted transfers."""

import select
import socket
import struct
import sys
import time
from contextlib import ExitStack

from run import LOCAL, local_pair, require, require_reset

ROUNDS = 600


def interrupt(port, client, listener):
    # The listener backlog can hold the entire batch, but drain it during
    # the run as well because the system may cap the requested backlog.
    resets = 0

    def collect(wait):
        nonlocal resets
        while select.select([listener], [], [], wait)[0]:
            with listener.accept()[0] as target:
                target.settimeout(5)
                try:
                    while target.recv(1024):
                        pass
                except ConnectionResetError:
                    resets += 1
                else:
                    raise RuntimeError("clean EOF on interrupted request")
            wait = 0

    for index in range(ROUNDS):
        with socket.create_connection((LOCAL, port), 5) as app:
            if index % 2:
                app.sendall(b"x")
            if index % 5 == 0:
                time.sleep(0.002)
            elif index % 5 == 1:
                time.sleep(0.0003)
            app.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if index % 50 == 0:
            collect(0)
    end = time.monotonic() + 10
    while True:
        client.send("drain")
        if client.read(10) == f"Failed {ROUNDS}":
            break
        require(time.monotonic() < end, "interrupted transfers did not drain")
        time.sleep(0.05)
    collect(0.2)
    require(0 < resets <= ROUNDS, "missing or extra target connections")
    return resets


def busy(client):
    client.send("busy")
    return int(client.read(2))


def check():
    with local_pair() as (_, client, port, listener), ExitStack() as stack:
        resets = interrupt(port, client, listener)
        held = []
        for index in range(32):
            app = stack.enter_context(socket.create_connection((LOCAL, port), 5))
            app.sendall(bytes([index]))
            ready, _, _ = select.select([listener, app], [], [], 7)
            require(listener in ready, f"only {index} controls opened")
            target = stack.enter_context(listener.accept()[0])
            target.settimeout(5)
            require(target.recv(1) == bytes([index]), "wrong control socket")
            held.append((app, target))

        before = busy(client)
        with socket.create_connection((LOCAL, port), 3) as extra:
            require_reset(extra)
        end = time.monotonic() + 2
        while busy(client) == before:
            require(time.monotonic() < end, "missing Busy response")
            time.sleep(0.01)
        require(busy(client) == before + 1, "unexpected Busy count")
        require(
            not select.select([listener], [], [], 0.1)[0], "overflow reached target"
        )

        for index, (app, target) in enumerate(held):
            target.sendall(bytes([255 - index]))
            target.shutdown(socket.SHUT_WR)
            require(app.recv(1) == bytes([255 - index]), "incorrect response")
            require(not app.recv(1), "missing application EOF")
            app.shutdown(socket.SHUT_WR)
            require(not target.recv(1), "missing target EOF")
        client.send("drain")
        client.expect(f"Failed {ROUNDS + 1}")
        require(not select.select([listener], [], [], 0.1)[0], "late target accept")
    print(
        f"{ROUNDS} interrupted transfers, {resets} target resets, 32 verified controls "
        "on the original session, one Busy, zero extra accepts."
    )


if __name__ == "__main__":
    try:
        check()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError):
        sys.exit("Capacity check failed during setup, transfer, or teardown")
