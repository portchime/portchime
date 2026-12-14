"""Observe forwarding slots after a sender resets while its upload is stalled."""

import argparse
import socket
import struct
import sys
import time
from contextlib import ExitStack

from halfclose import SLOTS, finish, hold, try_open
from reader import keepalive
from run import LOCAL, local_pair, require

CHUNK = b"u" * 65536


def stall(senders):
    """Write on every sender until none has accepted a byte for a full second."""
    totals = [0] * len(senders)
    for sender in senders:
        sender.setblocking(False)
    idle = time.monotonic()
    while time.monotonic() - idle < 1:
        for index, sender in enumerate(senders):
            try:
                totals[index] += sender.send(CHUNK)
                idle = time.monotonic()
            except BlockingIOError:
                pass
        time.sleep(0.01)
    return totals


def free(stack, client, port, listener):
    """Report whether one more forward can open, then close it cleanly."""
    control = try_open(stack, client, port, listener, 0)
    if not control:
        return False
    app, target = control
    app.shutdown(socket.SHUT_WR)
    require(target.recv(1) == b"", "missing target EOF")
    target.shutdown(socket.SHUT_WR)
    require(app.recv(1) == b"", "missing application EOF")
    return True


def case(side, wait):
    with local_pair() as (_, client, port, listener), ExitStack() as stack:
        pairs = []
        for _ in range(SLOTS):
            app = stack.enter_context(socket.create_connection((LOCAL, port), 10))
            target = stack.enter_context(listener.accept()[0])
            pairs.append((app, target) if side == "app" else (target, app))
            # macOS can lose a reset behind a closed receive window. Probe from
            # the reader so that this separate limitation cannot stall the check.
            keepalive(pairs[-1][1])
        # The readers never read, so each upload stops behind flow control
        # before the forward can reach the sender's end of file.
        sent = stall([sender for sender, _ in pairs])
        require(
            not free(stack, client, port, listener), "a slot was free before the reset"
        )
        for sender, _ in pairs:
            sender.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
            sender.close()
        start = time.monotonic()
        delay = None
        while delay is None and time.monotonic() - start < wait:
            if free(stack, client, port, listener):
                delay = time.monotonic() - start
            else:
                time.sleep(0.25)
        # Only now do the paused readers drain what was queued for them. An
        # interrupted upload must never end in a clean EOF.
        for _, reader in pairs:
            reader.settimeout(30)
            try:
                while reader.recv(1 << 20):
                    pass
            except ConnectionResetError:
                continue
            raise RuntimeError("clean EOF after a reset upload")
        # Every slot must be usable again once the readers have drained.
        held = []
        hold(stack, client, port, listener, held, SLOTS)
        finish(held)
    outcome = (
        f"all 32 slots stayed occupied for {wait:g} s until the paused readers drained"
        if delay is None
        else f"the first slot returned after {delay:.3f} s"
    )
    print(
        f"{side} sender reset after stalling at {min(sent) >> 10} to {max(sent) >> 10} KiB - "
        f"{outcome}, 32 readers saw a reset, then 32 fresh controls were verified.",
        flush=True,
    )
    return delay is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hold", type=float, default=15, help="seconds before the readers drain"
    )
    args = parser.parse_args()
    recovered = [case(side, args.hold) for side in ("app", "target")]
    require(
        all(recovered), "slots stayed occupied while paused readers held reset uploads"
    )


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f"Stalled upload check failed ({type(error).__name__})")
