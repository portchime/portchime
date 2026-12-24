"""Check forwarding slots after an upload that is stalled behind a paused reader ends."""

import argparse
import secrets
import socket
import sys
import time
from contextlib import ExitStack

from halfclose import SLOTS, finish, leave, quiet, refused, settle, try_open
from reader import keepalive
from run import DIRECT, LOCAL, local_pair, require

CHUNK = b"u" * 65536
# The exit status when every reset and cancellation control completed cleanly
# and the only failure was slots staying occupied while paused readers held
# reset uploads. Any other failure exits with 1.
OCCUPIED = 3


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
    require(all(totals), "a sender never started")
    return totals


def fill(stack, port, listener, side):
    """Stall an upload from `side` on every slot behind a reader that never reads."""
    pairs = []
    for _ in range(SLOTS):
        app = stack.enter_context(socket.create_connection((LOCAL, port), 10))
        target = stack.enter_context(listener.accept()[0])
        pairs.append((app, target) if side == "app" else (target, app))
        # macOS can lose a reset behind a closed receive window. Probe from
        # the reader so that this separate limitation cannot stall the check.
        keepalive(pairs[-1][1])
    sent = stall([sender for sender, _ in pairs])
    return pairs, f"{side} sender stalled at {min(sent) >> 10} to {max(sent) >> 10} KiB"


def hold(stack, client, port, listener, wait, first=0):
    """Hold controls on every slot at once, or as many as open within `wait`.

    A control that opens late stays held for the later checks, but only the
    recorded delays show which ones met the limit.
    """
    start = time.monotonic()
    held, delays = [], []
    while first + len(held) < SLOTS and time.monotonic() - start < wait:
        control = try_open(stack, client, port, listener, first + len(held))
        if control:
            held.append(control)
            delays.append(time.monotonic() - start)
        else:
            time.sleep(0.02)
    return held, delays


def interrupted(client):
    client.send("interrupted")
    return int(client.read(2))


def expect_resets(sockets):
    """Drain what was queued for each socket. An abort must never become a clean EOF."""
    for sock in sockets:
        sock.settimeout(30)
        try:
            while sock.recv(1 << 20):
                pass
        except ConnectionResetError:
            continue
        raise RuntimeError("clean EOF after an interrupted upload")


def reset(side, wait):
    """Every sender resets while every reader stays paused."""
    with local_pair() as (host, client, port, listener), ExitStack() as stack:
        pairs, stalled = fill(stack, port, listener, side)
        refused(host, client, port, listener)
        leave([sender for sender, _ in pairs], reset=True)
        # Keep each control open while the next one opens. One returned slot
        # could otherwise serve all of them.
        held, delays = hold(stack, client, port, listener, wait)
        recovered = sum(delay <= wait for delay in delays)
        if recovered == SLOTS:
            refused(host, client, port, listener)
            # A reader that drains could wake a forward that was still stuck,
            # so every client forward must end first.
            end = time.monotonic() + 2
            while interrupted(client) < SLOTS:
                require(time.monotonic() < end, "a client forward stayed open")
                time.sleep(0.01)
        expect_resets([reader for _, reader in pairs])
        held += hold(stack, client, port, listener, 10, len(held))[0]
        require(len(held) == SLOTS, "slots stayed occupied after the drain")
        finish(held)
        settle(client, SLOTS)
        quiet(listener)
    outcome = (
        f"first slot after {delays[0]:.3f} s and all 32 held together after "
        f"{delays[-1]:.3f} s with every reader paused"
        if recovered == SLOTS
        else f"only {recovered} of 32 slots returned in {wait:g} s before the readers drained"
    )
    print(
        f"{stalled}, then reset - {outcome}, "
        "32 readers saw a reset, 32 fresh controls verified.",
        flush=True,
    )
    return recovered == SLOTS


def cancel(side):
    """The client cancels a saturated session while every socket stays open."""
    with local_pair() as (host, client, port, listener), ExitStack() as stack:
        pairs, stalled = fill(stack, port, listener, side)
        refused(host, client, port, listener)
        start = time.monotonic()
        client.send("interrupt")
        client.expect("Interrupted", timeout=5)
        elapsed = time.monotonic() - start
        expect_resets([reader for _, reader in pairs])
        expect_resets([sender for sender, _ in pairs])
        # The runner only resumes with a fresh grant on a new session.
        grant = secrets.randbits(128)
        host.send(f"replace {grant}")
        host.expect("Replaced")
        client.send(f"recover {grant}")
        client.expect(f"{DIRECT} {port}")
        host.expect(DIRECT)
        held, _ = hold(stack, client, port, listener, 10)
        require(len(held) == SLOTS, "slots stayed occupied after the cancellation")
        refused(host, client, port, listener)
        finish(held)
        quiet(listener)
    print(
        f"{stalled}, then cancelled - the client stopped after {elapsed:.3f} s, "
        "all 64 sockets saw a reset, 32 fresh controls verified on a new session.",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hold", type=float, default=15, help="seconds before the readers drain"
    )
    args = parser.parse_args()
    recovered = [reset(side, args.hold) for side in ("app", "target")]
    for side in ("app", "target"):
        cancel(side)
    if not all(recovered):
        print(
            "slots stayed occupied while paused readers held reset uploads",
            file=sys.stderr,
        )
        sys.exit(OCCUPIED)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f"Stalled upload check failed ({type(error).__name__})")
