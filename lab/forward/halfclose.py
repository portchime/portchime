"""Check forwarding slots after a peer half-closes and then resets, closes, or waits."""

import argparse
import select
import socket
import struct
import sys
import time
from contextlib import ExitStack

from capacity import busy
from crash import verify
from run import DIRECT, LOCAL, local_pair, require, require_reset

SLOTS = 32
RECOVERY = 5
QUIET = 2
REPLY = 32 << 10


def fill(stack, port, listener, side, fin=True):
    """Send one marked byte from `side` on every slot and keep the other side silent."""
    pairs = []
    for index in range(SLOTS):
        app = stack.enter_context(socket.create_connection((LOCAL, port), 10))
        target = stack.enter_context(listener.accept()[0])
        target.settimeout(10)
        first, other = (app, target) if side == "app" else (target, app)
        first.sendall(bytes([index]))
        require(other.recv(1) == bytes([index]), "missing marker")
        if fin:
            first.shutdown(socket.SHUT_WR)
            require(other.recv(1) == b"", "missing FIN")
        pairs.append((first, other))
    return pairs


def leave(sockets, reset):
    for sock in sockets:
        if reset:
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
        sock.close()


def refused(host, client, port, listener):
    """Require Busy on the full session and on a second connection, with no dial."""
    before = busy(client)
    with socket.create_connection((LOCAL, port), 5) as extra:
        require_reset(extra)
    end = time.monotonic() + 2
    while busy(client) == before:
        require(time.monotonic() < end, "missing Busy response")
        time.sleep(0.01)
    require(busy(client) == before + 1, "unexpected Busy count")
    client.send("second")
    require(client.read(10) == "Busy", "second connection reached a slot")
    host.expect(DIRECT)
    require(not select.select([listener], [], [], 0.1)[0], "overflow reached target")


def try_open(stack, client, port, listener, marker):
    """Return a held and marked control, or None when the runner reports Busy."""
    before = busy(client)
    app = socket.create_connection((LOCAL, port), 10)
    ready, _, _ = select.select([listener, app], [], [], 8)
    if listener not in ready:
        with app:
            require(app in ready, "no connection outcome")
            require_reset(app)
        # A reset alone could be any failure. Only Busy means an occupied slot.
        end = time.monotonic() + 2
        while busy(client) == before:
            require(time.monotonic() < end, "refused without a Busy reply")
            time.sleep(0.01)
        return None
    stack.enter_context(app)
    target = stack.enter_context(listener.accept()[0])
    target.settimeout(10)
    app.sendall(bytes([marker]))
    require(target.recv(1) == bytes([marker]), "wrong control socket")
    return app, target


def hold(stack, client, port, listener, held, count):
    """Hold `count` more controls on the same session.

    Returns each delay and the number of Busy replies before the first slot
    returned. The limit applies to every attempt, including one that opens late.
    """
    start = time.monotonic()
    delays, refusals = [], 0
    while len(delays) < count:
        control = try_open(stack, client, port, listener, len(held))
        require(
            time.monotonic() - start < RECOVERY,
            f"only {len(delays)} of {count} slots recovered",
        )
        if control:
            held.append(control)
            delays.append(time.monotonic() - start)
            continue
        refusals += not delays
        time.sleep(0.02)
    return delays, refusals


def finish(held):
    """Exchange a distinct reply on every control and require clean EOF both ways."""
    for index, (app, target) in enumerate(held):
        target.sendall(bytes([255 - index]))
        target.shutdown(socket.SHUT_WR)
        require(app.recv(1) == bytes([255 - index]), "incorrect response")
        require(app.recv(1) == b"", "missing application EOF")
        app.shutdown(socket.SHUT_WR)
        require(target.recv(1) == b"", "missing target EOF")


def late_reply(reader, writer, index, fin=True):
    reply = bytes([index]) * REPLY
    writer.sendall(reply)
    writer.shutdown(socket.SHUT_WR)
    verify(reader, reply, eof=True)
    if not fin:
        reader.shutdown(socket.SHUT_WR)
        require(writer.recv(1) == b"", "missing EOF")


def settle(client, interrupted):
    """Join every client forward and require exactly the expected interruptions.

    The runner counts interruptions and Busy replies separately, so one kind
    of failure cannot stand in for the other.
    """
    refusals = busy(client)
    client.send("drain")
    client.expect(f"Failed {refusals + interrupted}")
    client.send("interrupted")
    require(int(client.read(2)) == interrupted, "unexpected interruption count")
    require(busy(client) == refusals, "unexpected Busy count")


def quiet(listener):
    require(not select.select([listener], [], [], 0.1)[0], "late target accept")


def vanish(side, fin, sibling=True):
    """Peers reset and their silent counterparts must not need to act.

    With a sibling, one peer stays healthy on the same session and must keep
    its slot and its late reply. Without one, every slot returns by reset.
    """
    with local_pair() as (host, client, port, listener), ExitStack() as stack:
        pairs = fill(stack, port, listener, side, fin)
        refused(host, client, port, listener)
        waiting, silent = pairs.pop() if sibling else (None, None)
        leave([first for first, _ in pairs], reset=True)
        # No survivor writes or closes before the slots return. Either would
        # free the very slots being measured.
        held = []
        delays, refusals = hold(stack, client, port, listener, held, len(pairs))
        refused(host, client, port, listener)
        if sibling:
            late_reply(waiting, silent, SLOTS - 1, fin)
            hold(stack, client, port, listener, held, 1)
            refused(host, client, port, listener)
        finish(held)
        # Join the client forwards before any survivor writes. A late write
        # could otherwise wake a forward that had not ended on its own.
        settle(client, len(pairs))
        for _, other in pairs:
            if fin:
                # The survivor already read a clean EOF. The abort reaches it
                # when the kernel refuses a later write.
                end = time.monotonic() + 3
                try:
                    while True:
                        other.sendall(b"z")
                        require(time.monotonic() < end, "survivor stayed open")
                        time.sleep(0.02)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            else:
                require_reset(other)
        quiet(listener)
    print(
        f"{side} {'FIN then reset' if fin else 'reset without FIN'} - first slot after "
        f"{delays[0]:.3f} s and {refusals} refusals, {len(delays)} after "
        f"{delays[-1]:.3f} s with silent counterparts, "
        f"{'sibling reply intact, ' if sibling else ''}32 fresh controls verified, "
        "Busy on the session and a second connection, zero extra accepts.",
        flush=True,
    )


def close(side):
    """An ordinary close after FIN is silent until a late byte is refused."""
    with local_pair() as (host, client, port, listener), ExitStack() as stack:
        pairs = fill(stack, port, listener, side)
        refused(host, client, port, listener)
        leave([first for first, _ in pairs], reset=False)
        time.sleep(QUIET)
        refused(host, client, port, listener)
        # These bytes are test data. Portchime never writes to probe a peer.
        for _, other in pairs:
            other.sendall(b"r")
        held = []
        delays, _ = hold(stack, client, port, listener, held, SLOTS)
        refused(host, client, port, listener)
        finish(held)
        settle(client, SLOTS)
        quiet(listener)
    print(
        f"{side} FIN then ordinary close - all slots held through {QUIET} s of silence, "
        f"then one late byte per survivor freed the first after {delays[0]:.3f} s and "
        f"all 32 after {delays[-1]:.3f} s, 32 fresh controls verified.",
        flush=True,
    )


def healthy(side, wait):
    """Silent half-closed streams keep their slots and still read complete replies."""
    with local_pair() as (host, client, port, listener), ExitStack() as stack:
        pairs = fill(stack, port, listener, side)
        refused(host, client, port, listener)
        time.sleep(wait)
        refused(host, client, port, listener)
        for index, (first, other) in enumerate(pairs):
            late_reply(first, other, index)
        settle(client, 0)
        quiet(listener)
    print(
        f"{side} healthy half-close - 32 silent streams kept their slots for {wait:g} s, "
        "Busy before and after, 32 complete 32 KiB replies through EOF.",
        flush=True,
    )


def mixed(side, wait):
    """Half close normally after FIN and half keep waiting, under the same silence."""
    with local_pair() as (host, client, port, listener), ExitStack() as stack:
        pairs = fill(stack, port, listener, side)
        refused(host, client, port, listener)
        closed, waiting = pairs[::2], pairs[1::2]
        leave([first for first, _ in closed], reset=False)
        start = time.monotonic()
        held, delays = [], []
        while time.monotonic() - start < wait:
            control = try_open(stack, client, port, listener, len(held))
            if not control:
                time.sleep(0.25)
                continue
            held.append(control)
            delays.append(time.monotonic() - start)
            require(len(held) <= len(closed), "a waiting peer lost its slot")
        refused(host, client, port, listener)
        for index, (first, other) in enumerate(waiting):
            late_reply(first, other, index)
        finish(held)
        if len(held) == len(closed):
            settle(client, len(closed))
        quiet(listener)
    returned = (
        f"returned between {delays[0]:.1f} and {delays[-1]:.1f} s"
        if delays
        else f"returned within {wait:g} s"
    )
    print(
        f"{side} ordinary close among waiting peers - {len(delays)} of {len(closed)} "
        f"closed slots {returned} without a write, {len(waiting)} waiting peers kept "
        f"theirs for {wait:g} s and read complete replies.",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--wait", type=float, default=15, help="healthy silence in seconds"
    )
    parser.add_argument(
        "--long",
        type=float,
        default=90,
        help="seconds to observe ordinary closes among waiting peers, or 0 to skip",
    )
    args = parser.parse_args()
    for side in ("app", "target"):
        vanish(side, fin=False)
        vanish(side, fin=True)
        vanish(side, fin=True, sibling=False)
        close(side)
        healthy(side, args.wait)
        if args.long:
            mixed(side, args.long)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f"Half-close check failed ({type(error).__name__})")
