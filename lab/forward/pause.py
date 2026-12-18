"""Compare payloads delivered after the sender closes normally behind a paused reader.

Each sender writes a complete payload and closes without a reset. The readers
stay paused past the minute after which the kernel discards a closed socket.
That late socket error must not be mistaken for an abandoned payload.
"""

import argparse
import hashlib
import os
import socket
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from reader import keepalive
from run import LOCAL, local_pair, require

# The smallest payloads fit in the transport window and the socket buffers.
# The next ones leave a tail and the FIN in the forward's own socket, and the
# largest keep the sender writing. The boundaries differ between systems and
# runs, so each line reports the state of the socket that holds the tail.
SIZES = (256, 1024, 2048, 2560, 2816, 3072, 4096, 5120, 6144, 7168, 8192, 12288)
# The names match those that lsof prints on macOS.
STATES = {
    "01": "ESTABLISHED",
    "04": "FIN_WAIT_1",
    "05": "FIN_WAIT_2",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0B": "CLOSING",
}
# The exit status when the only failure is a completed payload that arrived
# short and ended in a reset. The forward is known to do this after a long pause.
SHORT = 3


def local_sockets():
    """Map each local connection to its TCP state and the bytes queued in it.

    CLOSE_WAIT shows that the peer's FIN has arrived. The queue shows what the
    owner has not read yet, not what it has passed on. Linux counts an unread
    FIN as one more byte.
    """
    found = {}
    if sys.platform == "linux":
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            local, remote, state, queues = line.split()[1:5]
            ports = tuple(int(end.split(":")[1], 16) for end in (local, remote))
            found[ports] = STATES.get(state, state), int(queues.split(":")[1], 16)
        return found
    command = ["lsof", "-nP", "-a", f"-u{os.getuid()}", "-iTCP", "-Tqs", "-FnT"]
    output = subprocess.run(command, capture_output=True, text=True, check=True)
    ports = state = None
    for line in output.stdout.splitlines():
        if line.startswith("n"):
            ends = line.split("->")
            ports = tuple(int(end.rsplit(":", 1)[1]) for end in ends if "*" not in end)
        elif line.startswith("TST="):
            state = line.removeprefix("TST=")
        elif line.startswith("TQR="):
            found[ports] = state, int(line.removeprefix("TQR="))
    return found


def upload(sender, payload, start):
    """Send and close normally. A failed send is a different outcome."""
    try:
        sender.sendall(payload)
        sender.close()
    except OSError as error:
        return type(error).__name__, time.monotonic() - start
    return "closed", time.monotonic() - start


def release(sender):
    """Wake a sender that nothing reads from any more. Closing would not."""
    try:
        sender.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def drain(reader, payload, start):
    """Read to the end, comparing every byte with the payload."""
    count, longest, last = 0, 0, time.monotonic()
    resumed = last - start
    end = None
    while end is None:
        try:
            chunk = reader.recv(1 << 18)
        except ConnectionResetError:
            end = "reset"
        except TimeoutError:
            end = "timeout"
        except OSError as error:
            end = type(error).__name__
        else:
            if not chunk:
                end = "clean EOF"
            elif payload[count : count + len(chunk)] != chunk:
                end = "mismatch"
            count += len(chunk)
        now = time.monotonic()
        longest, last = max(longest, now - last), now
    return count, end, resumed, longest, last - start


def classify(sender, count, size, end):
    """Name the result. Only a completed send can be judged on what arrived."""
    if end == "mismatch" or (end == "clean EOF" and count != size):
        return "corrupt"
    if end == "timeout":
        return "stuck"
    if sender != "closed" or end not in ("clean EOF", "reset"):
        return "failed"
    return "complete" if count == size else "short"


def case(route, payloads, pause, patience, port, listener):
    """Return one line per payload and a count of each kind of result."""
    lines, totals, held = [], Counter(), []
    with ThreadPoolExecutor(2 * len(payloads)) as pool, ExitStack() as stack:
        start = time.monotonic()
        for payload in payloads:
            app = stack.enter_context(socket.create_connection((LOCAL, port), 10))
            target = stack.enter_context(listener.accept()[0])
            sender, reader = (target, app) if route == "target" else (app, target)
            # A sender blocks for as long as its reader pauses. Release it on
            # every way out, because the pool waits for it.
            sender.settimeout(None)
            stack.callback(release, sender)
            reader.settimeout(patience)
            keepalive(reader)
            # The socket that the sender is connected to. On the forwarded
            # routes it belongs to the forward.
            ports = sender.getpeername()[1], sender.getsockname()[1]
            job = pool.submit(upload, sender, payload, start)
            held.append((payload, sender, ports, reader, job))
        time.sleep(min(30, pause / 2))
        found, sampled = local_sockets(), time.monotonic() - start
        time.sleep(max(0, pause - (time.monotonic() - start)))
        drains = [
            pool.submit(drain, reader, payload, start)
            for payload, _, _, reader, _ in held
        ]
        for (payload, sender, ports, _, job), drained in zip(held, drains):
            count, end, resumed, longest, ended = drained.result()
            if not job.done():
                release(sender)
            outcome, elapsed = job.result()
            result = classify(outcome, count, len(payload), end)
            totals[result] += 1
            state, queued = found.get(ports, ("no socket", 0))
            when = "before" if elapsed < resumed else "after"
            lines.append(
                f"{route} {len(payload) >> 10} KiB - {state} with {queued} bytes "
                f"queued at {sampled:.1f} s, sender {outcome} at "
                f"{elapsed:.1f} s, {when} the reader resumed at {resumed:.1f} s. "
                f"Read {count} of {len(payload)}, then {end} at {ended:.1f} s, longest "
                f"gap {longest:.1f} s, {result}."
            )
    return lines, totals


def direct(payloads, pause, patience):
    with socket.socket() as listener:
        # Without a forward there is less room between the two sockets. Ask for
        # more so that a sender can close as early as it does on the other
        # routes. Linux caps this, so the close times are part of the result.
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        listener.bind((LOCAL, 0))
        listener.listen()
        listener.settimeout(10)
        port = listener.getsockname()[1]
        return case("direct", payloads, pause, patience, port, listener)


def forward(side, payloads, pause, patience):
    with local_pair() as (_, _, port, listener):
        return case(side, payloads, pause, patience, port, listener)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pause", type=float, default=80, help="seconds before the readers resume"
    )
    parser.add_argument(
        "--patience", type=float, default=120, help="seconds to wait for more bytes"
    )
    parser.add_argument(
        "--sizes", type=int, nargs="+", default=SIZES, help="payload sizes in KiB"
    )
    args = parser.parse_args()
    require(len(args.sizes) <= 32, "one session holds at most 32 payloads")
    data = hashlib.shake_128(b"ordinary close").digest(max(args.sizes) << 10)
    payloads = [data[: size << 10] for size in args.sizes]
    rest = payloads, args.pause, args.patience
    total, failures = Counter(), []
    # The routes overlap so that their senders close at the same time. Print
    # one at a time, and never let a route that fails hide another's rows.
    with ThreadPoolExecutor(3) as pool:
        jobs = {
            "direct": pool.submit(direct, *rest),
            "app": pool.submit(forward, "app", *rest),
            "target": pool.submit(forward, "target", *rest),
        }
        for route, job in jobs.items():
            try:
                lines, totals = job.result()
            except (RuntimeError, OSError, ValueError, EOFError) as error:
                failures.append(f"the {route} route stopped ({type(error).__name__})")
                continue
            print(*lines, sep="\n", flush=True)
            names = ", ".join(f"{count} {name}" for name, count in totals.items())
            print(f"{route} total - {names}.", flush=True)
            if route == "direct" and totals["complete"] != len(payloads):
                failures.append("direct TCP did not deliver every payload")
            total += totals
    if total["corrupt"]:
        failures.append("a partial or altered payload looked complete")
    for name in ("stuck", "failed"):
        if total[name]:
            failures.append(f"{total[name]} payloads were {name}")
    require(not failures, "; ".join(failures))
    if total["short"]:
        print(f"{total['short']} completed payloads were short and ended in a reset.")
        sys.exit(SHORT)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError, subprocess.SubprocessError) as error:
        sys.exit(f"Paused reader check failed ({type(error).__name__})")
