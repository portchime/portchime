"""Report what the kernel tells a socket when its peer finishes, leaves, or waits."""

import argparse
import errno
import platform
import select
import socket
import struct
import sys
import time

from reader import keepalive
from run import LOCAL, require

KQUEUE = hasattr(select, "kqueue")
EPOLL = {
    "IN": getattr(select, "EPOLLIN", 0),
    "OUT": getattr(select, "EPOLLOUT", 0),
    "RDHUP": getattr(select, "EPOLLRDHUP", 0),
    "HUP": getattr(select, "EPOLLHUP", 0),
    "ERR": getattr(select, "EPOLLERR", 0),
}


class Watch:
    """Register one socket the way the Rust runtime does, edge-triggered both ways."""

    def __init__(self, sock):
        if KQUEUE:
            self.queue = select.kqueue()
            flags = select.KQ_EV_ADD | select.KQ_EV_CLEAR
            filters = (select.KQ_FILTER_READ, select.KQ_FILTER_WRITE)
            self.queue.control([select.kevent(sock, f, flags) for f in filters], 0)
        else:
            self.queue = select.epoll()
            interest = EPOLL["IN"] | EPOLL["OUT"] | EPOLL["RDHUP"] | select.EPOLLET
            self.queue.register(sock, interest)

    def events(self, wait):
        """Return the event names and whether the runtime would call any an error."""
        names, error = [], False
        if KQUEUE:
            for event in self.queue.control(None, 8, wait):
                side = "read" if event.filter == select.KQ_FILTER_READ else "write"
                eof = bool(event.flags & select.KQ_EV_EOF)
                code = errno.errorcode.get(event.fflags, event.fflags)
                names.append(f"{side}(eof={int(eof)},fflags={code})")
                # An end of file that carries an error code is the error event.
                failed = bool(event.flags & select.KQ_EV_ERROR)
                error |= failed or (eof and event.fflags != 0)
        else:
            for _, mask in self.queue.poll(wait):
                names.append(
                    "|".join(name for name, bit in EPOLL.items() if mask & bit)
                )
                error |= bool(mask & EPOLL["ERR"])
        return names, error


def pending(sock):
    code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    return errno.errorcode.get(code, code) if code else "none"


def case(action, probe, hold):
    with socket.socket() as listener:
        listener.bind((LOCAL, 0))
        listener.listen(1)
        peer = socket.create_connection(listener.getsockname(), 5)
        observed = listener.accept()[0]
    with peer, observed:
        observed.setblocking(False)
        if probe:
            keepalive(observed)
        watch = Watch(observed)
        watch.events(0.05)
        peer.sendall(b"q")
        peer.shutdown(socket.SHUT_WR)
        after_fin, early = watch.events(0.3)
        require(not early, "error before the peer acted")
        require(observed.recv(8) == b"q" and observed.recv(8) == b"", "missing FIN")
        if action == "reset":
            linger = struct.pack("ii", 1, 0)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        start = time.monotonic()
        if action != "wait":
            peer.close()
        # A repeated end of file without an error is not a failure, so keep
        # watching until an error arrives or the interval ends.
        later, error = [], False
        while not error and time.monotonic() - start < hold:
            names, error = watch.events(max(0.0, hold - (time.monotonic() - start)))
            later += names
        elapsed = time.monotonic() - start
        # Reading the pending error clears it, so sample it last and twice.
        first, second = pending(observed), pending(observed)
        if action == "wait":
            observed.setblocking(True)
            observed.sendall(b"r")
            observed.shutdown(socket.SHUT_WR)
            require(peer.recv(8) == b"r" and peer.recv(8) == b"", "late reply lost")
    outcome = (
        f"error after {elapsed:.3f} s" if error else f"no error in {elapsed:.3f} s"
    )
    print(
        f"FIN then {action}, {'with' if probe else 'without'} keepalive - "
        f"after FIN {' '.join(after_fin) or 'no event'}. "
        f"After the peer's action {' '.join(later) or 'no event'}, {outcome}. "
        f"Pending error {first}, then {second}.",
        flush=True,
    )
    require(second == "none", "pending error was not cleared")
    expected_error = "EPIPE" if sys.platform == "linux" else "ECONNRESET"
    if action == "wait":
        require(not error and first == "none", "healthy silent peer raised an error")
    elif action == "reset":
        require(error and first == expected_error, "missing expected reset error after FIN")
    elif action == "close" and probe:
        require(error and first == expected_error, "missing expected close error with keepalive")
    elif action == "close" and not probe and sys.platform == "linux":
        require(not error and first == "none", "Linux close without keepalive raised an error")


# The state byte that Linux returns first from TCP_INFO.
STATES = {
    1: "ESTABLISHED",
    4: "FIN_WAIT1",
    5: "FIN_WAIT2",
    6: "TIME_WAIT",
    7: "CLOSE",
    8: "CLOSE_WAIT",
    9: "LAST_ACK",
    11: "CLOSING",
}


def state(sock):
    if sys.platform != "linux":
        return "state unknown"
    code = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
    return STATES.get(code, str(code))


def unread(steps, hold):
    """Leave a payload unread while the peer acts, then take the error and read on.

    A forward that is blocked elsewhere is in this position. The pending error
    must tell it whether the payload it has not read yet is complete.
    """
    with socket.socket() as listener:
        listener.bind((LOCAL, 0))
        listener.listen(1)
        peer = socket.create_connection(listener.getsockname(), 5)
        observed = listener.accept()[0]
    sent = 0
    with peer, observed:
        observed.setblocking(False)
        keepalive(observed)
        watch = Watch(observed)
        before = []
        if "reset" in steps:
            # macOS can refuse this once both directions have finished.
            linger = struct.pack("ii", 1, 0)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        for step in steps:
            if step == "payload":
                peer.sendall(b"p" * 32768)
                sent += 32768
            elif step == "overfill":
                # Fill both sockets until nothing moves. The rest stays with the
                # sender, so its FIN cannot arrive.
                peer.setblocking(False)
                idle = time.monotonic()
                while time.monotonic() - idle < 0.5:
                    try:
                        sent += peer.send(b"p" * 65536)
                        idle = time.monotonic()
                    except BlockingIOError:
                        time.sleep(0.01)
            elif step == "FIN":
                peer.shutdown(socket.SHUT_WR)
            elif step == "own FIN":
                observed.shutdown(socket.SHUT_WR)
            elif step == "own overfill":
                # The peer never reads this, so its close becomes a reset.
                try:
                    while True:
                        observed.send(b"o" * 65536)
                except BlockingIOError:
                    pass
            time.sleep(0.2)
            before.append(state(observed))
            if step in ("reset", "close"):
                peer.close()
        start = time.monotonic()
        error = False
        while not error and time.monotonic() - start < hold:
            _, error = watch.events(max(0.0, hold - (time.monotonic() - start)))
        elapsed = time.monotonic() - start
        after, first = state(observed), pending(observed)
        count, end = 0, "nothing further"
        try:
            while chunk := observed.recv(1 << 18):
                count += len(chunk)
            end = "clean EOF"
        except BlockingIOError:
            pass
        except OSError as failure:
            end = errno.errorcode.get(failure.errno, str(failure.errno))
    print(
        f"Unread, {', '.join(steps)} - {before[-1]} before the peer left, "
        f"{'error' if error else 'no error'} after {elapsed:.3f} s, {after}. "
        f"Pending error {first}, then "
        f"{'all' if count == sent else f'only {count}'} of {sent} bytes and {end}.",
        flush=True,
    )
    # Without a short payload, ECONNRESET, and clean EOF here, nothing shows
    # that clearing ECONNRESET exposes a truncated clean EOF.
    if "overfill" in steps:
        require(error, "overfill control did not observe an error event")
        require(first == "ECONNRESET", f"overfill control observed {first} instead of ECONNRESET")
        require(0 < count < sent, "overfill control did not deliver a partial payload")
        require(end == "clean EOF", f"overfill control ended with {end} instead of clean EOF")
        if sys.platform == "linux":
            require(before[-1] == "ESTABLISHED", "overfill control reached FIN before reset")
    else:
        require(count == sent, "unexpected short payload")
        require(end == "clean EOF", f"complete unread payload ended with {end}")
    if steps == ("payload", "reset"):
        require(error and first == "ECONNRESET", "unread reset without FIN did not report ECONNRESET")
        if sys.platform == "linux":
            require(before[-1] == "ESTABLISHED", "unread reset without FIN was not ESTABLISHED")
    elif steps in (("payload", "FIN", "reset"), ("payload", "FIN", "close")):
        require(error, f"unread {', '.join(steps)} did not observe an error event")
        if sys.platform == "linux":
            require(before[-1] == "CLOSE_WAIT", f"unread {', '.join(steps)} was not in CLOSE_WAIT")
            require(first == "EPIPE", f"unread {', '.join(steps)} observed {first} instead of EPIPE")
        elif sys.platform == "darwin":
            require(
                first == "ECONNRESET",
                f"unread {', '.join(steps)} observed {first} instead of ECONNRESET",
            )
    elif steps == ("payload", "FIN", "own overfill", "own FIN", "close") and sys.platform == "linux":
        require(error, "LAST_ACK control did not observe an error event")
        require(before[-1] == "LAST_ACK", "LAST_ACK control was not in LAST_ACK")
        require(first == "ECONNRESET", f"LAST_ACK control observed {first} instead of ECONNRESET")
    # This is the rule the forward relies on to keep reading.
    if sys.platform == "linux" and first == "EPIPE":
        require(before[-1] == "CLOSE_WAIT", "EPIPE before the peer's FIN")
        require(count == sent and end == "clean EOF", "EPIPE before a complete payload")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hold", type=float, default=100, help="seconds to watch")
    args = parser.parse_args()
    print(platform.system(), platform.release(), platform.machine(), flush=True)
    for action in ("reset", "close", "wait"):
        case(action, True, args.hold)
    # Without keepalive the observer sends nothing, so only the closing
    # kernel's own action can raise an error.
    case("close", False, args.hold)
    for steps in (
        ("payload", "reset"),
        ("overfill", "FIN", "reset"),
        ("payload", "FIN", "reset"),
        ("own FIN", "payload", "FIN", "reset"),
        ("payload", "FIN", "own FIN", "reset"),
        ("payload", "FIN", "own overfill", "own FIN", "close"),
    ):
        unread(steps, 1)
    unread(("payload", "FIN", "close"), args.hold)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f"Kernel probe failed ({type(error).__name__})")
