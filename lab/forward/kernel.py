"""Report kernel events on a socket whose peer sends FIN, then leaves or waits."""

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


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f"Kernel probe failed ({type(error).__name__})")
