"""Drive both real operator roles on loopback, keeping the private displays in memory."""

import argparse
import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path

if sys.version_info < (3, 11):
    raise SystemExit(
        "Portchime physical tests require Python 3.11 or later. Check python3 --version."
    )

HERE = Path(__file__).resolve().parent
# Import this first. The desktop fixture puts another run.py ahead of it.
from run import PAUSES

sys.path.insert(0, str(HERE.parents[1] / "ci"))
from desktop import PROMPT
from pairing import (
    CODE_LINE,
    CODE_PROMPT,
    COMPARE_HEADER,
    COMPARE_PROMPT,
    NOT_FOUND_PROMPT,
    Screen,
    free_port,
    leaked,
    require,
)

LOCAL = "127.0.0.1"


class Console(Screen):
    def __init__(self, child, master, report):
        super().__init__(child, master)
        self.report = report
        self.cursor = 0
        self.redirected = b""

    def pump(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        output = self.child.stdout
        ready, _, _ = select.select([self.master, output], [], [], remaining)
        if self.master in ready:
            self.read(0)
        if output in ready:
            part = os.read(output.fileno(), 8192)
            if not part:
                output.close()
            self.redirected += part
            require(len(self.redirected) < 65536, "Oversized role output")

    def wait_for(self, marker):
        deadline = time.monotonic() + 45
        while marker not in self.screen[self.cursor :]:
            require(not self.child.stdout.closed, "Role stopped before prompt")
            self.pump(deadline)
        # Each grant must actually present a fresh hidden prompt.
        self.cursor = self.screen.index(marker, self.cursor) + len(marker)

    def wait_for_either(self, first, second):
        deadline = time.monotonic() + 45
        while True:
            window = self.screen[self.cursor :]
            if first in window:
                self.cursor = self.screen.index(first, self.cursor) + len(first)
                return first
            if second in window:
                return second
            require(not self.child.stdout.closed, "Role stopped before prompt")
            self.pump(deadline)

    def finish_role(self, deadline, benchmark):
        while not self.child.stdout.closed:
            self.pump(deadline)
        while self.read(0):
            pass
        code = self.child.wait(timeout=max(0, deadline - time.monotonic()))
        require(termios.tcgetattr(self.master)[3] & termios.ECHO, "Terminal echo stayed off")
        raw = self.report.read_bytes()
        result = json.loads(raw)
        require(result["topology"] == "loopback", "Wrong topology")
        require(result["role"] == self.report.stem, "Wrong role")
        require(
            result["cleanup"] == "complete"
            and result["local_save"] == "saved"
            and result["peer_save"] == "reported_saved"
            and result["initial_grants"] == 0
            and result["unpair_verified"],
            "Missing pairing or cleanup evidence",
        )
        status = result["status"]
        require(
            (code == 0 and status == "passed")
            or (benchmark and code == 2 and status == "below_threshold"),
            "Role failed",
        )
        return result, raw


@contextmanager
def role(name, root, options):
    master, slave = pty.openpty()
    report = root / f"{name}.json"
    try:
        # Each role and its CLI share a private foreground process group. Leave
        # the slave open until the last read so tty closure cannot hide output.
        with subprocess.Popen(
            [sys.executable, "-B", HERE / "run.py", name, *options, "--report", report],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),  # noqa: PLW1509
        ) as child:
            display = Console(child, master, report)
            try:
                yield display
            finally:
                # Give the role a chance to remove its disposable store before
                # terminating any surviving processes in this test session.
                if child.poll() is None:
                    # macOS can hold the exiting session leader until the
                    # last private terminal output has been drained.
                    with suppress(ProcessLookupError, subprocess.TimeoutExpired, TimeoutError):
                        if not child.stdout.closed:
                            os.killpg(child.pid, signal.SIGINT)
                            deadline = time.monotonic() + 8
                            while not child.stdout.closed:
                                display.pump(deadline)
                        child.wait(timeout=1)
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
    finally:
        os.close(master)
        os.close(slave)


def failure_stages(root):
    stages = []
    for name in ("host", "client"):
        with suppress(OSError, ValueError, KeyError, TypeError):
            stage = json.loads((root / f"{name}.json").read_bytes())["stage"]
            if re.fullmatch(r"[a-z_]{1,36}", stage):
                stages.append(f"{name} {stage}")
    return ", ".join(stages)


def exercise(args, root):
    options = ["--rehearsal", "--bind", LOCAL, "--port", str(free_port(socket.SOCK_DGRAM))]
    if args.exe:
        options.extend(["--exe", str(args.exe.resolve())])
    if args.benchmark:
        options.extend(["--benchmark", "--control-port", str(free_port())])
    if args.relay:
        options.extend(["--relay", args.relay])
    stage = "report setup"
    try:
        if args.reports:
            args.reports.mkdir(mode=0o700, parents=True, exist_ok=True)
            for name in ("host.json", "client.json"):
                require(not os.path.lexists(args.reports / name), "Existing report")
            root = args.reports
        stage = "host code"
        with ExitStack() as stack:
            host_options = options + (["--client", LOCAL] if args.benchmark else [])
            host = stack.enter_context(role("host", root, host_options))
            host.wait_for(b"Type ready to show a pairing code")
            stage = "client code"
            client = stack.enter_context(role("client", root, [*options, "--host", LOCAL]))
            client.wait_for(CODE_PROMPT)
            host.enter(b"ready")
            code, address = host.offer()
            client.enter(code, hidden=False)
            stage = "pairing comparison"
            if client.wait_for_either(NOT_FOUND_PROMPT, COMPARE_PROMPT) == NOT_FOUND_PROMPT:
                require(sys.platform != "darwin", "macOS discovery fell back to typed address")
                client.enter(address, hidden=False)
            first, second = host.comparison(), client.comparison()
            require(first == second, "Comparison mismatch")
            host.enter(b"match", hidden=False)
            client.enter(b"match", hidden=False)
            if args.relay:
                stage = "client move"
                client.wait_for(b"Move this computer")
                client.wait_for(b"Type ready when it is back online")
                client.enter(b"ready")
            # A grant before the client's first list would look like an initial grant.
            stage = "client list"
            deadline = time.monotonic() + 45
            while b"Waiting for code" not in client.redirected:
                require(not client.child.stdout.closed, "Client stopped before its list")
                client.pump(deadline)
            if args.relay:
                host.wait_for(b"Type ready once the client is waiting")
                host.enter(b"ready")
            for index in range(1, 4):
                stage = f"grant {index}"
                if index == 3:
                    if args.relay:
                        for phase in PAUSES:
                            stage = f"{phase.decode()} pause"
                            client.wait_for(b"Type ready when it is back online")
                            client.enter(b"ready")
                        stage = "grant 3"
                    host.wait_for(PROMPT)
                    host.enter(b"laptop")
                    host.wait_for(b"Device name did not match.")
                host.wait_for(PROMPT)
                host.enter(b"phone")

            stage = "role completion"
            deadline = time.monotonic() + (390 if args.benchmark else 240 if args.relay else 90)
            server, a = host.finish_role(deadline, args.benchmark)
            guest, b = client.finish_role(deadline, args.benchmark)
            stage = "report verification"
            require(server["grant_retries"] == 1, "Missed the mistyped device name")
            require(
                guest["client_rejected_unlisted_web"]
                and (args.relay or guest["retained_session_denied"]),
                "Missing denial evidence",
            )
            recovered = {"restarted"}
            if args.relay:
                recovered |= {phase.decode() for phase in PAUSES}
            require(guest["answered_s"].keys() == recovered, "Missing recovery evidence")
            require(
                set(server["paths"]) == {"relayed" if args.relay else "direct"},
                "Unexpected network path",
            )
            require(re.fullmatch("[0-9a-f]{16}", server["run_id"]), "Invalid run ID")
            require(server["run_id"] == guest["run_id"], "Mismatched reports")
            require(len(CODE_LINE.findall(host.screen)) == 1, "Expected one pairing code")
            for display in (host, client):
                require(COMPARE_HEADER in display.screen, "Missing comparison prompt")
                combined = a + b + display.redirected
                require(
                    not leaked(combined, codes=(code,), words=first, addresses=(address,))
                    and b"https://" not in combined,
                    "Private output escaped",
                )
            return "below_threshold" in (server["status"], guest["status"])
    except (Exception, KeyboardInterrupt, SystemExit):  # noqa: BLE001
        # Exceptions and child command lines can include private values.
        detail = "" if stage == "report setup" else failure_stages(root)
        suffix = f" ({detail})" if detail else ""
        raise SystemExit(f"Loopback rehearsal failed during {stage}{suffix}") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, help="Desktop executable to test on both sides")
    parser.add_argument("--benchmark", action="store_true", help="Include the TCP comparison")
    parser.add_argument("--relay", help="Use this relay, with the pauses answered immediately")
    parser.add_argument("--reports", type=Path, help="Save host.json and client.json here")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with tempfile.TemporaryDirectory(dir="/tmp") as root:
        below = exercise(args, Path(root))
    if below:
        print("Loopback checks completed. Throughput was below the target.")
        return 2
    print("Loopback rehearsal passed. Both reports matched.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
