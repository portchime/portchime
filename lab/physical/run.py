"""Run one side of a private two-computer Portchime test and save a redacted report."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import resource
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import ExitStack, closing, contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path

if sys.version_info < (3, 11):
    raise SystemExit(
        "Portchime physical tests require Python 3.11 or later. Check python3 --version."
    )

from contextlib import chdir

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "ci"))
sys.path.insert(0, str(HERE.parent / "forward"))
import desktop
import fixture
import pairing
import throughput

LOCAL = "127.0.0.1"
V1_LIFETIME = 600
IO = 25
# A peer may list, check denials, and bind forwards before reaching the next target.
PEER_IO = 180
# The host waits this long while an operator moves the client or puts it to sleep.
OPERATOR = 3600
# The forward has to answer again within this time after the client resumes.
RECOVERY = 60
# The operator is asked for five minutes. Brief wakes during sleep do not count.
SLEPT = 240
# Read-only requests can repeat after these. Anything else ends the run.
RETRYABLE = ("connection_failed", "session_interrupted", "network_timeout", "relay_unreachable")
# iroh limits its public relays to roughly 1 Mbit/s.
RELAY_SIZE = 1 << 20
FUNCTIONAL_DOWNLOAD = 120
CPU = resource.RUSAGE_CHILDREN
# Each phase names the request that proves recovery, in the order of the trial.
PAUSES = {
    b"sleep": b"Put this computer to sleep for five minutes, then wake it.",
    b"switch": b"Switch this computer to a different network.",
}


def require(condition, reason):
    if not condition:
        raise CheckFailed(reason)


class CheckFailed(Exception):
    """Only fixed diagnostic codes may enter a report."""


def source():
    inputs = [
        ROOT / "Cargo.lock",
        ROOT / "crates/portchime/Cargo.toml",
        *sorted((ROOT / "crates/portchime/src").rglob("*.rs")),
        ROOT / "ci/desktop.py",
        ROOT / "ci/pairing.py",
        HERE.parent / "forward/fixture.py",
        HERE.parent / "forward/benchmark.py",
        HERE / "run.py",
        HERE / "throughput.py",
    ]
    digest = hashlib.sha256()
    for path in inputs:
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())

    def object_id(value):
        return value if re.fullmatch("[a-f0-9]{40}", value) else None

    def metadata(filename):
        path = ROOT / filename
        return object_id(path.read_text().strip()) if path.is_file() else None

    if (ROOT / ".git").exists():

        def git(*args):
            return (
                subprocess.check_output(
                    ["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL, timeout=5
                )
                .decode()
                .strip()
            )

        revision = object_id(git("rev-parse", "HEAD"))
        dirty = bool(git("status", "--porcelain", "--", *(str(p) for p in inputs)))
        tree = None if dirty else object_id(git("rev-parse", "HEAD^{tree}"))
    else:
        revision = metadata("SOURCE_REVISION")
        tree = metadata("SOURCE_TREE")
        dirty = None
    return {
        "source_sha256": digest.hexdigest(),
        "base_revision": revision,
        "source_tree": tree,
        "modified_inputs": dirty,
    }


def cpu_seconds():
    usage = resource.getrusage(CPU)
    return usage.ru_utime + usage.ru_stime


def write_progress(message):
    # A closed terminal must not turn a successful cleanup into a failure.
    # Buffering can retry the failed flush at shutdown and replace the exit status.
    with suppress(OSError):
        os.write(sys.stdout.fileno(), message.encode("ascii"))


class Report:
    def __init__(self, stream, args):
        self.stream = stream
        self.start = self.phase = time.monotonic()
        self.cpu_start = cpu_seconds()
        release = platform.mac_ver()[0] if sys.platform == "darwin" else platform.release()
        self.data = {
            "schema": 4,
            "role": args.role,
            "run_id": None,
            "topology": "loopback" if args.rehearsal else "private_ipv4",
            "link": args.link,
            "relay": args.relay is not None,
            "started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "os": sys.platform,
            "os_version": re.match(r"[0-9.]*", release)[0],
            "architecture": platform.machine(),
            "python": platform.python_version(),
            "benchmark_requested": args.benchmark,
            "status": "running",
            "checks": [],
            "stage_seconds": {},
            "timing_s": {},
            "pairing_attempts": [],
            "grant_poll_failures": {},
            "local_save": "not_started",
            "peer_save": "unknown",
            "cleanup": "not_started",
        }
        args.evidence = self
        self.stage("preflight")

    def record(self, kind, seconds):
        timing = self.data["timing_s"][self.data["stage"]]
        timing[kind] = round(timing.get(kind, 0) + seconds, 4)

    @contextmanager
    def measure(self, kind):
        start = time.monotonic()
        try:
            yield
        finally:
            self.record(kind, time.monotonic() - start)

    def fail(self, error):
        # A second exception while disposing of the test stores must not
        # replace the original stage, exit status, or system error number.
        if "failure" in self.data:
            return
        stage = self.data["stage"]
        self.data["failure"] = failure_code(error, stage)
        self.data["status"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
        if self.data["failure"] == "system_error":
            self.data["errno"] = error.errno
        self.data["stage_seconds"][stage] = round(time.monotonic() - self.phase, 3)

    def save(self):
        self.data["elapsed_s"] = round(time.monotonic() - self.start, 3)
        self.data["child_cpu_s"] = round(cpu_seconds() - self.cpu_start, 3)
        self.stream.seek(0)
        json.dump(self.data, self.stream, indent=2, allow_nan=False)
        self.stream.write("\n")
        self.stream.truncate()
        self.stream.flush()

    def stage(self, name, **observations):
        now = time.monotonic()
        if "stage" in self.data:
            previous = self.data["stage"]
            self.data["stage_seconds"][previous] = round(now - self.phase, 3)
            self.data["checks"].append(previous)
        self.phase = now
        self.data["timing_s"][name] = {}
        self.data.update(stage=name, **observations)
        self.save()
        write_progress(f"[{self.data['role']}] {name.replace('_', ' ')}\n")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See run.py --help.\n")


def arguments():
    parser = Parser(description=__doc__)
    parser.add_argument("role", choices=["host", "client"])
    parser.add_argument("--bind", required=True, help="Local private IPv4 address")
    parser.add_argument("--host", help="Expected host IP, required on the client")
    parser.add_argument(
        "--relay",
        help="Reach the host through this https:// relay after pairing on a shared network",
    )
    parser.add_argument("--port", type=int, default=43773, help="Host UDP session port")
    parser.add_argument("--report", type=Path, help="New JSON file. Existing files are preserved.")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Show the setup check without creating any profiles",
    )
    parser.add_argument("--exe", type=Path, default=ROOT / "target/release/portchime")
    parser.add_argument(
        "--link", choices=["ethernet", "wifi", "mixed", "virtual", "unknown"], default="unknown"
    )
    parser.add_argument(
        "--benchmark", action="store_true", help="Also compare with direct TCP on an isolated link"
    )
    parser.add_argument(
        "--client", help="Approved direct TCP client IP, required on the benchmark host"
    )
    parser.add_argument(
        "--control-port", type=int, default=43774, help="Optional benchmark TCP port"
    )
    parser.add_argument("--rehearsal", action="store_true", help="Use loopback only")
    args = parser.parse_args()
    if args.report is None and not args.preflight:
        args.report = Path(f"p06-{args.role}-{time.time_ns()}.json")
        print(f"Report file {args.report.name}", flush=True)
    args.exe = args.exe.resolve()
    return args


def preflight(args):
    require(0 < args.port <= 65535 and 0 < args.control_port <= 65535, "invalid_port")
    require((args.host is not None) == (args.role == "client"), "check_host_argument")
    require(
        (args.client is not None) == (args.role == "host" and args.benchmark),
        "check_client_argument",
    )
    require(
        args.relay is None or re.fullmatch(r"https://[A-Za-z0-9.:-]+/?", args.relay),
        "check_relay_url",
    )
    require(not (args.relay and args.benchmark), "benchmark_needs_a_direct_link")
    require(args.bind, "missing_bind_address")
    for value in (args.bind, args.host, args.client):
        if value is None:
            continue
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError:
            raise CheckFailed("use_numeric_ipv4") from None
        require(
            ip.is_loopback if args.rehearsal else any(ip in net for net in throughput.PRIVATE),
            "use_private_link_or_loopback_rehearsal",
        )
    if not args.rehearsal:
        require(args.bind not in (args.host, args.client), "use_distinct_computers")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((args.bind, args.port if args.role == "host" else 0))
    require(sys.platform in ("linux", "darwin"), "unsupported_platform")
    require(args.exe.is_file() and os.access(args.exe, os.X_OK), "build_desktop_first")
    build = source()
    build.update(
        binary_sha256=hashlib.sha256(args.exe.read_bytes()).hexdigest(),
        lock_sha256=hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest(),
    )
    help_text = subprocess.run(
        [args.exe, "grant", "--help"], capture_output=True, timeout=5, check=False
    )
    require(help_text.returncode == 0, "build_with_desktop")
    with open("/dev/tty", "rb", buffering=0) as tty:
        require(os.tcgetpgrp(tty.fileno()) == os.getpgrp(), "private_terminal_required")
    args.session = f"{args.host or args.bind}:{args.port}"
    args.route = args.relay or args.session
    if args.relay:
        fixture.SIZE = RELAY_SIZE
    # Compare only portable source inputs. The two platform executables can differ.
    args.hello = (
        b"P06/3"
        + bytes([args.benchmark, args.relay is not None])
        + bytes.fromhex(build["source_sha256"])
    )
    mode = "functional and benchmark" if args.benchmark else "functional"
    if args.relay:
        mode += " through a relay"
    print(
        f"Compare on both screens before pairing - {mode}, source {build['source_sha256'][:16]}",
        flush=True,
    )
    return build


def wait_for_input(argv, tty, report, limit, *, pairing_command, approving):
    # Only the CLI reads invitations, comparisons, and approvals. Sample terminal
    # mode to estimate prompt time without intercepting input or private output.
    fd = tty.fileno()
    require(termios.tcgetattr(fd)[3] & termios.ECHO, "terminal_echo_required")
    budget = limit
    issued = previous = time.monotonic()
    reminders = iter((60, 30, 10))
    reminder = next(reminders)
    with subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as child:
        try:
            while True:
                hidden = not termios.tcgetattr(fd)[3] & (termios.ECHO | termios.ECHONL)
                try:
                    stdout, stderr = child.communicate(timeout=0.05)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    return subprocess.CompletedProcess(argv, child.returncode, stdout, stderr)
                finally:
                    now = time.monotonic()
                    elapsed = now - previous
                    previous = now
                    if hidden:
                        report.record("operator", elapsed)
                    else:
                        report.record("pairing_exchange" if pairing_command else "local", elapsed)
                        budget -= elapsed
                if budget <= 0:
                    raise CheckFailed("pairing_timeout" if pairing_command else "command_timeout")
                if approving and reminder and now - issued >= V1_LIFETIME - reminder:
                    print(
                        f"About {reminder}s left on the host invitation. Check both screens.",
                        flush=True,
                    )
                    reminder = next(reminders, None)
        except KeyboardInterrupt:
            # The 50 ms samples are shorter than the CLI's 500 ms close
            # allowance. Let it cancel the attempt and restore its terminal.
            if child.poll() is None:
                with suppress(ProcessLookupError, subprocess.TimeoutExpired):
                    child.send_signal(signal.SIGINT)
                    child.communicate(timeout=1)
            raise
        finally:
            if child.poll() is None:
                child.kill()


def restore_terminal(tty, original):
    # A hangup can invalidate the terminal before the interrupt unwinds.
    # Preserve an active error but surface any standalone restoration failure.
    unwinding = sys.exception() is not None
    try:
        termios.tcsetattr(tty, termios.TCSANOW, original)
    except (OSError, termios.error):
        if not unwinding:
            raise


def cli(args, *command, denied=None, limit=IO):
    profile = "server" if args.role == "host" else "client"
    interactive = command[0] in ("pair", "grant")
    with ExitStack() as stack:
        if interactive:
            # A timed-out process cannot restore echo after SIGKILL.
            tty = stack.enter_context(open("/dev/tty", "rb", buffering=0))
            stack.callback(restore_terminal, tty, termios.tcgetattr(tty))
        argv = [args.exe, "--profile", profile, *command]
        pair_input = command[:2] in (("pair", "join"), ("pair", "approve"))
        if pair_input or command[0] == "grant":
            result = wait_for_input(
                argv,
                tty,
                args.evidence,
                V1_LIFETIME + IO if pair_input else limit,
                pairing_command=pair_input,
                approving=command[:2] == ("pair", "approve"),
            )
        else:
            network = command[0] in ("list", "open")
            with args.evidence.measure("network" if network else "local"):
                try:
                    result = subprocess.run(
                        argv,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=limit,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    raise CheckFailed("network_timeout" if network else "command_timeout") from None
    if denied is None:
        if result.returncode or result.stderr:
            for phrase, reason in (
                (b"protected key store", "store_unavailable"),
                (b"declined", "pairing_declined"),
                (b"cancelled", "cancelled"),
                (b"host save is unconfirmed", "pairing_unconfirmed"),
                (b"host save status unknown", "pairing_unconfirmed"),
                (b"host saved", "pairing_unconfirmed"),
                (b"host already saved", "pairing_unconfirmed"),
                (b"expired", "invitation_expired"),
                (b"timed out", "network_timeout"),
                (b"invitation not accepted", "invitation_rejected"),
                (b"invalid invitation", "check_invitation_and_address"),
                (b"incomplete or oversized input", "check_invitation_and_address"),
                (b"invalid pairing input", "check_invitation_and_address"),
                (b"connection lost", "session_interrupted"),
                (b"could not connect", "connection_failed"),
                (b"could not issue", "invitation_failed"),
                (b"interrupted", "session_interrupted"),
                (b"device name did not match", "check_device_name"),
                (b"no longer recognizes this device", "device_removed"),
                (b"could not reach the relay", "relay_unreachable"),
                (b"another forward from this profile", "relay_in_use"),
                (b"too many sessions", "session_limit"),
                (b"invalid route", "check_route"),
                (b"missing or has changed", "preview_expired"),
            ):
                if phrase in result.stderr:
                    raise CheckFailed(reason)
            raise CheckFailed("command_failed")
    else:
        require(
            result.returncode == 1 and not result.stdout and denied in result.stderr,
            "expected_denial_missing",
        )
    return result.stdout


def route_args(args):
    # The address used for pairing is gone once the client changes networks.
    return ["--route", args.route, *([] if args.relay else ["--bind", args.bind])]


def listing(args, *, limit=IO):
    output = cli(args, "list", "laptop", *route_args(args), limit=limit)
    entries = {}
    for line in output.splitlines():
        match = desktop.ENTRY.fullmatch(line)
        require(match, "unexpected_listing")
        name, service, grant = [v.decode() for v in match.groups()]
        require(name not in entries, "duplicate_service")
        entries[name] = (service, grant)
    return entries


def await_grant(args, before, added):
    print(f"Waiting for {added} on the host. Ctrl-C stops this run.", flush=True)
    while True:
        # Each unchanged List confirms that the peer is responsive. Only
        # read-only retries share this deadline. Never replay an approval.
        deadline = time.monotonic() + IO
        for attempt in range(3):
            try:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "network_timeout")
                current = listing(args, limit=remaining)
                break
            except CheckFailed as error:
                reason = str(error)
                if reason not in RETRYABLE:
                    raise
                counts = args.evidence.data["grant_poll_failures"]
                counts[reason] = counts.get(reason, 0) + 1
                args.evidence.save()
                if attempt == 2 or time.monotonic() + 0.5 >= deadline:
                    raise
                with args.evidence.measure("peer_wait"):
                    time.sleep(0.5)
        if current != before:
            require(
                current.keys() == before.keys() | {added} and before.items() <= current.items(),
                "unexpected_grant_change",
            )
            return current
        with args.evidence.measure("peer_wait"):
            time.sleep(1.25)


def open_args(args, listeners):
    (first, address), *others = listeners.items()
    command = ["open", "laptop", first, *route_args(args), "--listen", desktop_address(address)]
    for name, address in others:
        command += ["--also", f"{name}={desktop_address(address)}"]
    return command


def desktop_address(address):
    return f"{address[0]}:{address[1]}"


def refused(args, service, reason=b"access denied", address=(LOCAL, 13773)):
    cli(args, *open_args(args, {service: address}), denied=reason)


def wait_for_listener(stdout):
    # A partial line is not readiness. Consume just the prefix so any extra
    # stdout in the same write remains visible to the final denial check.
    expected = b"Listening.\n"
    deadline = time.monotonic() + IO
    while expected:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([stdout], [], [], left)[0], "network_timeout")
        data = os.read(stdout.fileno(), len(expected))
        require(data and expected.startswith(data), "forward_not_ready")
        expected = expected[len(data) :]


@contextmanager
def forward(args, **listeners):
    command = [args.exe, "--profile", "client", *open_args(args, listeners)]
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0
    ) as process:
        try:
            with args.evidence.measure("network"):
                wait_for_listener(process.stdout)
            yield process
        finally:
            if process.poll() is None:
                # SIGKILL would leave the host waiting for QUIC's idle timeout
                # and could make the next phase see a second active stream.
                with suppress(ProcessLookupError, subprocess.TimeoutExpired):
                    process.send_signal(signal.SIGINT)
                    process.wait(timeout=5)
                if process.poll() is None:
                    process.kill()


@contextmanager
def forwards(args, code_addr, web_addr):
    # A relay delivers only to the newest connection for a device key, so one
    # command has to carry both services there.
    if args.relay:
        with forward(args, code=code_addr, web=web_addr) as process:
            yield process, process
    else:
        with forward(args, code=code_addr) as code, forward(args, web=web_addr) as web:
            yield code, web


def receive(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        require(chunk, "early_eof")
        data.extend(chunk)
    return bytes(data)


def expect(sock, data):
    require(receive(sock, len(data)) == data, "unexpected_fixture_bytes")


def http(sock, phase, size=0):
    marker = os.urandom(16).hex().encode()
    sock.sendall(b"GET /" + phase + b"/" + marker + b" HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n")
    expect(sock, response(marker, size))
    return receive(sock, size)


def response(marker, size):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Length: "
        + str(len(marker) + size).encode()
        + b"\r\n\r\n"
        + marker
    )


def reply(sock, phase, data=b""):
    expect(sock, b"GET /" + phase + b"/")
    answer(sock, data)


def answer(sock, data=b""):
    marker = receive(sock, 32)
    require(re.fullmatch(rb"[a-f0-9]{32}", marker), "invalid_http_marker")
    expect(sock, b" HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n")
    sock.sendall(response(marker, len(data)) + data)


def websocket(sock, host):
    prefix = fixture.UPGRADE + fixture.WS_HEADERS
    if host:
        expect(sock, prefix)
        key = receive(sock, 24)
        expect(sock, b"\r\n\r\n")
        sock.sendall(fixture._upgrade(key))
        expect(sock, b"\x82\xa0")
        mask = receive(sock, 4)
        payload = fixture._mask(receive(sock, 32), mask)
        sock.sendall(b"\x82\x20" + payload)
    else:
        key = base64.b64encode(os.urandom(16))
        sock.sendall(prefix + key + b"\r\n\r\n")
        expect(sock, fixture._upgrade(key))
        payload = os.urandom(32)
        sock.sendall(desktop.frame(payload))
        expect(sock, b"\x82\x20" + payload)


def quiet(*listeners):
    require(not select.select(listeners, [], [], 0.15)[0], "unexpected_target_accept")


def closed(sock):
    try:
        require(not sock.recv(1), "payload_after_removal")
    except ConnectionResetError:
        pass


def accept(server, name, report, limit=PEER_IO):
    server.settimeout(limit)
    with report.measure("peer_wait"):
        try:
            sock, _ = server.accept()
        except TimeoutError:
            raise CheckFailed("peer_timeout") from None
    sock.settimeout(IO)
    report.data["target_accepts"][name] += 1
    return sock


def grant(args, service, target, report):
    with open("/dev/tty", "w", encoding="ascii") as tty:
        for attempt in range(3):
            print(
                f"Expected {service} destination {desktop.address(target)}. Check before granting.",
                file=tty,
                flush=True,
            )
            try:
                answer = cli(args, "grant", "phone", service)
            except CheckFailed as error:
                if attempt == 2:
                    raise
                if str(error) == "preview_expired":
                    message = (
                        "Preview changed. Check the fresh destination and revision before granting."
                    )
                elif str(error) == "check_device_name":
                    message = (
                        "Device name did not match. Type phone, or enter a blank line to cancel."
                    )
                else:
                    raise
                report.data["grant_retries"] += 1
                report.save()
                print(
                    message,
                    file=tty,
                    flush=True,
                )
                continue
            require(answer == b"Granted.\n", "grant_failed")
            return


def active(args):
    # A connection from before a pause can stay registered until it times out.
    deadline = time.monotonic() + RECOVERY
    while True:
        status = cli(args, "status")
        path = re.search(rb"^phone \((Direct|Relayed)\)", status, re.MULTILINE)
        if path and all(name + b" (0 opening, 1 active)" in status for name in (b"code", b"web")):
            # The client omits --bind with a relay, so it has no direct path to use.
            expected = b"Relayed" if args.relay else b"Direct"
            require(path[1] == expected, "unexpected_path")
            return path[1].decode().lower()
        require(time.monotonic() < deadline, "expected_two_active_forwards")
        time.sleep(0.5)


def relay_ready(args):
    deadline = time.monotonic() + IO
    while b"Relay connected." not in cli(args, "status"):
        require(time.monotonic() < deadline, "relay_offline")
        time.sleep(0.5)


def confirm(report, *lines, question):
    with open("/dev/tty", "rb+", buffering=0) as tty:
        fd = tty.fileno()
        original = termios.tcgetattr(fd)
        hidden = original.copy()
        hidden[3] |= termios.ICANON
        hidden[3] &= ~(termios.ECHO | termios.ECHONL)
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
            require(not termios.tcgetattr(fd)[3] & (termios.ECHO | termios.ECHONL), "terminal_echo")
            tty.writelines(line + b"\n" for line in lines)
            with report.measure("operator"):
                while True:
                    tty.write(b"Type ready " + question + b" (input hidden) ")
                    answer = tty.read(32)
                    require(answer and answer.strip(), "cancelled")
                    if answer.endswith(b"\n") and answer.strip().lower() == b"ready":
                        break
                    termios.tcflush(fd, termios.TCIFLUSH)
                    tty.write(b"\nCheck the readiness prompt. Nothing was started.\n")
        finally:
            restore_terminal(fd, original)
            with suppress(OSError):
                tty.write(b"\n")


def ready(report):
    confirm(
        report,
        b"Prepare the client invitation prompt first. The invitation timer has not started.",
        question=b"to issue a private v1 invitation or press Enter to cancel",
    )


def local_address():
    # Connecting a UDP socket selects a source address without sending anything.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
        except OSError:
            return None
        return probe.getsockname()[0]


def pause(args, report, name, instruction):
    # The monotonic clock on macOS and Linux stops during sleep and the wall
    # clock does not, so the difference shows whether the computer slept.
    address, wall, awake = local_address(), time.time(), time.monotonic()
    lines = [instruction]
    for _ in range(2):
        confirm(report, *lines, question=b"when it is back online or press Enter to stop")
        slept = round(max(0, time.time() - wall - (time.monotonic() - awake)))
        changed = local_address() not in (None, address)
        verified = slept >= SLEPT if name == "sleep" else changed
        if verified or args.rehearsal:
            break
        lines = [
            b"The computer did not sleep for long enough."
            if name == "sleep"
            else b"The local address did not change.",
            b"Repeat the step, or continue and the run will end as unverified.",
            instruction,
        ]
    report.data["pauses"][name] = {
        "slept_s": slept,
        "address_changed": changed,
        "verified": verified,
    }
    report.save()


def probe(address, phase):
    with dial(address) as sock:
        sock.settimeout(10)
        http(sock, phase)
        sock.sendall(b"received")
        sock.shutdown(socket.SHUT_WR)
        require(sock.recv(1) == b"", "expected_probe_eof")


def recover(address, phase, report):
    # An application would retry in the same way. The command that opened the
    # forward is never restarted here.
    start = time.monotonic()
    while True:
        try:
            probe(address, phase)
            recovered = True
        except (OSError, CheckFailed):
            recovered = False
        elapsed = time.monotonic() - start
        require(elapsed < RECOVERY, "forward_did_not_recover")
        if recovered:
            break
        time.sleep(0.5)
    report.data["answered_s"][phase.decode()] = round(elapsed, 2)
    report.save()


def serve_probe(server, phases, report, limit):
    """Answer one probe and return its phase, or None if it was cut off."""
    with accept(server, "web", report, limit) as sock:
        sock.settimeout(10)
        try:
            expect(sock, b"GET /")
            phase = b""
            while (byte := receive(sock, 1)) != b"/":
                phase += byte
                require(len(phase) <= 16, "invalid_probe")
            require(phase in phases, "unexpected_probe")
            answer(sock)
            expect(sock, b"received")
            return phase
        except (OSError, CheckFailed) as error:
            if str(error) == "unexpected_probe":
                raise
            report.data["interrupted_probes"] = report.data.get("interrupted_probes", 0) + 1
            return None


def resume(server, phase, report, limit=PEER_IO, *, done=()):
    # A reset can hide the end of a completed probe from the client, which then
    # repeats it. Answer phases already done until the next one arrives.
    deadline = time.monotonic() + limit
    while True:
        remaining = max(0.1, deadline - time.monotonic())
        if serve_probe(server, (phase, *done), report, remaining) == phase:
            return


def echo_code(code, web, phase, report):
    # The other service has to work again too. Its connection also shows that
    # the client saw the end of the probe.
    deadline = time.monotonic() + PEER_IO
    while True:
        remaining = max(0, deadline - time.monotonic())
        ready = select.select([code, web], [], [], remaining)[0]
        require(ready, "peer_timeout")
        if code in ready:
            break
        serve_probe(web, (phase,), report, IO)
    with accept(code, "code", report) as ws:
        websocket(ws, True)
        closed(ws)


def local_save(role):
    # Inspect only the disposable profile after its writer has stopped. The
    # absence of a local record says nothing about the other computer.
    path = Path("server" if role == "host" else "client") / "host.sqlite"
    try:
        if role == "client" and not path.parent.exists():
            return "not_created"
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1)) as db:
            if db.execute("PRAGMA user_version").fetchone() != (4,):
                return "unknown"
            if db.execute("SELECT 1 FROM confirmed_peers").fetchone():
                return "saved"
            return "unknown" if db.execute("SELECT 1 FROM peers").fetchone() else "not_saved"
    except (OSError, sqlite3.Error):
        return "unknown"


def pair_devices(args, report):
    report.stage("pairing")
    while True:
        if args.role == "host":
            ready(report)
        attempt = {"outcome": "pending"}
        report.data["pairing_attempts"].append(attempt)
        report.data["local_save"] = "unknown"
        report.save()
        start = time.monotonic()
        try:
            if args.role == "host":
                cli(args, "pair", "invite", "--bind", args.bind)
                cli(args, "pair", "approve", "--label", "phone")
            else:
                create = [] if Path("client").exists() else ["--create-profile"]
                cli(
                    args,
                    "pair",
                    "join",
                    *create,
                    "--label",
                    "laptop",
                    "--host",
                    args.host,
                    "--bind",
                    args.bind,
                )
        except CheckFailed as error:
            attempt["outcome"] = str(error)
            if args.role == "client" and str(error) == "check_invitation_and_address":
                report.data["local_save"] = local_save("client")
                require(
                    report.data["local_save"] in ("not_saved", "not_created"), "pairing_unconfirmed"
                )
                print(
                    "Check the full invitation and the independently verified host address. "
                    "Enter the invitation again only if the address matches. Ctrl-C stops the run.",
                    flush=True,
                )
                continue
            if str(error) != "invitation_expired":
                raise
            if args.role == "host":
                require(b"phone (" not in cli(args, "status"), "pairing_unconfirmed")
                saved = "not_saved"
            else:
                saved = local_save("client")
                require(saved in ("not_saved", "not_created"), "pairing_unconfirmed")
            report.data["local_save"] = saved
            print(
                "Invitation expired. Check both screens and clocks. If both are still waiting, "
                "use a fresh host invitation on the same profiles. If either command stopped, "
                "stop the other with Ctrl-C, compare both reports, and restart both commands "
                "with new report names.",
                flush=True,
            )
        except KeyboardInterrupt:
            attempt["outcome"] = "cancelled"
            raise
        else:
            attempt["outcome"] = "paired"
            report.data.update(local_save="saved", peer_save="reported_saved")
            return
        finally:
            attempt["elapsed_s"] = round(time.monotonic() - start, 3)
            attempt["local_save"] = report.data["local_save"]
            report.save()


@contextmanager
def live(args, report, code, web):
    with accept(code, "code", report) as ws, accept(web, "web", report) as http_sock:
        websocket(ws, True)
        reply(http_sock, b"before")
        report.data["paths"].append(active(args))
        yield ws, http_sock


def first_session(args, report, code, web):
    pair_devices(args, report)
    # The client's empty List may still have a direct session at this point.
    require(
        re.search(rb"phone \((?:Direct|Relayed|Disconnected)\), 0 grants", cli(args, "status")),
        "expected_zero_grants",
    )
    quiet(code, web)
    if args.relay:
        report.stage("move_client")
        confirm(
            report,
            b"Move the client to its other network and answer its prompt first.",
            question=b"once the client is waiting for code, or press Enter to stop",
        )
    report.stage("grant_code", initial_grants=0)
    grant(args, "code", code, report)
    with accept(code, "code", report, OPERATOR if args.relay else PEER_IO) as probe:
        require(receive(probe, len(args.hello)) == args.hello, "source_or_mode_mismatch")
        probe.sendall(bytes.fromhex(report.data["run_id"]))
        # The client has already tried to open web without a grant.
        expect(probe, b"denied")
        quiet(code, web)
        probe.sendall(b"ok")
        require(probe.recv(1) == b"", "expected_probe_eof")
    report.stage("grant_web", web_accepts_before_grant=0)
    grant(args, "web", web, report)
    if args.relay:
        report.stage("pauses")
        # These connections stay open so that the pauses can interrupt them.
        with live(args, report, code, web):
            done = []
            for phase in PAUSES:
                resume(web, phase, report, OPERATOR, done=done)
                echo_code(code, web, phase, report)
                done.append(phase)
    report.stage("live_forwards")
    with live(args, report, code, web) as (ws, http_sock):
        require(b"Removed 0 grants" in cli(args, "config", "apply"), "unexpected_apply")
        report.stage("revoke_code", websocket_echo=True, unchanged_apply=True)
        # Wait for the positive WebSocket echo and the client's next request
        # before revoking, so transport buffering cannot satisfy the check.
        expect(http_sock, b"ready")
        start = time.monotonic_ns()
        answer = cli(args, "revoke", "phone", "code")
        elapsed = time.monotonic_ns() - start
        ready = bool(select.select([ws], [], [], 0)[0])
        report.data.update(revoke_ms=elapsed / 1e6, target_readable_at_ack=ready)
        require(answer.startswith(b"Revoked."), "grant_not_removed")
        require(ready, "teardown_not_observed_at_ack")
        require(elapsed <= 2_000_000_000, "revoke_over_two_seconds")
        # This is the only signal that permits the test client to send its
        # fresh marker. Waiting for the next HTTP request orders both clocks.
        http_sock.sendall(struct.pack("!Q", elapsed))
        expect(http_sock, b"attempted")
        closed(ws)
        quiet(code, web)
        reply(http_sock, b"after")
        expect(http_sock, b"received")
        report.stage("restart", post_revoke_bytes=0, original_http_survived=True)


# The host records a fixed set of peer-reported medians. Neither arbitrary
# peer text nor private CLI output can become part of a report.
MEDIANS = struct.Struct("!6d")


def pack_medians(data):
    return MEDIANS.pack(
        *(
            data[name][path]["median"]
            for name in ("latency_ms", "download", "upload")
            for path in ("direct", "forwarded")
        )
    )


def peer_medians(raw):
    values = MEDIANS.unpack(raw)
    require(all(0.000001 < v < 1e7 for v in values), "invalid_benchmark_summary")
    result = {}
    for name, direct, forwarded in zip(
        ("latency_ms", "download_mib_s", "upload_mib_s"), values[::2], values[1::2], strict=True
    ):
        result[name] = {"direct": direct, "forwarded": forwarded}
    result["passed"] = all(values[i + 1] >= values[i] / 2 for i in (2, 4))
    return result


def second_session(args, report, code, web):
    status = cli(args, "status")
    require(b"  web (" in status and b"  code (" not in status, "revocation_not_durable")
    # The first exchange uses the command from before the restart. The second
    # follows the client's denial check and uses a new command on the same port.
    resume(web.socket, b"restarted", report)
    resume(web.socket, b"reopened", report, done=[b"restarted"])
    quiet(code, web.socket)
    report.stage("regrant_code", only_web_after_restart=True)
    grant(args, "code", code, report)
    report.stage("forwarding_regressions")
    with accept(web.socket, "web", report) as original, web:
        original.settimeout(throughput.LIFETIME + IO)
        reply(original, b"exercise")
        expect(original, b"verified")
        report.data["forwarding_probe_accepts"] = web.accepts
        require(web.accepts == 7, "wrong_probe_count")
        if args.benchmark:
            report.stage("benchmark")
            with (
                report.measure("network"),
                throughput.direct(args.bind, args.client, args.control_port),
            ):
                reply(original, b"benchmark")
                summary = peer_medians(receive(original, MEDIANS.size))
            report.data["client_medians"] = summary
            require(web.accepts == 7 + throughput.ACCEPTS, "wrong_transfer_count")
        report.data["target_accepts"]["web"] += web.accepts
        reply(original, b"finished")
        report.stage("replacement_forward", transfer_integrity=True)
        with accept(code, "code", report) as ws:
            websocket(ws, True)
            expect(original, b"received")
            report.data["paths"].append(active(args))
            report.stage("unpair")
            require(cli(args, "unpair", "phone").startswith(b"Unpaired."), "unpair_failed")
            closed(ws)
            closed(original)
            # Nothing can signal the client's final negative check after unpair.
            # Allow for closing its forward and connecting again.
            wait = 30 if args.relay else 10
            require(not select.select([code], [], [], wait)[0], "extra_code_accept")
            require(b"phone (" not in cli(args, "status"), "peer_retained")
            require(
                web.accepts == 7 + (throughput.ACCEPTS if args.benchmark else 0), "extra_web_accept"
            )


def run_host(args, report):
    report.data.update(
        run_id=os.urandom(8).hex(), target_accepts={"code": 0, "web": 0}, grant_retries=0, paths=[]
    )
    with ExitStack() as stack:
        code = stack.enter_context(socket.create_server((LOCAL, 0)))
        web = fixture.Target(download_timeout=FUNCTIONAL_DOWNLOAD)
        stack.callback(web.server_close)
        Path("portchime.yaml").write_text(
            f"services:\n  code: {desktop.address(code)}\n  web: {desktop.address(web.socket)}\n"
        )
        cli(args, "host", "setup")
        db = "file:server/host.sqlite?mode=ro"
        session = ["--session", args.session, *(["--relay", args.relay] if args.relay else [])]
        with pairing.host(args.exe, *session):
            if args.relay:
                relay_ready(args)
            first_session(args, report, code, web.socket)
        with pairing.host(args.exe, *session):
            second_session(args, report, code, web)
        with closing(sqlite3.connect(db, uri=True)) as connection:
            require(
                not connection.execute("SELECT 1 FROM peers").fetchone()
                and not connection.execute("SELECT 1 FROM grants").fetchone(),
                "policy_retained",
            )


def dial(address):
    return socket.create_connection(address, timeout=IO)


def retained_denial(process, address):
    # Linux may deliver the host's rejection while connect is still returning.
    # Neither a reset nor the generic CLI denial proves which session was used.
    try:
        retry = dial(address)
    except ConnectionResetError:
        outcome = "reset_at_connect"
    else:
        with retry:
            closed(retry)
        outcome = "connected"
    try:
        stdout, stderr = process.communicate(timeout=IO)
    except subprocess.TimeoutExpired:
        raise CheckFailed("network_timeout") from None
    require(
        process.returncode == 1
        and not stdout
        and stderr.splitlines()
        == [
            b"error: forward interrupted",
            b"Host refused Open on the active session.",
            b"error: access denied",
        ],
        "retained_session_not_denied",
    )
    return outcome


@contextmanager
def exchanges(code_addr, web_addr):
    with dial(code_addr) as ws, dial(web_addr) as original:
        websocket(ws, False)
        http(original, b"before")
        yield ws, original


def service_removed(stderr):
    """Wait for the notice about code, and report whether the host refused a request."""
    output = b""
    deadline = time.monotonic() + IO
    while b"Access to code was removed. The other services are still open.\n" not in output:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([stderr], [], [], left)[0], "revoke_not_reported")
        data = os.read(stderr.fileno(), 4096)
        require(data, "revoke_stopped_other_service")
        output += data
    return b"Host refused Open on the active session.\n" in output


def client_session(args, report, current, code_addr, web_addr):
    with forwards(args, code_addr, web_addr) as (code, web):
        if args.relay:
            report.stage("pauses")
            with exchanges(code_addr, web_addr):
                for phase, instruction in PAUSES.items():
                    pause(args, report, phase.decode(), instruction)
                    recover(web_addr, phase, report)
                    with dial(code_addr) as ws:
                        websocket(ws, False)
            report.stage("live_forwards")
        with exchanges(code_addr, web_addr) as (ws, original):
            report.stage("revoke_code", websocket_echo=True)
            original.sendall(b"ready")
            (elapsed,) = struct.unpack("!Q", receive(original, 8))
            require(elapsed <= 2_000_000_000, "revoke_over_two_seconds")
            marker = desktop.frame(os.urandom(32))
            try:
                ws.sendall(marker)
                outcome = "submitted"
            except (BrokenPipeError, ConnectionResetError):
                outcome = "socket_closed"
            closed(ws)
            if args.relay:
                # The command still carries web, so it cannot exit here. A
                # second command would interrupt it, so the list waits.
                with (
                    suppress(ConnectionRefusedError, ConnectionResetError),
                    dial(code_addr) as retry,
                ):
                    closed(retry)
                report.data["retained_session_denied"] = service_removed(web.stderr)
                require(web.poll() is None, "revoke_stopped_other_service")
            else:
                # A listener already running on the old QUIC connection bypasses
                # the CLI's initial List. Require the actual host denial on this path.
                report.data.update(
                    retained_retry=retained_denial(code, code_addr), retained_session_denied=True
                )
                refused(args, "code")
                require(listing(args) == {"web": current["web"]}, "wrong_surviving_grant")
            original.sendall(b"attempted")
            http(original, b"after")
            original.sendall(b"received")
            report.stage(
                "restart",
                marker_write=outcome,
                host_revoke_ms=elapsed / 1e6,
                host_confirmed_no_marker=True,
                original_http_survived=True,
            )
            closed(original)
        recover(web_addr, b"restarted", report)
        require(web.poll() is None, "forward_stopped_after_restart")


def client_recovery(args, report, old, code_addr, web_addr):
    # Wait for a positive result. An unreachable host cannot prove denial.
    for attempt in range(3):
        try:
            remaining = listing(args)
            break
        except CheckFailed as error:
            if attempt == 2 or str(error) not in RETRYABLE:
                raise
            time.sleep(0.5)
    require(remaining == {"web": old["web"]}, "restart_restored_grant")
    refused(args, "code")
    with forward(args, web=web_addr):
        probe(web_addr, b"reopened")
    report.stage("regrant_code", only_web_after_restart=True, fixed_ports_reused=True)
    fresh = await_grant(args, remaining, "code")
    require(
        fresh["code"][0] == old["code"][0] and fresh["code"][1] != old["code"][1],
        "stale_grant_reused",
    )
    report.stage("forwarding_regressions")
    with forwards(args, code_addr, web_addr), dial(web_addr) as original:
        http(original, b"exercise")
        with report.measure("network"):
            require(
                fixture.exercise(web_addr, download_timeout=FUNCTIONAL_DOWNLOAD) == 7,
                "wrong_probe_count",
            )
        report.data.update(both_half_closes=True, concurrent_paused_download_bytes=fixture.SIZE)
        original.sendall(b"verified")
        if args.benchmark:
            report.stage("benchmark")
            http(original, b"benchmark")
            with report.measure("network"):
                data = throughput.measure((args.host, args.control_port), web_addr)
            report.data["benchmark"] = data
            original.sendall(pack_medians(data))
        http(original, b"finished")
        report.stage("replacement_forward", transfer_integrity=True)
        with dial(code_addr) as ws:
            websocket(ws, False)
            report.stage("unpair")
            original.sendall(b"received")
            closed(ws)
            closed(original)
    cli(args, "list", "laptop", *route_args(args), denied=desktop.REMOVED, limit=IO)


def run_client(args, report):
    report.data.update(pauses={}, answered_s={})
    pair_devices(args, report)
    if args.relay:
        report.stage("move_client")
        pause(
            args, report, "move", b"Move this computer to the other network (e.g. a phone hotspot)."
        )
    require(not listing(args), "expected_zero_grants")
    report.stage("grant_code", initial_grants=0)
    initial = await_grant(args, {}, "code")
    with socket.create_server((LOCAL, 0)) as occupied, socket.create_server((LOCAL, 0)) as reserved:
        refused(args, "code", b"requested loopback port unavailable", occupied.getsockname())
        code_addr = occupied.getsockname()
        web_addr = reserved.getsockname()
    refused(args, "web")
    with forward(args, code=code_addr), dial(code_addr) as probe:
        probe.sendall(args.hello)
        report.data["run_id"] = receive(probe, 8).hex()
        probe.sendall(b"denied")
        expect(probe, b"ok")
        probe.shutdown(socket.SHUT_WR)
        require(probe.recv(1) == b"", "expected_probe_eof")
    report.stage("grant_web", occupied_port_refused=True, client_rejected_unlisted_web=True)
    current = await_grant(args, initial, "web")
    report.stage("live_forwards")
    client_session(args, report, current, code_addr, web_addr)
    client_recovery(args, report, current, code_addr, web_addr)


def failure_code(error, stage):
    # Diagnostic text can contain private values. Only fixed harness reasons
    # and selected fixture failures have stable report names.
    if isinstance(error, CheckFailed):
        return str(error)
    if isinstance(error, KeyboardInterrupt):
        return "cancelled"
    if isinstance(error, SystemExit):
        if str(error) == "Host startup failed":
            return "host_start_failed"
        if str(error) == "Host shutdown failed":
            return "host_stop_failed"
    if stage == "disposable_store":
        return "store_setup_failed"
    if stage == "cleanup":
        return "store_cleanup_failed"
    if isinstance(error, subprocess.TimeoutExpired):
        return "command_timeout"
    if isinstance(error, TimeoutError):
        return "network_timeout"
    if isinstance(error, OSError):
        return "system_error"
    return "fixture_error"


def operate(args, report):
    report.data.update(preflight(args))
    report.stage("disposable_store")
    report.data["cleanup"] = "pending"
    with tempfile.TemporaryDirectory(dir="/tmp") as root, chdir(root):
        store = desktop.mac_store if sys.platform == "darwin" else pairing.private_store
        with store():
            try:
                report.stage("setup")
                if args.role == "host":
                    run_host(args, report)
                else:
                    run_client(args, report)
                protect_cleanup()
                report.stage("cleanup", unpair_verified=True)
            except (Exception, KeyboardInterrupt, SystemExit) as error:  # noqa: BLE001
                protect_cleanup()
                report.fail(error)
                if report.data["stage"] == "pairing":
                    report.data["local_save"] = local_save(args.role)
                    if report.data["pairing_attempts"]:
                        attempt = report.data["pairing_attempts"][-1]
                        if attempt["outcome"] == "pending":
                            attempt["outcome"] = report.data["failure"]
                        attempt["local_save"] = report.data["local_save"]
                report.save()
    report.data["cleanup"] = "complete"
    if "failure" in report.data:
        return report.data["status"]
    result = report.data.get("benchmark", report.data.get("client_medians"))
    report.stage("complete")
    if not args.rehearsal and not all(
        entry["verified"] for entry in report.data.get("pauses", {}).values()
    ):
        return "unverified"
    return "below_threshold" if result and not result["passed"] else "passed"


def protect_cleanup():
    # A first hangup can arrive after success or a different failure. Protect
    # both the store and its directory, leaving Ctrl-C available if disposal stalls.
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.SIG_IGN)


def interrupt_once(signum, frame):
    # The terminal and the shell can both signal the same foreground job.
    protect_cleanup()
    raise KeyboardInterrupt


def main():
    os.umask(0o077)
    args = arguments()
    if args.preflight:
        try:
            preflight(args)
        except CheckFailed as error:
            print(f"Preflight failed ({error}).", file=sys.stderr)
            return 1
        except (OSError, subprocess.SubprocessError):
            print(
                "Preflight failed. Check the local interface, UDP port, executable, and private terminal.",
                file=sys.stderr,
            )
            return 1
        return 0
    try:
        stream = args.report.open("x", encoding="utf-8")
    except OSError:
        print("Cannot create a new report. Select an unused file with --report.", file=sys.stderr)
        return 1
    with stream:
        report = Report(stream, args)
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, interrupt_once)
        try:
            result = operate(args, report)
        except (Exception, KeyboardInterrupt, SystemExit) as error:  # noqa: BLE001
            report.fail(error)
            result = report.data["status"]
            if report.data["cleanup"] == "pending":
                report.data["cleanup"] = "unconfirmed"
        report.data["status"] = result
        report.save()
        detail = report.data.get("failure", report.data["stage"])
        message = f"{result} ({detail}). Share the JSON report only.\n"
        if report.data["stage"] == "pairing":
            message = (
                "Check both reports for local saves. Never repeat a pending approval.\n" + message
            )
        write_progress(message)
        return {"passed": 0, "below_threshold": 2, "unverified": 3, "interrupted": 130}.get(
            result, 1
        )


if __name__ == "__main__":
    sys.exit(main())
