"""Exercise both Linux pairing terminals against a disposable Secret Service."""

import fcntl
import os
import pty
import random
import re
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import closing, contextmanager, suppress
from pathlib import Path

TOKEN = re.compile(rb"(?m)^([A-Za-z0-9_-]{144})\r?$")
CODE = re.compile(rb"[0-9A-F]{4} [0-9A-F]{4}")
SUCCESS = b"Paired. No services granted."
LIMIT = 10


def require(condition, message):
    # Never include process output, terminal contents, or database values in CI errors.
    if not condition:
        raise SystemExit(message)


def free_port(kind=socket.SOCK_STREAM):
    # On macOS, `open` also claims the wildcard. That fails if another user's
    # process has a connection from the same port, even on another address, and
    # a check on loopback cannot show it. Stay below the ports that macOS (from
    # 49152) and Linux (from 32768) assign to connections.
    for port in random.sample(range(20000, 30000), 20):
        with socket.socket(socket.AF_INET, kind) as sock, suppress(OSError):
            sock.bind(("127.0.0.1", port))
            return port
    raise SystemExit("No free loopback port")


@contextmanager
def private_store():
    # Keep the bus alive between commands without inheriting desktop sessions,
    # user service addresses, or an existing keyring control socket.
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", HOME=os.getcwd(), LANG="C.UTF-8")
    for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"):
        directory = Path.cwd() / name
        directory.mkdir(mode=0o700)
        os.environ[name] = str(directory)
    os.environ["GNOME_KEYRING_CONTROL"] = os.environ["XDG_RUNTIME_DIR"] + "/keyring"
    bus_command = 'echo "$DBUS_SESSION_BUS_ADDRESS"\nexec cat >/dev/null'
    with subprocess.Popen(
        ["dbus-run-session", "--", "sh", "-ec", bus_command],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as bus:
        try:
            require(select.select([bus.stdout], [], [], LIMIT)[0], "D-Bus startup timed out")
            address = bus.stdout.readline().decode().strip()
            require(address.startswith("unix:"), "Private session bus unavailable")
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = address
            for mode in ("--unlock", "--start"):
                subprocess.run(
                    [
                        "gnome-keyring-daemon",
                        mode,
                        "--components=secrets",
                        "--control-directory=" + os.environ["GNOME_KEYRING_CONTROL"],
                    ],
                    input=os.urandom(32).hex().encode() if mode == "--unlock" else b"",
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=LIMIT,
                )
            yield
        finally:
            # Closing stdin ends cat and its private D-Bus session.
            bus.stdin.close()
            try:
                bus.wait(timeout=LIMIT)
            except subprocess.TimeoutExpired:
                bus.kill()
                raise


class Screen:
    def __init__(self, child, master):
        self.child = child
        self.master = master
        self.screen = b""

    def read(self, timeout):
        if not select.select([self.master], [], [], timeout)[0]:
            return False
        chunk = os.read(self.master, 8192)
        self.screen += chunk
        require(len(self.screen) < 65536, "Oversized terminal output")
        return bool(chunk)

    def wait_for(self, marker):
        end = time.monotonic() + LIMIT
        while marker not in self.screen:
            require(self.read(max(0, end - time.monotonic())), "Missing terminal prompt")

    def enter(self, value):
        flags = termios.tcgetattr(self.master)[3]
        require(not flags & (termios.ECHO | termios.ECHONL), "Terminal input was visible")
        os.write(self.master, value + b"\n")

    def comparison(self):
        self.wait_for(
            b"Compare the codes on both screens. Only if they match, type the code shown "
            b"on the other device into this terminal. Press Enter on a blank line to cancel. "
        )
        code = re.search(rb"Comparison code  (" + CODE.pattern + rb")", self.screen)
        require(code, "Missing comparison code")
        return code[1]

    def collect(self, success):
        # Drain the QR and other pending terminal output while the process exits.
        end = time.monotonic() + LIMIT
        while self.child.poll() is None:
            require(time.monotonic() < end, "Terminal command timed out")
            self.read(0.02)
        while self.read(0):
            pass
        stdout, stderr = self.child.communicate(timeout=LIMIT)
        require(termios.tcgetattr(self.master)[3] & termios.ECHO, "Terminal echo stayed off")
        require(self.child.returncode == (0 if success else 1), "Unexpected terminal exit status")
        return stdout, stderr

    def finish(self, success):
        stdout, stderr = self.collect(success)
        require(
            not stdout and not CODE.search(stderr) and not re.search(rb"[\w-]{144}", stderr),
            "Pairing data leaked to redirected output",
        )
        require(len(CODE.findall(self.screen)) <= 1, "Comparison input echoed")
        if success:
            require(not stderr, "Unexpected diagnostic on success")
        else:
            require(SUCCESS not in self.screen, "Cancelled pairing reported success")
        return stderr


def terminal(exe, profile, action, *options):
    return command_terminal(exe, profile, "pair", action, *options)


@contextmanager
def command_terminal(exe, profile, *arguments):
    master, slave = pty.openpty()
    try:
        # This fixture is single-threaded. Acquire the terminal between setsid and
        # exec so all three standard streams can stay redirected.
        with subprocess.Popen(
            [exe, "--profile", profile, *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=(slave,),
            preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0),  # noqa: PLW1509
        ) as child:
            try:
                yield Screen(child, master)
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)


@contextmanager
def host(exe, *options):
    with subprocess.Popen(
        [exe, "--profile", "server", "host", "run", *options],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as agent:
        try:
            require(
                select.select([agent.stdout], [], [], LIMIT)[0]
                and agent.stdout.readline().startswith(b"Host ready"),
                "Host startup failed",
            )
            yield
            subprocess.run(
                [exe, "--profile", "server", "host", "stop"],
                capture_output=True,
                check=True,
                timeout=LIMIT,
            )
            require(agent.wait(timeout=LIMIT) == 0, "Host shutdown failed")
        finally:
            if agent.poll() is None:
                agent.kill()


def late_cancel(exe, expected):
    for _ in range(2):
        with terminal(exe, "server", "cancel") as command:
            require(expected in command.finish(False), "Late cancellation misreported the outcome")


def failed_invitation(exe):
    # A wildcard address is always invalid, regardless of the runner's interfaces.
    with terminal(exe, "server", "invite", "--bind", "0.0.0.0") as command:
        result = command.finish(False)
        require(b"could not issue invitation" in result, "Unexpected invitation failure")
        require(not TOKEN.search(command.screen), "Failed invitation displayed a token")
    for _ in range(2):
        for action in ("approve", "cancel"):
            with terminal(exe, "server", action) as command:
                require(
                    b"no pending invitation" in command.finish(False),
                    "Failed setup left a pending invitation or an ambiguous save",
                )


def ceremony(exe, scenario):
    with terminal(exe, "server", "invite") as invitation:
        invitation.finish(True)
        tokens = TOKEN.findall(invitation.screen)
        require(len(tokens) == 1, "Expected one private invitation")
    if scenario == "retry":
        with terminal(exe, "server", "approve") as abandoned:
            abandoned.wait_for(b"Waiting for the joining device...")
            abandoned.child.send_signal(signal.SIGINT)
            abandoned.finish(False)

    options = ["--create-profile"] if scenario in ("mismatch", "first") else []
    with (
        terminal(exe, "server", "approve") as owner,
        terminal(exe, "client", "join", *options) as guest,
    ):
        guest.wait_for(b"Enter the invitation (input hidden) ")
        guest.enter(tokens[0])
        client_code, host_code = guest.comparison(), owner.comparison()
        require(client_code == host_code, "The comparison codes differ")
        if scenario == "buffered":
            # Pause only the guest after it has sent Confirm. Complete can arrive
            # in the UDP socket while the guest cannot save or report its result.
            guest.enter(host_code)
            guest.wait_for(b"Waiting for confirmation on both devices...")
            time.sleep(0.2)
            guest.child.send_signal(signal.SIGSTOP)
            try:
                owner.enter(client_code)
                result = owner.finish(False)
                require(b"host saved" in result and b"unconfirmed" in result, "Ambiguous host commit")
                require(b"Resume the client" in result, "Missing recovery guidance")
                # Wait for the owner's commit result before cancelling, so a
                # slow runner cannot accidentally exercise pre-commit cancellation.
                late_cancel(exe, b"already saved")
            finally:
                guest.child.send_signal(signal.SIGCONT)
            guest.finish(True)
            require(SUCCESS in guest.screen, "Buffered completion required another invitation")
            require(tokens[0] not in guest.screen, "Invitation input echoed")
            return
        if scenario == "blank":
            owner.enter(b"")
        elif scenario == "signal":
            interrupted = time.monotonic()
            guest.child.send_signal(signal.SIGTERM)
        elif scenario == "mismatch":
            wrong = b"0" if host_code[:1] != b"0" else b"1"
            guest.enter(wrong + host_code[1:])
        else:
            guest.enter(host_code)
            owner.enter(client_code)
        success = scenario in ("first", "retry")
        guest_result = guest.finish(success)
        owner_result = owner.finish(success)
        if not success:
            expected = b"declined" if scenario == "mismatch" else b"cancelled"
            require(expected in guest_result and expected in owner_result, "Wrong comparison outcome")
        if scenario == "signal":
            require(time.monotonic() - interrupted < 5, "Client signal left the owner waiting")
        require(tokens[0] not in guest.screen, "Invitation input echoed")
        if scenario == "retry":
            late_cancel(exe, b"already completed")
        if success:
            require(
                SUCCESS in owner.screen and SUCCESS in guest.screen,
                "One or both terminals omitted pairing success",
            )


def records(profile):
    with closing(sqlite3.connect(f"file:{profile}/host.sqlite?mode=ro", uri=True)) as db:
        key = db.execute("SELECT public_key FROM profile").fetchone()[0]
        peers = db.execute("SELECT public_key, label, approved_at FROM peers").fetchall()
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 4:
            require(not db.execute("SELECT 1 FROM grants").fetchone(), "Unexpected grant")
        else:
            require(
                version == 3 and not db.execute("SELECT 1 FROM sqlite_master WHERE name='grants'").fetchone(),
                "Unexpected pairing schema",
            )
        return key, peers


def exercise(exe):
    with socket.create_server(("127.0.0.1", 0)) as target:
        port = target.getsockname()[1]
        Path("portchime.yaml").write_text(f"services:\n  web: 127.0.0.1:{port}\n")
        subprocess.run(
            [exe, "--profile", "server", "host", "setup"],
            capture_output=True,
            check=True,
            timeout=LIMIT,
        )
        identities = None
        original = None
        for scenario in ("mismatch", "blank", "signal", "buffered", "retry", "restart"):
            print(f"Pairing CLI - {scenario}", flush=True)
            with host(exe):
                if scenario == "mismatch":
                    failed_invitation(exe)
                if scenario != "restart":
                    ceremony(exe, scenario)
                if scenario == "retry":
                    # The previous success is still in memory until the host restarts.
                    # Failed issuance must clear that result without changing trust.
                    failed_invitation(exe)
                    ceremony(exe, "retry")
            server, clients = records("server")
            client, servers = records("client")
            if identities is None:
                identities = server, client
            require(identities == (server, client) and server != client, "Identity changed")
            if scenario in ("buffered", "retry", "restart"):
                require(
                    len(clients) == len(servers) == 1
                    and clients[0][:2] == (client, "phone")
                    and servers[0][:2] == (server, "laptop"),
                    "Wrong peer records",
                )
                if original is None:
                    original = clients, servers
                require(original == (clients, servers), "Retry replaced a peer or approval time")
            else:
                require(not clients and not servers, "Interrupted pairing saved a peer")
            require(not select.select([target], [], [], 0)[0], "TCP target received a connection")


if __name__ == "__main__":
    require(
        sys.platform == "linux" and len(sys.argv) == 2,
        "Usage on Linux: python3 ci/pairing.py PORTCHIME",
    )
    executable = Path(sys.argv[1]).resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp") as root:
        os.chdir(root)
        with private_store():
            exercise(executable)
