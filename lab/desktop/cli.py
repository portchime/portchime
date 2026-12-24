"""Run the supplied desktop executable with disposable profiles and private terminals."""

import fcntl
import os
import pty
import re
import select
import socket
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path

from ci import pairing
from ci.pairing import LIMIT, require
from lab.desktop.fixtures import LOCAL, expect_closed

DENIED = b"error: access denied\n"
ENTRY = re.compile(rb"(code|web) ([0-9a-f]{32}) ([0-9a-f]{32})")


@contextmanager
def mac_store():
    # As in the desktop CI check, pass a random password in memory and select
    # the file explicitly. A temporary HOME alone cannot isolate Keychain.
    import ctypes

    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    security.SecKeychainCreate.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_bool,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    security.SecKeychainDelete.argtypes = [ctypes.c_void_p]
    security.SecKeychainSetUserInteractionAllowed.argtypes = [ctypes.c_bool]

    class Settings(ctypes.Structure):
        # SecKeychainSettings from Security/SecKeychain.h, version 1.
        _fields_ = [
            ("version", ctypes.c_uint32),
            ("lock_on_sleep", ctypes.c_ubyte),
            ("use_interval", ctypes.c_ubyte),
            ("seconds", ctypes.c_uint32),
        ]

    security.SecKeychainSetSettings.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(Settings),
    ]
    # The store's password is random, so nobody could answer a system dialog.
    require(
        security.SecKeychainSetUserInteractionAllowed(False) == 0,
        "Could not turn off Keychain dialogs",
    )
    password = os.urandom(32).hex().encode()
    ref = ctypes.c_void_p()
    path = str(Path.cwd() / "lab.keychain")
    status = security.SecKeychainCreate(
        path.encode(), len(password), password, False, None, ctypes.byref(ref)
    )
    require(status == 0, "Could not create the disposable Keychain")
    try:
        # The new store locks on sleep and after five idle minutes by default.
        settings = Settings(1, False, False, 0x7FFFFFFF)
        require(
            security.SecKeychainSetSettings(ref, ctypes.byref(settings)) == 0,
            "Could not configure the disposable Keychain",
        )
        files = [Path(path), Path(path + "-db")]
        selected = [p for p in files if p.is_file() and not p.is_symlink()]
        require(len(selected) == 1, "Could not select the disposable Keychain")
        os.environ["PORTCHIME_KEYCHAIN"] = str(selected[0])
        yield
    finally:
        require(
            security.SecKeychainDelete(ref) == 0, "Could not delete the lab Keychain"
        )


@contextmanager
def profiles():
    require(sys.platform in ("linux", "darwin"), "Use macOS or Linux")
    cwd, environment = Path.cwd(), os.environ.copy()
    previous = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="pc-lab-", dir="/tmp") as root:
            os.chdir(root)
            try:
                os.environ.clear()
                os.environ.update(PATH="/usr/bin:/bin", HOME=root, LANG="C.UTF-8")
                with (
                    mac_store() if sys.platform == "darwin" else pairing.private_store()
                ):
                    yield
            finally:
                os.chdir(cwd)
    finally:
        os.environ.clear()
        os.environ.update(environment)
        os.umask(previous)


def address(pair):
    return f"{pair[0]}:{pair[1]}"


def available(kind=socket.SOCK_STREAM):
    # On macOS, `open` also claims the wildcard, so it can refuse a port that is
    # free only on loopback. Bind without listening to expose nothing.
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("", 0))
        return LOCAL[0], sock.getsockname()[1]


@contextmanager
def child(args, **options):
    process = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **options,
    )
    try:
        yield process
    finally:
        # Popen.__exit__ waits without a deadline, even after a timed wait fails.
        process.stdout.close()
        process.stderr.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=LIMIT)


def ready(process, expected):
    # A partial line must not defeat the startup timeout.
    end = time.monotonic() + LIMIT
    while expected:
        timeout = max(0, end - time.monotonic())
        require(
            select.select([process.stdout], [], [], timeout)[0], "Startup timed out"
        )
        data = os.read(process.stdout.fileno(), len(expected))
        require(data and expected.startswith(data), "Unexpected startup response")
        expected = expected[len(data) :]


@contextmanager
def private_command(exe, profile, *args):
    # macOS can wait for unread terminal output during process exit. Close
    # both descriptors before reaping the child on a failed prompt check.
    with ExitStack() as children:
        master, slave = pty.openpty()
        try:
            process = children.enter_context(
                child(
                    [exe, "--profile", profile, *args],
                    start_new_session=True,
                    pass_fds=(slave,),
                    preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0),
                )
            )
            yield pairing.Screen(process, master)
        finally:
            os.close(master)
            os.close(slave)


@contextmanager
def join(exe, token, host):
    with private_command(
        exe, "client", "pair", "join", "--create-profile",
        "--host", host, "--label", "laptop",
    ) as guest:
        guest.wait_for(b"Enter the invitation (input hidden) ")
        guest.enter(token)
        yield guest
        require(token not in guest.screen, "Invitation input echoed")


def pair(exe):
    with private_command(exe, "server", "pair", "invite") as invite:
        invite.finish(True)
        tokens = pairing.TOKEN.findall(invite.screen)
        require(len(tokens) == 1, "Expected one private invitation")
    # The same invitation must remain usable after local address validation fails.
    with join(exe, tokens[0], "127.0.0.2") as mismatch:
        require(
            mismatch.finish(False) == b"error: invalid invitation or unexpected host address\n"
            and not Path("client").exists(),
            "Expected address rejection before profile creation",
        )
    with (
        private_command(exe, "server", "pair", "approve", "--label", "phone") as owner,
        join(exe, tokens[0], LOCAL[0]) as guest,
    ):
        guest_code, owner_code = guest.comparison(), owner.comparison()
        require(guest_code == owner_code, "Pairing comparisons differ")
        guest.enter(owner_code)
        owner.enter(guest_code)
        for terminal in (guest, owner):
            terminal.finish(True)
            require(pairing.SUCCESS in terminal.screen, "Unconfirmed pairing")


def grant(exe, name, destination):
    with private_command(exe, "server", "grant", "phone", name) as screen:
        screen.wait_for(
            b"Type the device name to allow it, or press Enter to cancel (input hidden) "
        )
        preview = (
            f"Grant phone access to {name} at {address(destination)} (revision 1)?"
        )
        require(screen.screen.startswith(preview.encode()), "Grant preview mismatch")
        before = len(screen.screen)
        screen.enter(b"phone")
        ready(screen.child, b"Granted.\n")
        screen.finish(True)
        require(b"phone" not in screen.screen[before:], "Grant input echoed")


def listing(data):
    entries = {}
    for line in data.splitlines():
        match = ENTRY.fullmatch(line)
        require(match, "Invalid service list")
        name, service, grant_id = (part.decode() for part in match.groups())
        require(name not in entries, "Duplicate service")
        entries[name] = service, grant_id
    return entries


def denied_retry(listener, process):
    # Linux can report the denied socket's reset during connect instead of recv.
    with suppress(ConnectionResetError), socket.create_connection(listener, LIMIT) as retry:
        expect_closed(retry)
    stdout, stderr = process.communicate(timeout=LIMIT)
    # The first stream closed before retry. A fresh command can report
    # access denied from List without either of these diagnostics.
    expected = (
        b"error: forward interrupted\n"
        b"Host refused Open on the active session.\n" + DENIED
    )
    require(
        process.returncode == 1 and not stdout and stderr == expected,
        "Expected stream interruption and host denial on the original session",
    )


class Desktop:
    def __init__(self, exe):
        self.exe = exe
        self.route = address(available(socket.SOCK_DGRAM))

    def run(self, profile, *args, denied=False):
        result = subprocess.run(
            [self.exe, "--profile", profile, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=LIMIT,
            check=False,
        )
        if denied:
            require(
                result.returncode == 1
                and not result.stdout
                and result.stderr == DENIED,
                "Expected an explicit open denial",
            )
        else:
            require(result.returncode == 0 and not result.stderr, f"{args[0]} failed")
        return result.stdout

    @contextmanager
    def host(self):
        with child(
            [self.exe, "--profile", "server", "host", "run", "--session", self.route]
        ) as agent:
            ready(agent, b"Host ready (2 active services). Direct sessions enabled.\n")
            yield
            self.run("server", "host", "stop")
            require(agent.wait(timeout=LIMIT) == 0, "Host did not stop cleanly")

    def services(self, *names):
        data = self.run("client", "list", "laptop", "--route", self.route)
        entries = listing(data)
        require(entries.keys() == set(names), "Unexpected authorized services")
        return entries

    def open_args(self, service, listen):
        return (
            "open",
            "laptop",
            service,
            "--route",
            self.route,
            "--listen",
            address(listen),
        )

    def denied(self, service):
        self.run("client", *self.open_args(service, available()), denied=True)

    @contextmanager
    def forward(self, service):
        listen = available()
        args = self.open_args(service, listen)
        with child([self.exe, "--profile", "client", *args]) as process:
            ready(process, b"Listening.\n")
            yield listen, process

    def revoke(self):
        start = time.monotonic()
        result = self.run("server", "revoke", "phone", "code")
        elapsed = time.monotonic() - start
        require(
            result == b"Revoked. Matching forwards stopped.\n",
            "Missing revoke acknowledgment",
        )
        return elapsed
