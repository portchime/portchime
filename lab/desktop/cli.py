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
    with pairing.mac_store("lab.keychain"):
        yield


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
    return LOCAL[0], pairing.free_port(kind)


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


def pair(exe):
    with private_command(
        exe, "server", "pair", "invite", "phone", "--bind", LOCAL[0]
    ) as owner:
        code, offer_address = owner.offer()
        with private_command(
            exe,
            "client",
            "pair",
            "join",
            "laptop",
            "--create-profile",
            "--bind",
            LOCAL[0],
            "--address",
            offer_address.decode("ascii"),
        ) as guest:
            guest.wait_for(pairing.CODE_PROMPT)
            # A mistyped check digit must fail locally without using up the code.
            guest.enter(pairing.bad_check_code(code), hidden=False)
            guest.wait_for(pairing.BAD_CODE_PROMPT)
            guest.enter(code, hidden=False)
            guest_words = guest.comparison()
            owner_words = owner.comparison()
            require(guest_words == owner_words, "Pairing comparisons differ")
            guest.enter(b"match", hidden=False)
            guest.wait_for(pairing.WAITING_OTHER)
            owner.enter(b"match", hidden=False)
            secrets = {
                "codes": (code,),
                "words": guest_words,
                "addresses": (offer_address,),
            }
            guest.finish(True, line=pairing.client_line("laptop"), **secrets)
            owner.finish(True, line=pairing.host_line("phone"), **secrets)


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
