"""Exercise two live forwards through the desktop CLI with disposable key stores."""

import base64
import os
import re
import select
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager, suppress
from pathlib import Path

from pairing import LIMIT, ceremony, command_terminal, host, private_store, require

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab" / "forward"))
from fixture import UPGRADE, WS_HEADERS, _mask, _upgrade

LOCAL = ("127.0.0.1", 0)
KEY = re.compile(rb"[0-9a-fA-F]{64}")
ENTRY = re.compile(rb"(code|web) ([0-9a-fA-F]{32}) ([0-9a-fA-F]{32})")
PROMPT = b"Enter the client key to grant access (input hidden) "


def address(sock):
    ip, port = sock.getsockname()
    return f"{ip}:{port}"


def available(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(LOCAL)
        return address(sock)


def redacted(output):
    require(not KEY.search(output) and b"127.0.0.1" not in output, "Private CLI output")


def run(exe, profile, *args, denied=None):
    result = subprocess.run(
        [exe, "--profile", profile, *args], capture_output=True, timeout=LIMIT, check=False
    )
    redacted(result.stdout + result.stderr)
    if denied is None:
        require(result.returncode == 0 and not result.stderr, f"{args[0]} failed")
    else:
        require(
            result.returncode == 1 and not result.stdout and denied in result.stderr,
            f"Unexpected {args[0]} denial",
        )
    return result.stdout


def identity(exe):
    with command_terminal(exe, "client", "identity") as command:
        require(command.collect(True) == (b"", b""), "Identity escaped the terminal")
        match = re.fullmatch(rb"Client key  (" + KEY.pattern + rb")\r?\n", command.screen)
        require(match, "Missing client key")
        return match[1]


def grant(exe, name, target, key, success=True):
    with command_terminal(exe, "server", "grant", "phone", name) as command:
        command.wait_for(PROMPT)
        require(address(target).encode() in command.screen, "Missing grant destination")
        before = len(command.screen)
        command.enter(key)
        stdout, stderr = command.collect(success)
        redacted(stdout + stderr)
        require(key not in command.screen[before:], "Grant input echoed")
        if success:
            require(stdout == b"Granted.\n" and not stderr, "Missing grant confirmation")
        else:
            require(not stdout and stderr, "Incorrect client key did not fail privately")


def services(exe, route, *expected):
    entries = {}
    for line in run(exe, "client", "list", "laptop", "--route", route).splitlines():
        match = ENTRY.fullmatch(line)
        require(match, "Unexpected service listing")
        name, service, grant_id = (value.decode() for value in match.groups())
        require(name not in entries, "Duplicate service")
        entries[name] = (service, grant_id)
    require(entries.keys() == set(expected), "Unexpected set of authorized services")
    return entries


def open_args(route, selector, listen):
    return ("open", "laptop", *selector, "--route", route, "--listen", listen)


def denied_open(exe, route, selector):
    run(exe, "client", *open_args(route, selector, available()), denied=b"access denied")


def wait_for_listener(stdout):
    # One deadline covers the whole line. Leave any extra bytes for the denial check.
    deadline = time.monotonic() + LIMIT
    expected = b"Listening.\n"
    while expected:
        remaining = deadline - time.monotonic()
        require(
            remaining > 0 and select.select([stdout], [], [], remaining)[0],
            "Forward readiness timed out",
        )
        chunk = os.read(stdout.fileno(), len(expected))
        require(chunk and expected.startswith(chunk), "Forward did not bind the requested port")
        expected = expected[len(chunk):]


@contextmanager
def forward(exe, route, selector, target):
    listen = available()
    with subprocess.Popen(
        [exe, "--profile", "client", *open_args(route, selector, listen)],
        bufsize=0,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            wait_for_listener(child.stdout)
            ip, port = listen.split(":")
            with socket.create_connection((ip, int(port)), LIMIT) as app:
                upstream, _ = target.accept()
                with upstream:
                    upstream.settimeout(LIMIT)
                    yield (app, upstream), child
        finally:
            if child.poll() is None:
                child.kill()


def denied_retry(listener, process):
    # The host can refuse Open before the retrying application returns from connect.
    with suppress(ConnectionResetError), socket.create_connection(listener, LIMIT) as retry:
        closed(retry)
    stdout, stderr = process.communicate(timeout=LIMIT)
    expected = [
        b"error: forward interrupted",
        b"Host refused Open on the active session.",
        b"error: access denied",
    ]
    require(
        process.returncode == 1 and not stdout and stderr.splitlines() == expected,
        "Expected interruption and a host denial on the retained session",
    )


def no_accepts(*listeners):
    # Keep both listeners open throughout. Even a new connection that sends
    # nothing will leave an accept queued for the next check.
    require(not select.select(listeners, [], [], 0.1)[0], "Unexpected TCP target connection")


def expect(sock, data):
    while data:
        chunk = sock.recv(len(data))
        require(chunk and data.startswith(chunk), "Forwarded bytes differ")
        data = data[len(chunk) :]


def closed(sock):
    try:
        require(not sock.recv(1), "Payload arrived after access was removed")
    except ConnectionResetError:
        pass


def frame(payload):
    mask = os.urandom(4)
    return bytes([0x82, 0x80 | len(payload)]) + mask + _mask(payload, mask)


def websocket(app, target):
    key = base64.b64encode(os.urandom(16))
    upgrade = UPGRADE + WS_HEADERS + key + b"\r\n\r\n"
    app.sendall(upgrade)
    expect(target, upgrade)
    response = _upgrade(key)
    target.sendall(response)
    expect(app, response)


def echo(app, target):
    marker = os.urandom(32)
    request = frame(marker)
    app.sendall(request)
    expect(target, request)
    reply = bytes([0x82, len(marker)]) + marker
    target.sendall(reply)
    expect(app, reply)


def http(app, target):
    marker = os.urandom(16).hex().encode()
    request = b"GET /" + marker + b" HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n"
    app.sendall(request)
    expect(target, request)
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n" + marker
    target.sendall(response)
    expect(app, response)


def revoked(app, target):
    # The positive exchange consumed the entire frame. Any further byte at
    # the same target, even part of the new masked frame, fails this check.
    require(select.select([target], [], [], 0)[0], "Owner acknowledged before TCP teardown")
    try:
        app.sendall(frame(os.urandom(32)))
    except (BrokenPipeError, ConnectionResetError):
        pass
    closed(target)
    closed(app)


def exercise(exe, code, web):
    code.settimeout(LIMIT)
    web.settimeout(LIMIT)
    route = available(socket.SOCK_DGRAM)
    Path("portchime.yaml").write_text(
        f"services:\n  code: {address(code)}\n  web: {address(web)}\n"
    )
    run(exe, "server", "host", "setup")
    print("Desktop CLI - pair with zero grants and verify the client key", flush=True)
    with host(exe, "--session", route):
        ceremony(exe, "first")
        services(exe, route)
        key = identity(exe)
        wrong = (b"1" if key.startswith(b"0") else b"0") + key[1:]
        grant(exe, "code", code, wrong, success=False)
        services(exe, route)
        grant(exe, "code", code, key)
        original = services(exe, route, "code")["code"]
        no_accepts(code, web)

    # The client cannot discover an ungranted service ID. Read the fixture's
    # catalog only while the host is stopped to respect its exclusive lock.
    database = "file:server/host.sqlite?mode=ro"
    with closing(sqlite3.connect(database, uri=True)) as db:
        web_id = db.execute("SELECT id FROM services WHERE active=1 AND name='web'").fetchone()[0]

    print("Desktop CLI - deny web and preserve the original HTTP connection", flush=True)
    with host(exe, "--session", route):
        denied_open(exe, route, (web_id.hex(), original[1]))
        run(
            exe,
            "client",
            *open_args(route, original, address(web)),
            denied=b"requested loopback port unavailable",
        )
        no_accepts(code, web)
        grant(exe, "web", web, key)
        current = services(exe, route, "code", "web")
        http_ids = current["web"]
        require(
            bytes.fromhex(http_ids[0]) == web_id and current["code"] == original,
            "Grant changed another service",
        )
        with (
            forward(exe, route, original, code) as (ws, process),
            forward(exe, route, http_ids, web) as (connection, _),
        ):
            websocket(*ws)
            echo(*ws)
            http(*connection)
            original_listener = ws[0].getpeername()
            status = run(exe, "server", "status")
            require(
                b"phone (Direct)" in status
                and b"code (0 opening, 1 active)" in status
                and b"web (0 opening, 1 active)" in status,
                "Status omitted a live direct forward",
            )
            run(exe, "server", "config", "apply")
            require(
                services(exe, route, "code", "web") == current, "Unchanged apply changed grants"
            )
            echo(*ws)
            http(*connection)
            started = time.monotonic()
            run(exe, "server", "revoke", "phone", "code")
            elapsed = time.monotonic() - started
            require(elapsed <= 2, "Revoke exceeded two seconds")
            revoked(*ws)
            print(f"Desktop CLI - revoked code in {elapsed * 1000:.1f} ms", flush=True)
            # This active listener submits an Open over the original session.
            # A fresh CLI would check its list and decline the stale selector locally.
            denied_retry(original_listener, process)
            # Both sockets are the original objects, including the accepted
            # target socket. Reconnecting either end cannot satisfy this test.
            http(*connection)
            denied_open(exe, route, original)
            require(services(exe, route, "web")["web"] == http_ids, "Unrelated grant changed")
            no_accepts(code, web)

    print("Desktop CLI - restart, regrant, and unpair both live services", flush=True)
    with host(exe, "--session", route):
        require(services(exe, route, "web")["web"] == http_ids, "Policy changed at restart")
        denied_open(exe, route, original)
        grant(exe, "code", code, key)
        replacement = services(exe, route, "code", "web")["code"]
        require(
            replacement[0] == original[0] and replacement[1] != original[1],
            "Replacement did not issue a fresh grant",
        )
        denied_open(exe, route, original)
        no_accepts(code, web)
        with (
            forward(exe, route, replacement, code) as (ws, _),
            forward(exe, route, http_ids, web) as (connection, _),
        ):
            websocket(*ws)
            echo(*ws)
            http(*connection)
            run(exe, "server", "unpair", "phone")
            revoked(*ws)
            for sock in connection:
                closed(sock)
            run(exe, "client", "list", "laptop", "--route", route, denied=b"error:")
            require(b"phone (" not in run(exe, "server", "status"), "Unpair left a live peer")
        no_accepts(code, web)
    with closing(sqlite3.connect(database, uri=True)) as db:
        require(not db.execute("SELECT 1 FROM peers").fetchone(), "Unpair retained a peer")
        require(not db.execute("SELECT 1 FROM grants").fetchone(), "Unpair retained a grant")


@contextmanager
def mac_store():
    # Pass the disposable password in memory. Select the new file explicitly
    # for every child process, and delete only the Keychain created here.
    import ctypes

    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    security.SecKeychainCreate.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_bool,
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    security.SecKeychainDelete.argtypes = [ctypes.c_void_p]

    class Settings(ctypes.Structure):
        # SecKeychainSettings from Security/SecKeychain.h, version 1.
        _fields_ = [
            ("version", ctypes.c_uint32), ("lock_on_sleep", ctypes.c_ubyte),
            ("use_interval", ctypes.c_ubyte), ("seconds", ctypes.c_uint32),
        ]

    for operation in (security.SecKeychainSetSettings, security.SecKeychainCopySettings):
        operation.argtypes = [ctypes.c_void_p, ctypes.POINTER(Settings)]
    password = os.urandom(32).hex().encode()
    ref = ctypes.c_void_p()
    path = str(Path.cwd() / "desktop.keychain")
    status = security.SecKeychainCreate(
        path.encode(), len(password), password, False, None, ctypes.byref(ref)
    )
    require(status == 0, "Could not create disposable Keychain")
    try:
        # Two minutes for pairing and three 180-second grant prompts can
        # outlast the five-minute idle lock. Keep sleep and idle locking
        # enabled on this disposable store, with time for operator input.
        settings = Settings(1, True, True, 900)
        require(
            security.SecKeychainSetSettings(ref, ctypes.byref(settings)) == 0,
            "Could not configure disposable Keychain",
        )
        actual = Settings(1)
        require(
            security.SecKeychainCopySettings(ref, ctypes.byref(actual)) == 0
            and actual.lock_on_sleep and actual.seconds == settings.seconds,
            "Could not verify disposable Keychain settings",
        )
        files = [Path(path + "-db"), Path(path)]
        selected = [file for file in files if file.is_file() and not file.is_symlink()]
        require(len(selected) == 1, "Could not select disposable Keychain")
        os.environ["PORTCHIME_KEYCHAIN"] = str(selected[0])
        yield
    finally:
        require(security.SecKeychainDelete(ref) == 0, "Could not remove disposable Keychain")


if __name__ == "__main__":
    require(
        sys.platform in ("linux", "darwin") and len(sys.argv) in (2, 3),
        "Usage: python3 ci/desktop.py PORTCHIME [GRANTS_TEST_BINARY]",
    )
    os.umask(0o077)
    try:
        executable = Path(sys.argv[1]).resolve(strict=True)
        grants_test = Path(sys.argv[2]).resolve(strict=True) if len(sys.argv) == 3 else None
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            os.chdir(root)
            with (
                mac_store() if sys.platform == "darwin" else private_store(),
                socket.create_server(LOCAL) as code,
                socket.create_server(LOCAL) as web,
            ):
                exercise(executable, code, web)
                if grants_test:
                    subprocess.run(
                        [grants_test, "--ignored", "protected_profiles_recheck"],
                        env=dict(os.environ, PORTCHIME_DISPOSABLE_STORE="yes"),
                        check=True, timeout=60,
                    )
    except (OSError, subprocess.SubprocessError, sqlite3.Error) as error:
        # Exceptions can contain local addresses, command arguments, or profile paths.
        raise SystemExit(f"Desktop CLI check failed ({type(error).__name__})") from None
    print("Desktop CLI passed")
