"""Exercise both pairing terminals against disposable key stores on macOS and Linux."""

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
from contextlib import ExitStack, closing, contextmanager, suppress
from pathlib import Path

CODE_LINE = re.compile(rb"(?m)^Code[ \t]+(\d{3} \d{3} \d{4})\r?$")
CODE_ANY = re.compile(rb"\b\d{3} \d{3} \d{4}\b|\b\d{10}\b")
ADDRESS_LINE = re.compile(rb"(?m)^Address[ \t]+(127\.0\.0\.1:\d+)(?:[ \t]+\(.*\))?\r?$")
WORDS_LINE = re.compile(rb"(?m)^[ \t]+([a-z0-9-]+)[ \t]+([a-z0-9-]+)[ \t]+([a-z0-9-]+)[ \t]*\r?$")

EXPIRES = b"Expires in 5 minutes and works once. Press Control-C to cancel."
CODE_PROMPT = b"Enter the code shown on the other Mac: "
BAD_CODE_PROMPT = b"That is not a valid code. Check the ten digits and enter them again: "
NOT_FOUND_PROMPT = (
    b"Could not find the other Mac. Enter the address on its screen, or press Enter to cancel: "
)
COMPARE_HEADER = b"Compare all three words, in this order, with the other screen."
COMPARE_PROMPT = (
    b'Type "match" only if they are the same on both screens. Press Enter to cancel: '
)
RETRY_MATCH_PROMPT = b'Type "match", or press Enter to cancel: '
WAITING_OTHER = b"Approved here. Waiting for the other device..."

WRONG_CODE_ERROR = (
    b"the code did not match. Nothing was saved. Start again with a new code"
)
CANCELLED_LOCAL = b"cancelled. Nothing was saved"
CANCELLED_REMOTE = b"the other device cancelled. Nothing was saved"
LIMIT_ERROR = re.compile(
    rb"three codes were used in the last 15 minutes\. Try again in (?:1 minute|(?:[2-9]|1[0-5]) minutes)\b"
)

LOCAL = "127.0.0.1"
LIMIT = 15


def require(condition, message):
    # Never include process output, terminal contents, or database values in CI errors.
    if not condition:
        raise SystemExit(message)


def host_line(name, *, known=False):
    access = "Existing access has not changed." if known else "Nothing is shared yet."
    return f"Paired with {name}. {access}".encode("ascii")


def client_line(name):
    # Only the host knows whether it already shares something.
    return f"Paired with {name}. Pairing shares nothing by itself.".encode("ascii")


def check_digit(digits):
    total = 0
    for index, byte in enumerate(digits):
        digit = byte - ord("0")
        value = 2 * digit if index % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    return ord("0") + (10 - total % 10) % 10


def format_code(digits):
    return digits[:3] + b" " + digits[3:6] + b" " + digits[6:]


def bad_check_code(code):
    digits = bytearray(code.replace(b" ", b""))
    require(len(digits) == 10, "Unexpected code length")
    digits[9] = ord("0") + (digits[9] - ord("0") + 1) % 10
    return format_code(bytes(digits))


def wrong_secret_code(code):
    digits = bytearray(code.replace(b" ", b""))
    require(len(digits) == 10, "Unexpected code length")
    digits[3] = ord("0") + (digits[3] - ord("0") + 1) % 10
    digits[9] = check_digit(digits[:9])
    return format_code(bytes(digits))


def words_pattern(words):
    return re.compile(
        rb"\b"
        + re.escape(words[0])
        + rb"\W+"
        + re.escape(words[1])
        + rb"\W+"
        + re.escape(words[2])
        + rb"\b"
    )


def leaked(data, *, codes=(), words=None, word_sets=(), addresses=()):
    if b"127.0.0.1" in data or CODE_ANY.search(data):
        return True
    for value in (*codes, *addresses):
        if value and value in data:
            return True
        compact = value.replace(b" ", b"") if value else b""
        if compact and compact in data:
            return True
    groups = (words, *word_sets) if words else word_sets
    for group in groups:
        if group and words_pattern(group).search(data):
            return True
    return False


def free_port(kind=socket.SOCK_STREAM):
    # On macOS, `open` also claims the wildcard. That fails if another user's
    # process has a connection from the same port, even on another address, and
    # a check on loopback cannot show it. Stay below the ports that macOS (from
    # 49152) and Linux (from 32768) assign to connections.
    for port in random.sample(range(20000, 30000), 20):
        with socket.socket(socket.AF_INET, kind) as sock, suppress(OSError):
            sock.bind((LOCAL, port))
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


@contextmanager
def mac_store(filename="pairing.keychain"):
    # Pass the disposable password in memory. Select the new file explicitly
    # for every child process, and delete only the Keychain created here.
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
    # The store's password is random, so nobody could answer a system dialog.
    require(
        security.SecKeychainSetUserInteractionAllowed(False) == 0,
        "Could not turn off Keychain dialogs",
    )

    class Settings(ctypes.Structure):
        # SecKeychainSettings from Security/SecKeychain.h, version 1.
        _fields_ = [
            ("version", ctypes.c_uint32),
            ("lock_on_sleep", ctypes.c_ubyte),
            ("use_interval", ctypes.c_ubyte),
            ("seconds", ctypes.c_uint32),
        ]

    for operation in (security.SecKeychainSetSettings, security.SecKeychainCopySettings):
        operation.argtypes = [ctypes.c_void_p, ctypes.POINTER(Settings)]
    password = os.urandom(32).hex().encode()
    ref = ctypes.c_void_p()
    path = str(Path.cwd() / filename)
    status = security.SecKeychainCreate(
        path.encode(), len(password), password, False, None, ctypes.byref(ref)
    )
    require(status == 0, "Could not create disposable Keychain")
    try:
        # Starting a host or a client command reads its key. Locking on sleep or
        # while an operator is away would make a later step fail for no reason.
        # The store holds only test keys and is deleted at the end of the run.
        settings = Settings(1, False, False, 0x7FFFFFFF)
        require(
            security.SecKeychainSetSettings(ref, ctypes.byref(settings)) == 0,
            "Could not configure disposable Keychain",
        )
        actual = Settings(1)
        require(
            security.SecKeychainCopySettings(ref, ctypes.byref(actual)) == 0
            and not actual.lock_on_sleep
            and actual.seconds == settings.seconds,
            "Could not verify disposable Keychain settings",
        )
        files = [Path(path + "-db"), Path(path)]
        selected = [file for file in files if file.is_file() and not file.is_symlink()]
        require(len(selected) == 1, "Could not select disposable Keychain")
        os.environ["PORTCHIME_KEYCHAIN"] = str(selected[0])
        yield
    finally:
        require(security.SecKeychainDelete(ref) == 0, "Could not remove disposable Keychain")


class Screen:
    def __init__(self, child, master):
        self.child = child
        self.master = master
        self.screen = b""

    def read(self, timeout):
        if not select.select([self.master], [], [], timeout)[0]:
            return False
        try:
            chunk = os.read(self.master, 8192)
        except OSError:
            return False
        self.screen += chunk
        require(len(self.screen) < 65536, "Oversized terminal output")
        return bool(chunk)

    def wait_for(self, marker):
        end = time.monotonic() + LIMIT
        while marker not in self.screen:
            require(self.read(max(0, end - time.monotonic())), "Missing terminal prompt")

    def wait_for_or_exit(self, marker):
        end = time.monotonic() + LIMIT
        while marker not in self.screen:
            if self.child.poll() is not None:
                while self.read(0):
                    pass
                return marker in self.screen
            remaining = end - time.monotonic()
            require(remaining > 0, "Missing terminal prompt")
            self.read(min(0.05, remaining))
        return True

    def enter(self, value, *, hidden=True):
        flags = termios.tcgetattr(self.master)[3]
        if hidden:
            require(not flags & (termios.ECHO | termios.ECHONL), "Terminal input was visible")
        else:
            require(flags & termios.ECHO, "Terminal input was hidden")
        os.write(self.master, value + b"\n")

    def offer(self):
        self.wait_for(EXPIRES)
        codes = CODE_LINE.findall(self.screen)
        addresses = ADDRESS_LINE.findall(self.screen)
        require(len(codes) == 1, "Expected one pairing code")
        require(len(addresses) == 1, "Expected one fallback address")
        return codes[0], addresses[0]

    def comparison(self):
        self.wait_for(COMPARE_PROMPT)
        require(COMPARE_HEADER in self.screen, "Missing word comparison heading")
        start = self.screen.index(COMPARE_HEADER) + len(COMPARE_HEADER)
        stop = self.screen.index(COMPARE_PROMPT, start)
        matches = WORDS_LINE.findall(self.screen[start:stop])
        require(len(matches) == 1, "Missing three comparison words")
        return matches[0]

    def collect(self, success, *, allowed_codes=None):
        # Drain pending terminal output while the process exits.
        end = time.monotonic() + LIMIT
        while self.child.poll() is None:
            require(time.monotonic() < end, "Terminal command timed out")
            self.read(0.02)
        while self.read(0):
            pass
        stdout, stderr = self.child.communicate(timeout=LIMIT)
        require(termios.tcgetattr(self.master)[3] & termios.ECHO, "Terminal echo stayed off")
        expected = allowed_codes if allowed_codes is not None else ((0,) if success else (1,))
        require(self.child.returncode in expected, "Unexpected terminal exit status")
        return stdout, stderr

    def finish(self, success, *, codes=(), words=None, addresses=(), line=None):
        stdout, stderr = self.collect(success)
        require(
            not stdout
            and not leaked(stderr, codes=codes, words=words, addresses=addresses),
            "Pairing data leaked to redirected output",
        )
        if success:
            require(not stderr, "Unexpected diagnostic on success")
            if line is not None:
                require(line in self.screen, "Terminal omitted pairing success")
        else:
            require(b"Paired with " not in self.screen, "Failed pairing reported success")
        return stderr


def terminal(exe, profile, action, *options):
    return command_terminal(exe, profile, "pair", action, *options)


@contextmanager
def command_terminal(exe, profile, *arguments):
    # macOS can wait for unread PTY output during process exit. Close both
    # descriptors before killing and reaping the child.
    with ExitStack() as stack:
        master, slave = pty.openpty()
        try:
            # This fixture is single-threaded. Acquire the terminal between setsid
            # and exec so all three standard streams can stay redirected.
            child = subprocess.Popen(
                [exe, "--profile", profile, *arguments],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                pass_fds=(slave,),
                preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0),  # noqa: PLW1509
            )

            def cleanup():
                child.stdout.close()
                child.stderr.close()
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=LIMIT)

            stack.callback(cleanup)
            yield Screen(child, master)
        finally:
            os.close(master)
            os.close(slave)


@contextmanager
def host(exe, *options, profile="server", watch=None):
    with subprocess.Popen(
        [exe, "--profile", profile, "host", "run", *options],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as agent:
        try:
            first = (
                agent.stdout.readline()
                if select.select([agent.stdout], [], [], LIMIT)[0]
                else b""
            )
            require(first.startswith(b"Host ready"), "Host startup failed")
            yield
            subprocess.run(
                [exe, "--profile", profile, "host", "stop"],
                capture_output=True,
                check=True,
                timeout=LIMIT,
            )
            stdout, stderr = agent.communicate(timeout=LIMIT)
            require(agent.returncode == 0, "Host shutdown failed")
            combined = first + stdout + stderr
            require(
                not leaked(
                    combined,
                    codes=watch["codes"] if watch else (),
                    word_sets=watch["words"] if watch else (),
                    addresses=watch["addresses"] if watch else (),
                ),
                "Pairing data leaked to host output",
            )
        finally:
            if agent.poll() is None:
                agent.kill()


def failed_setup(exe, profile="limit-server"):
    # A wildcard address and a code in place of the name must fail without showing
    # a code or consuming one of the three pairing attempts.
    with terminal(exe, profile, "invite", "phone", "--bind", "0.0.0.0") as command:
        command.finish(False)
        require(not CODE_LINE.search(command.screen), "Failed invite displayed a code")
    with terminal(exe, profile, "invite", "0745380261", "--bind", LOCAL) as command:
        stdout, stderr = command.collect(False, allowed_codes=(1, 2))
        require(not stdout and not leaked(stderr), "Misplaced code leaked to redirected output")
        require(not CODE_LINE.search(command.screen), "Misplaced code displayed another one")


def ceremony(
    exe,
    scenario,
    *,
    server="server",
    client="client",
    use_address=True,
    server_name="phone",
    client_name="laptop",
    watch=None,
):
    # Repeating the first command has to work, so this always passes the option.
    join_options = [client_name, "--create-profile", "--bind", LOCAL]

    with terminal(exe, server, "invite", server_name, "--bind", LOCAL) as owner:
        code, address = owner.offer()
        if watch is not None:
            watch["codes"].append(code)
            watch["addresses"].append(address)
        if use_address:
            join_options.extend(["--address", address.decode("ascii")])
        with terminal(exe, client, "join", *join_options) as guest:
            guest.wait_for(CODE_PROMPT)
            if scenario == "wrong_code":
                # A bad check digit fails locally without consuming an attempt.
                guest.enter(bad_check_code(code), hidden=False)
                guest.wait_for(BAD_CODE_PROMPT)
                wrong = wrong_secret_code(code)
                if watch is not None:
                    watch["codes"].append(wrong)
                guest.enter(wrong, hidden=False)
                secrets = {"codes": (code, wrong), "addresses": (address,)}
                guest_result = guest.finish(False, **secrets)
                owner_result = owner.finish(False, **secrets)
                require(
                    WRONG_CODE_ERROR in guest_result and WRONG_CODE_ERROR in owner_result,
                    "Wrong-code failure misreported",
                )
                return None

            guest.enter(code, hidden=False)
            client_words = guest.comparison()
            host_words = owner.comparison()
            require(client_words == host_words, "The comparison words differ")
            if watch is not None:
                watch["words"].append(client_words)
            secrets = {"codes": (code,), "words": client_words, "addresses": (address,)}

            if scenario == "blank":
                owner.enter(b"", hidden=False)
                owner_result = owner.finish(False, **secrets)
                guest_result = guest.finish(False, **secrets)
                require(
                    CANCELLED_LOCAL in owner_result and CANCELLED_REMOTE in guest_result,
                    "Blank answer cancellation misreported",
                )
                return client_words

            if scenario == "mismatch":
                guest.enter(b"different", hidden=False)
                guest.wait_for(RETRY_MATCH_PROMPT)
                guest.enter(b"", hidden=False)
                guest_result = guest.finish(False, **secrets)
                owner_result = owner.finish(False, **secrets)
                require(
                    CANCELLED_LOCAL in guest_result and CANCELLED_REMOTE in owner_result,
                    "Non-match re-prompt or cancellation misreported",
                )
                return client_words

            if scenario == "signal":
                interrupted = time.monotonic()
                guest.child.send_signal(signal.SIGTERM)
                guest.finish(False, **secrets)
                owner_result = owner.finish(False, **secrets)
                require(time.monotonic() - interrupted < 5, "Client signal left the host waiting")
                require(CANCELLED_REMOTE in owner_result, "Interrupted client misreported")
                return client_words

            guest.enter(b"match", hidden=False)
            guest.wait_for(WAITING_OTHER)
            # Only the client has approved; the host must still be asking and
            # neither side may have saved the pairing yet.
            require(
                owner.child.poll() is None
                and WAITING_OTHER not in owner.screen
                and b"Paired with " not in owner.screen,
                "Host did not wait for its operator",
            )
            require(
                guest.child.poll() is None and b"Paired with " not in guest.screen,
                "Client finished before host approved",
            )
            if scenario != "retry":
                status = subprocess.run(
                    [exe, "--profile", server, "status"],
                    capture_output=True,
                    check=True,
                    timeout=LIMIT,
                )
                require(
                    f"{server_name} (".encode("ascii") not in status.stdout
                    and not leaked(status.stdout + status.stderr, **secrets),
                    "Host saved peer before its operator approved",
                )
            owner.enter(b"match", hidden=False)
            guest.finish(True, line=client_line(client_name), **secrets)
            line = host_line(server_name, known=scenario == "retry")
            owner.finish(True, line=line, **secrets)
            return client_words


def check_limit(exe, server, client):
    with terminal(exe, server, "invite", "phone", "--bind", LOCAL) as owner:
        result = owner.finish(False)
        require(LIMIT_ERROR.search(result), "Host rate limit did not trigger")
        require(not CODE_LINE.search(owner.screen), "Rate-limited host showed a code")

    with terminal(
        exe, client, "join", "laptop", "--bind", LOCAL, "--address", f"{LOCAL}:9"
    ) as guest:
        if guest.wait_for_or_exit(CODE_PROMPT):
            guest.enter(b"074 538 0261", hidden=False)
        result = guest.finish(False, codes=(b"074 538 0261",))
        require(LIMIT_ERROR.search(result), "Client rate limit did not trigger")


def setup_host(exe, profile):
    subprocess.run(
        [exe, "--profile", profile, "host", "setup"],
        capture_output=True,
        check=True,
        timeout=LIMIT,
    )


def records(profile):
    with closing(sqlite3.connect(f"file:{profile}/host.sqlite?mode=ro", uri=True)) as db:
        key = db.execute("SELECT public_key FROM profile").fetchone()[0]
        peers = db.execute("SELECT public_key, label, approved_at FROM peers").fetchall()
        confirmed = db.execute("SELECT public_key FROM confirmed_peers").fetchall()
        version = db.execute("PRAGMA user_version").fetchone()[0]
        require(version == 5, "Unexpected pairing schema")
        require(not db.execute("SELECT 1 FROM grants").fetchone(), "Unexpected grant")
        require(
            {row[0] for row in peers} == {row[0] for row in confirmed},
            "Unconfirmed peer record",
        )
        return key, peers


def watch_bag():
    return {"codes": [], "words": [], "addresses": []}


def exercise(exe):
    seen_words = set()

    def record_words(words):
        if words is not None:
            require(words not in seen_words, "Two pairing attempts showed the same words")
            seen_words.add(words)

    with socket.create_server((LOCAL, 0)) as target:
        port = target.getsockname()[1]
        Path("portchime.yaml").write_text(f"services:\n  web: {LOCAL}:{port}\n")

        # Pair 1: failed setup, three unsuccessful attempts, and the 15-minute limit.
        setup_host(exe, "limit-server")
        watch = watch_bag()
        with host(exe, profile="limit-server", watch=watch):
            print("Pairing CLI - failed setup", flush=True)
            failed_setup(exe, "limit-server")
            for scenario in ("wrong_code", "mismatch", "blank"):
                print(f"Pairing CLI - {scenario}", flush=True)
                words = ceremony(
                    exe, scenario, server="limit-server", client="limit-client", watch=watch
                )
                record_words(words)
            print("Pairing CLI - rate limit", flush=True)
            check_limit(exe, "limit-server", "limit-client")
        limit_server_key, limit_clients = records("limit-server")
        limit_client_key, limit_servers = records("limit-client")
        require(limit_server_key != limit_client_key, "Identities collided")
        require(not limit_clients and not limit_servers, "Unsuccessful pairing saved a peer")
        require(not select.select([target], [], [], 0)[0], "TCP target received a connection")

        # Pair 2: interrupted client, first pairing, retry with same names, and restart.
        setup_host(exe, "server")
        identities = None
        original = None
        for scenario in ("signal", "first", "retry", "restart"):
            print(f"Pairing CLI - {scenario}", flush=True)
            watch = watch_bag()
            with host(exe, profile="server", watch=watch):
                if scenario != "restart":
                    words = ceremony(exe, scenario, server="server", client="client", watch=watch)
                    record_words(words)
            server_key, clients = records("server")
            client_key, servers = records("client")
            if identities is None:
                identities = server_key, client_key
            require(
                identities == (server_key, client_key) and server_key != client_key,
                "Identity changed",
            )
            if scenario == "signal":
                require(not clients and not servers, "Interrupted pairing saved a peer")
            else:
                require(
                    len(clients) == len(servers) == 1
                    and clients[0][:2] == (client_key, "phone")
                    and servers[0][:2] == (server_key, "laptop"),
                    "Wrong peer records",
                )
                if original is None:
                    original = clients, servers
                require(original == (clients, servers), "Retry replaced a peer or approval time")
            require(not select.select([target], [], [], 0)[0], "TCP target received a connection")

        # Pair 3 (macOS only): Bonjour local-only search on loopback without --address.
        if sys.platform == "darwin":
            print("Pairing CLI - macOS loopback discovery", flush=True)
            setup_host(exe, "bonjour-server")
            watch = watch_bag()
            with host(exe, profile="bonjour-server", watch=watch):
                words = ceremony(
                    exe,
                    "first",
                    server="bonjour-server",
                    client="bonjour-client",
                    use_address=False,
                    watch=watch,
                )
                record_words(words)
            server_key, clients = records("bonjour-server")
            client_key, servers = records("bonjour-client")
            require(
                server_key != client_key
                and len(clients) == len(servers) == 1
                and clients[0][:2] == (client_key, "phone")
                and servers[0][:2] == (server_key, "laptop"),
                "Wrong peer records after discovery",
            )
            require(not select.select([target], [], [], 0)[0], "TCP target received a connection")


if __name__ == "__main__":
    require(
        sys.platform in ("linux", "darwin") and len(sys.argv) == 2,
        "Usage: python3 ci/pairing.py PORTCHIME",
    )
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        executable = Path(sys.argv[1]).resolve(strict=True)
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            os.chdir(root)
            with mac_store() if sys.platform == "darwin" else private_store():
                exercise(executable)
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, subprocess.SubprocessError, sqlite3.Error) as error:
        # Exceptions can contain local addresses, command arguments, or profile paths.
        raise SystemExit(f"Pairing CLI check failed ({type(error).__name__})") from None
    print("Pairing CLI passed")
