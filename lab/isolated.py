"""Shared process isolation for the macOS compatibility checks."""

import contextlib
import http.client
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

from websockets.sync.client import connect

HOST = "127.0.0.1"
LAB = Path(__file__).resolve().parent
NULL = subprocess.DEVNULL


class CheckFailed(Exception):
    pass


def main(run):
    def terminate(signum, frame):
        # Unwind the context managers so the separate process group stops
        # before the temporary directory and credentials are removed.
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(sig, terminate)
    os.umask(0o077)
    try:
        run()
    except CheckFailed as exc:
        raise SystemExit(f"FAIL {exc}") from None
    except Exception as exc:  # noqa: BLE001 - Never print a raw client exception.
        raise SystemExit(f"FAIL {type(exc).__name__}") from None


def check(condition, message):
    if not condition:
        raise CheckFailed(message)


def unused_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def private_home():
    with tempfile.TemporaryDirectory(dir=LAB, prefix=".run-") as directory:
        root = Path(directory)
        (root / "project").mkdir()
        yield root


def sandbox(root, distribution):
    # A clean HOME alone does not stop a child from discovering other local
    # accounts, or a default provider from contacting an external service.
    # Return ENOENT for ancestor manifests to keep Node from reading user packages.
    profile = """
    (version 1)
    (allow default)
    (deny network*)
    (allow network-bind network-inbound (local ip "localhost:*"))
    (allow network-outbound (remote ip "localhost:*"))
    (deny file-read* (subpath "/Users") (subpath "/System/Volumes/Data/Users"))
    (deny file-write*)
    (allow file-write* (literal "/dev/null"))
    (allow file-read-metadata)
    (deny file-read-data (with errno ENOENT)
          (require-all (subpath "/Users") (require-not (subpath (param "DIST")))
                       (regex #"/package[.]json$")))
    (allow file-read* (subpath (param "DIST")))
    (allow file-read* file-write* (subpath (param "RUN")))
    (deny process-exec (literal "/usr/bin/open"))
    (deny mach-lookup (global-name "com.apple.SecurityServer")
                      (global-name "com.apple.securityd.xpc")
                      (global-name "com.apple.securityd"))
    """
    return [
        "/usr/bin/sandbox-exec",
        "-D",
        f"RUN={root}",
        "-D",
        f"DIST={distribution}",
        "-p",
        profile,
    ]


def command(root, binary):
    executable = LAB / ".scratch" / binary
    check((LAB / ".scratch/ready").is_file() and executable.is_file(), "run lab/prepare.sh first")
    return [*sandbox(root, executable.parent), str(executable)]


def environment(root):
    return {
        "HOME": str(root),
        "TMPDIR": str(root),
        "PATH": "/usr/bin:/bin",
        "SHELL": "/bin/sh",
        "T3CODE_HOME": str(root / "state"),
        "CODEX_HOME": str(root / "codex"),
        "GIT_CEILING_DIRECTORIES": str(root),
        "DO_NOT_TRACK": "1",
    }


@contextlib.contextmanager
def service(args, root):
    process = subprocess.Popen(
        args,
        cwd=root / "project",
        env=environment(root),
        start_new_session=True,
        stdin=NULL,
        stdout=NULL,
        stderr=NULL,
    )
    try:
        yield process
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=5)
        # The group leader can exit while a provider is still running.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
            for _ in range(100):
                os.killpg(process.pid, 0)
                time.sleep(0.01)
            raise CheckFailed("lab process group survived shutdown")


def request(port, path, body=None, *, token=None, headers=None, form=False, tls=None):
    client = (
        http.client.HTTPSConnection(HOST, port, timeout=5, context=tls)
        if tls
        else http.client.HTTPConnection(HOST, port, timeout=5)
    )
    fields = dict(headers or {})
    if token:
        fields["Authorization"] = "Bearer " + token
    if isinstance(body, dict):
        fields["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        body = urlencode(body) if form else json.dumps(body)
    try:
        client.request("GET" if body is None else "POST", path, body, fields)
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


class T3:
    def __init__(self, root, *, provider=False):
        self.root = root
        self.port = unused_port()
        self.args = command(root, "t3/t3")
        self.state = root / "state" / "userdata"
        self.state.mkdir(parents=True)
        if provider:
            adapter = root / "fixture"
            adapter.write_bytes((LAB / "provider.py").read_bytes())
            adapter.chmod(0o700)
            (self.state / "settings.json").write_text(
                json.dumps(
                    {
                        "providerInstances": {
                            "codex": {
                                "driver": "codex",
                                "enabled": True,
                                "config": {"binaryPath": str(adapter)},
                            }
                        }
                    }
                )
            )

    def credential(self, *scopes):
        flags = [flag for scope in scopes for flag in ("--scope", scope)]
        result = subprocess.run(
            [*self.args, "auth", "pairing", "create", "--json", "--ttl", "5m", *flags],
            cwd=self.root / "project",
            env=environment(self.root),
            stdin=NULL,
            capture_output=True,
            timeout=15,
            check=True,
        )
        issued = json.loads(result.stdout)
        check(set(issued["scopes"]) == set(scopes), "unexpected pairing scopes")
        return issued["credential"]

    @contextlib.contextmanager
    def running(self):
        args = [
            *self.args,
            "--host",
            HOST,
            "--port",
            str(self.port),
            "--no-browser",
            "--auto-bootstrap-project-from-cwd",
        ]
        with service(args, self.root) as process:
            state = self.state / "server-runtime.json"
            for _ in range(150):
                check(process.poll() is None, "T3 exited during startup")
                if state.exists():
                    runtime = json.loads(state.read_text())
                    if runtime["pid"] == process.pid:
                        check(runtime["origin"] == f"http://{HOST}:{self.port}", "wrong T3 origin")
                        self.environment_id = (self.state / "environment-id").read_text().strip()
                        yield self
                        return
                time.sleep(0.1)
            raise CheckFailed("T3 startup timeout")


class HttpFailure(CheckFailed):
    def __init__(self, status):
        self.status = status
        super().__init__(f"HTTP {status}")


def post(port, path, body, **kwargs):
    status, data = request(port, path, body, **kwargs)
    if status not in (200, 201):
        raise HttpFailure(status)
    return json.loads(data)


def exchange(port, credential, *scopes):
    token = post(
        port,
        "/oauth/token",
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token_type": "urn:t3:params:oauth:token-type:environment-bootstrap",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "subject_token": credential,
        },
        form=True,
    )
    check(set(token["scope"].split()) == set(scopes), "unexpected session scope")
    return token["access_token"]


def websocket(port, token):
    ticket = post(port, "/api/auth/websocket-ticket/rpc", b"", token=token)
    query = urlencode({"orchestrationProtocol": 2, "wsTicket": ticket["ticket"]})
    return connect(f"ws://{HOST}:{port}/ws?{query}", proxy=None, open_timeout=5)
