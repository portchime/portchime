"""Check live revocation against an explicitly supplied Portchime desktop executable."""

import argparse
import os
import sqlite3
import subprocess
import sys
import termios
from contextlib import closing
from pathlib import Path

from ci.pairing import require
from lab.desktop import cli
from lab.desktop.fixtures import Target, marker


def report(message):
    print(message, flush=True)


def revoke_live(desktop, code, web, original, web_ids):
    with (
        desktop.forward(original) as (listener, process),
        desktop.forward(web_ids) as (http_listener, _),
        code.connect(listener) as ws,
        web.connect(http_listener) as http,
    ):
        ws.upgrade()
        ws.echo(marker("code-before"))
        http.http(marker("web-before"), 1)
        status = desktop.run("server", "status")
        for name in ("code", "web"):
            require(
                f"{name} (0 opening, 1 active)".encode() in status, f"{name} inactive"
            )
        report(
            "Both services active - masked WebSocket echo and HTTP 200 on connection 1"
        )

        ws.check_live()
        http.check_live()
        elapsed = desktop.revoke()
        probe = marker("code-after")
        outcome = ws.check_revoked(probe)
        require(elapsed <= 2, "Revoke exceeded two seconds")
        report(
            f"Revoke returned in {elapsed * 1000:.1f} ms - {probe.decode()} "
            f"({outcome}), zero target bytes"
        )

        cli.denied_retry(listener, process)
        desktop.denied(original)
        require(desktop.services("web")["web"] == web_ids, "The web handle changed")
        http.http(marker("web-after"), 1)
        code.check_accepts(1)
        web.check_accepts(1)
        report(
            "Both new opens denied - no additional accepts, HTTP 200 on original web connection 1"
        )


def exercise(exe, code, web):
    desktop = cli.Desktop(exe)
    Path("portchime.yaml").write_text(
        f"services:\n  code: {cli.address(code.address)}\n  web: {cli.address(web.address)}\n"
    )
    desktop.run("server", "host", "setup")
    with desktop.host():
        cli.pair(exe)
        desktop.services()
        key = cli.identity(exe)
    web_id = cli.catalog(key)
    report("Paired - empty list, zero stored grants, and full client key verified")

    with desktop.host():
        cli.grant(exe, "code", code.address, key)
        original = desktop.services("code")["code"]
        desktop.denied((web_id, original[1]))
        web.check_accepts(0)
        code.check_accepts(0)
        report("Only code listed - web denied with zero target accepts")

        cli.grant(exe, "web", web.address, key)
        both = desktop.services("code", "web")
        web_ids = both["web"]
        require(
            both["code"] == original and web_ids[0] == web_id,
            "Unexpected service handle",
        )
        revoke_live(desktop, code, web, original, web_ids)

    with desktop.host():
        require(
            desktop.services("web")["web"] == web_ids, "Restart changed the web handle"
        )
        desktop.denied(original)
        code.check_accepts(1)
        with desktop.forward(web_ids) as (listener, _), web.connect(listener) as http:
            http.http(marker("web-restart"), 2)
            report("Restart - old code denied, only web listed and serving HTTP 200")

            cli.grant(exe, "code", code.address, key)
            current = desktop.services("code", "web")
            fresh = current["code"]
            require(current["web"] == web_ids, "Regrant changed web")
            require(
                fresh[0] == original[0] and fresh[1] != original[1],
                "Expected a fresh code grant",
            )
            desktop.denied(original)
            code.check_accepts(1)
            with desktop.forward(fresh) as (listener, _), code.connect(listener) as ws:
                ws.upgrade()
                ws.echo(marker("code-fresh"))
                http.http(marker("web-fresh"), 2)
            report("Regrant - old handle denied, fresh handle echoed a masked frame")

    for name, target in (("code", code), ("web", web)):
        target.check_accepts(2)
        receipts = ", ".join(
            f"#{number} {data.decode()}" for number, data in target.receipts
        )
        report(f"{name} - {target.accepts} accepts, received {receipts}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="trusted desktop build")
    exe = parser.parse_args().executable.resolve()
    require(
        exe.is_file() and os.access(exe, os.X_OK), "Supply an executable desktop build"
    )
    with cli.profiles(), closing(Target()) as code, closing(Target()) as web:
        exercise(exe, code, web)
    report("Desktop acceptance passed")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except KeyboardInterrupt:
        sys.exit("Desktop acceptance interrupted")
    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
        sqlite3.Error,
        termios.error,
    ) as error:
        # Process exceptions can include private arguments, paths, and addresses.
        raise SystemExit(
            f"Desktop acceptance failed ({type(error).__name__})"
        ) from None
