"""Count the stop notifications the transport keeps for streams that ended in a reset.

noq removes a stream's stop notification only when the peer stops the stream
or acknowledges a clean finish. This check builds the forwarding tests in a
scratch copy against an instrumented copy of the pinned noq source, so the
checkout and the Cargo registry stay untouched.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# One session can have this many streams open at once (`SESSION_CREDIT`).
LIMIT = 40
TESTS = (
    "abandoned_dials_reset_and_release_all_slots",
    "reset_after_half_close_frees_every_slot_while_the_other_peer_stays_silent",
    "repeated_local_resets_leave_the_session_usable",
    "client_resets_without_a_stop_reset_every_target",
)
REGISTER = """            conn.stopped
                .entry(self.stream)"""
REPORT = """            eprintln!(
                "registration closed {} entries {}",
                conn.inner.send_stream(self.stream).stopped().is_err(),
                conn.stopped.len()
            );
"""
LINE = re.compile(r"^registration closed (true|false) entries (\d+)$", re.MULTILINE)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def cargo(*arguments, cwd, **options):
    return subprocess.run(["cargo", *arguments], cwd=cwd, text=True, **options)


def noq_source():
    metadata = cargo(
        "metadata",
        "--format-version=1",
        "--frozen",
        "--features=network",
        cwd=ROOT / "crates/portchime",
        capture_output=True,
        check=True,
    )
    packages = json.loads(metadata.stdout)["packages"]
    found = [package for package in packages if package["name"] == "noq"]
    require(len(found) == 1, "expected one pinned noq package")
    return Path(found[0]["manifest_path"]).parent


def prepare(work):
    """Copy the checkout and noq, then report every registration as it is made."""
    ignore = shutil.ignore_patterns("target", ".git")
    shutil.copytree(ROOT, work / "src", ignore=ignore)
    shutil.copytree(noq_source(), work / "noq")
    sender = work / "noq/src/send_stream.rs"
    text = sender.read_text()
    require(text.count(REGISTER) == 1, "the pinned noq source has changed")
    sender.write_text(text.replace(REGISTER, REPORT + REGISTER))
    with open(work / "src/Cargo.toml", "a") as manifest:
        manifest.write('\n[patch.crates-io]\nnoq = { path = "../noq" }\n')


def measure(work, test):
    # The patch changes the scratch lockfile, so this build cannot be frozen.
    run = cargo(
        "test",
        "--offline",
        "--features=network",
        "--test=forward",
        test,
        "--",
        "--exact",
        "--nocapture",
        cwd=work / "src",
        env={**os.environ, "CARGO_TARGET_DIR": str(work / "target")},
        capture_output=True,
    )
    require(run.returncode == 0, f"{test} failed against the instrumented transport")
    seen = LINE.findall(run.stdout + run.stderr)
    require(seen, f"{test} made no registration")
    late = sum(closed == "true" for closed, _ in seen)
    most = max(int(entries) for _, entries in seen)
    print(
        f"{test} - {len(seen)} registrations, {late} on a closed stream, "
        f"at most {most} kept at once.",
        flush=True,
    )
    return late == 0 and most <= LIMIT


def main():
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        prepare(work)
        bounded = [measure(work, test) for test in TESTS]
    require(all(bounded), "the transport kept stop notifications for ended streams")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Registration check failed ({type(error).__name__})")
