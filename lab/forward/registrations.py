"""Verify the bound on the stop notifications that noq keeps per connection.

noq 1.7.0 removes a stream's `conn.stopped` entry only when the peer stops the
stream or acknowledges a clean finish. This check builds the forwarding tests
in a scratch copy against an instrumented copy of the pinned noq source, so the
checkout and the Cargo registry stay untouched. Each connection is measured on
its own, on the client and on the host, against the limits that its own budget
was created with.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
# Provisional production cap (`forward::STOP_BUDGET`).
CAP = 1024


class Case(NamedTuple):
    features: str
    target: str
    test: str
    client: tuple  # Caps of the client connections that register.
    host: tuple  # Caps of the host connections that register.
    retires: tuple = ()  # Endpoints that must reach their own threshold.
    after_stop: bool = False  # Must register at least one stopped stream.


def service(test, client, host, *retires, **options):
    return Case("network", "--test=forward", test, client, host, retires, **options)


def unit(test, client, host, *retires, **options):
    return Case("network", "--lib", f"forward::tests::{test}", client, host, retires, **options)


def desktop(test, client, host, *retires):
    return Case("desktop", "--lib", f"host::load_tests::{test}", client, host, retires)


CASES = (
    service("abandoned_dials_reset_and_release_all_slots", (), (CAP,)),
    service(
        "reset_after_half_close_frees_every_slot_while_the_other_peer_stays_silent",
        (CAP,),
        (CAP,),
    ),
    service("repeated_local_resets_leave_the_session_usable", (CAP,), (CAP,)),
    service("client_resets_without_a_stop_reset_every_target", (), (CAP,)),
    service(
        "ten_thousand_local_resets_in_either_direction_retire_at_the_stop_budget",
        (CAP,),
        (CAP,),
        "client",
        "host",
    ),
    service("client_without_stop_retires_host_session_at_the_stop_budget", (), (CAP,), "host"),
    unit("clean_transfers_refund_permits_and_exceed_small_stop_budget", (6,), (6,)),
    unit(
        "preregistration_stops_consume_budget_and_retire_at_limit",
        (),
        (6,),
        "host",
        after_stop=True,
    ),
    unit("zero_leak_saturation_at_small_limit_returns_busy_without_retiring", (4,), (4,)),
    unit("one_returned_entry_admits_one_of_two_opens_without_retiring", (CAP,), (4,), "host"),
    unit(
        "retiring_boundary_preserves_sibling_races_one_slot_and_recovers_on_new_session",
        (CAP,),
        (6,),
        "host",
    ),
    unit("concurrent_final_charges_retire_once_within_the_cap", (CAP,), (9,), "host"),
    unit("half_closed_transfer_drains_after_its_own_entry_returned", (CAP,), (2,), "host"),
    unit("partial_request_from_before_retirement_cannot_delay_the_drain", (CAP,), (5,), "host"),
    unit("client_entry_stays_reserved_until_a_finished_upload_is_acknowledged", (1,), (CAP,)),
    unit(
        "host_entry_stays_reserved_and_delays_the_close_until_acknowledged",
        (CAP,),
        (2,),
        "host",
    ),
    unit("retired_host_answers_until_the_last_finish_is_acknowledged", (CAP,), (3,), "host"),
    unit("host_margin_covers_every_slot_and_drains_the_other_transfers", (CAP,), (41,), "host"),
    unit(
        "client_burst_is_busy_until_acknowledgements_return_without_retiring",
        (41,),
        (CAP,),
    ),
    unit("acknowledgements_progress_after_the_first_callers_runtime_stops", (2,), ()),
    unit("dropped_transport_releases_connections_with_unacknowledged_finishes", (3,), ()),
    unit("moved_handshake_is_tracked_on_the_runtime_that_drives_it", (2,), ()),
    unit("transport_shutdown_beside_surviving_handles_is_not_a_retirement", (4,), ()),
    unit("ordinary_close_beside_held_entries_is_not_a_retirement", (3,), (3,)),
    unit("non_session_errors_are_not_mislabeled_as_exhaustion", (5,), (5,), "host"),
    unit("new_requests_cannot_keep_a_drained_retiring_connection_alive", (7,), (7,), "host"),
    unit("cancelled_and_reentered_serve_shares_connection_stop_budget", (), (6,), "host"),
    unit(
        "concurrent_serve_on_same_connection_is_rejected_without_truncating_siblings",
        (CAP,),
        (4,),
    ),
    unit("reentered_serve_wakes_and_closes_when_cancelled_worker_consumes_final_permit", (), (3,)),
    unit("budget_close_aborts_unfinished_upload_after_completed_download", (CAP,), ()),
    unit(
        "service_retired_connection_reports_session_limit_at_full_stream_capacity",
        (CAP,),
        (3, 5, 32),
        "host",
    ),
    desktop(
        "retiring_session_preserves_healthy_sibling_live_revoke_and_fifth_control",
        (5,),
        (5,),
        "host",
    ),
    desktop("pending_dial_stop_refunds_and_local_revoke_consumes_stop_budget", (), (4,), "host"),
    desktop(
        "client_forward_run_drains_healthy_sibling_frees_fixed_port_and_keeps_second_service",
        (4, CAP),
        (4,),
        "host",
    ),
    desktop(
        "retiring_preserves_final_transfer_behind_paused_tcp_reader_in_both_directions",
        (2, CAP),
        (4,),
        "client",
        "host",
    ),
    desktop(
        "retired_session_reports_session_limit_at_full_peer_capacity_while_preserving_denied_busy_control_and_list",
        (CAP,),
        (40,),
        "host",
    ),
    desktop(
        "client_run_reports_busy_until_an_entry_returns_then_restarts_once",
        (CAP,),
        (4,),
        "host",
    ),
    desktop(
        "four_draining_sessions_keep_control_access_and_return_one_session_slot",
        (CAP,),
        (6,),
        "host",
    ),
    desktop(
        "retired_host_still_lists_and_refuses_until_the_last_acknowledgement",
        (CAP,),
        (3,),
        "host",
    ),
    desktop(
        "client_reports_retirement_while_only_an_acknowledgement_remains",
        (3,),
        (CAP,),
        "client",
    ),
    desktop(
        "client_reports_an_ordinary_close_at_the_threshold_as_an_interruption",
        (4,),
        (CAP,),
    ),
    desktop(
        "production_threshold_retires_host_and_client_beside_a_two_way_transfer",
        (CAP,),
        (CAP,),
        "client",
        "host",
    ),
)

REGISTER = """            conn.stopped
                .entry(self.stream)
                .or_default()
                .clone()
                .notified_owned()"""
INSTRUMENTED = """            let state = match conn.inner.send_stream(self.stream).stopped() {
                Ok(None) => "open",
                Ok(Some(_)) => "stopped",
                Err(_) => "closed",
            };
            let side = if conn.inner.side().is_client() { "client" } else { "host" };
            let notified = conn.stopped
                .entry(self.stream)
                .or_default()
                .clone()
                .notified_owned();
            eprintln!(
                "registration {} {} {} {} {}",
                self.conn.stable_id(),
                side,
                self.stream.index(),
                state,
                conn.stopped.len()
            );
            notified"""
BUDGET = "        Arc::new(RegistrationBudget::new(connection, runtime, limits))\n"
ANNOUNCED = '        eprintln!("budget {id} {} {}", limits.cap, limits.retire_at);\n' + BUDGET
LINE = re.compile(
    r"^(?:budget (\d+) (\d+) (\d+)|registration (\d+) (client|host) (\d+) (open|stopped|closed) (\d+))$",
    re.MULTILINE,
)
PANIC_RE = re.compile(r"panicked at|fatal runtime error|SIGSEGV|SIGABRT|RUST_BACKTRACE")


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
    """Copy the checkout and noq, then report every budget and registration."""
    ignore = shutil.ignore_patterns("target", ".git")
    shutil.copytree(ROOT, work / "src", ignore=ignore)
    shutil.copytree(noq_source(), work / "noq")
    sender = work / "noq/src/send_stream.rs"
    text = sender.read_text()
    require(text.count(REGISTER) == 1, "the pinned noq source has changed")
    sender.write_text(text.replace(REGISTER, INSTRUMENTED))
    forward = work / "src/crates/portchime/src/forward/mod.rs"
    text = forward.read_text()
    require(text.count(BUDGET) == 1, "the registration budget source has changed")
    forward.write_text(text.replace(BUDGET, ANNOUNCED))
    with open(work / "src/Cargo.toml", "a") as manifest:
        manifest.write('\n[patch.crates-io]\nnoq = { path = "../noq" }\n')


def observe(case, output):
    """Return the peak for each endpoint and cap, and the stream states seen."""
    limits = {}
    registered = set()
    peaks = defaultdict(int)
    states = defaultdict(int)
    reached = set()
    for match in LINE.finditer(output):
        budget, cap, retire_at, connection, side, stream, state, entries = match.groups()
        if budget:
            # An address is reused only after its connection has closed, and
            # the next connection announces its own limits first.
            limits[budget] = (int(cap), int(retire_at))
            registered = {key for key in registered if key[0] != budget}
            continue
        require(connection in limits, f"{case.test} registered outside a budget")
        require(
            (connection, stream) not in registered,
            f"{case.test} registered one {side} stream twice",
        )
        registered.add((connection, stream))
        cap, retire_at = limits[connection]
        entries = int(entries)
        require(
            entries <= cap,
            f"{case.test} kept {entries} {side} entries on a connection capped at {cap}",
        )
        states[state] += 1
        peaks[side, cap] = max(peaks[side, cap], entries)
        if entries >= retire_at:
            reached.add(side)
    require(states, f"{case.test} made no registration")
    expected = {("client", cap) for cap in case.client} | {("host", cap) for cap in case.host}
    require(set(peaks) == expected, f"{case.test} used limits {sorted(peaks)}")
    require(states["closed"] == 0, f"{case.test} registered on a closed stream")
    require(
        not case.after_stop or states["stopped"] > 0,
        f"{case.test} never registered after a stop",
    )
    missed = set(case.retires) - reached
    require(not missed, f"{case.test} never reached the threshold on {sorted(missed)}")
    return peaks, states


def measure(work, case):
    # The patch changes the scratch lockfile, so this build cannot be frozen.
    env = {
        **os.environ,
        "CARGO_TARGET_DIR": str(work / "target"),
        "PORTCHIME_KEYCHAIN": "/dev/null",
    }
    run = cargo(
        "test",
        "--offline",
        "-p",
        "portchime",
        f"--features={case.features}",
        case.target,
        case.test,
        "--",
        "--exact",
        "--nocapture",
        # One thread would print the test name and its result on separate lines.
        "--test-threads=2",
        cwd=work / "src",
        env=env,
        capture_output=True,
    )
    output = run.stdout + run.stderr
    if run.returncode != 0 or PANIC_RE.search(output):
        sys.stderr.write(output)
        require(False, f"{case.test} failed against the instrumented transport")
    passed = re.findall(r"^test (\S+) \.\.\. ok$", output, re.M)
    require(passed == [case.test], f"{case.test} expected one passing test, got {passed}")
    summaries = re.findall(
        r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
        output,
        re.M,
    )
    require(
        summaries == [("ok", "1", "0", "0")],
        f"{case.test} expected a single 1-pass summary, got {summaries}",
    )
    peaks, states = observe(case, output)
    listed = ", ".join(f"{side} {most}/{cap}" for (side, cap), most in sorted(peaks.items()))
    print(
        f"{case.test} - {sum(states.values())} registrations, {states['stopped']} after a stop, "
        f"{states['closed']} on a closed stream, most kept {listed}.",
        flush=True,
    )


def main():
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        prepare(work)
        for case in CASES:
            measure(work, case)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Registration check failed ({type(error).__name__})")
