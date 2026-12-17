# Stalled Upload Slot Recovery Verification

The Portchime stalled-upload checks verify that a TCP peer which resets while its upload is blocked behind QUIC flow control frees its forwarding slot without waiting for the paused reader at the other end, while preserving healthy stalled transfers, sibling replies, and live desktop revocation.

**Stalled-upload slot recovery and cancellation passed on macOS and Ubuntu in both directions, including live desktop revocation after a Linux `EPIPE` event.** Three separate items remain open and are recorded explicitly below - ordinary-close short resets behind an 80-second paused reader, default-keepalive external reader timeouts on macOS, and loopback throughput below the 50% threshold. Retained stop notifications in noq 1.7.0 are addressed in the separate follow-up change recorded in [registrations.md](registrations.md). See the [build inputs](stalled-inputs.sha256) and the preceding [half-close record](halfclose.md).

## Cause and Change

When a remote reader stops reading, QUIC flow control fills and the [forwarding worker](../../crates/portchime/src/forward/mod.rs) blocks inside `send.write_all`. Because no TCP read is pending while that write is blocked, a local TCP reset had no consumer. The stream, both TCP sockets, and the forwarding slot remained occupied until the paused reader resumed or the session closed.

While a QUIC write is blocked, the worker now watches the local TCP socket for `Interest::ERROR` and reads the pending socket error with `take_error`. Watching error interest alone adds no timer, sends no probe bytes, and leaves a healthy stalled stream untouched because an open peer raises no socket error.

- **Non-`EPIPE` error or macOS error** - The worker aborts the upload immediately, resets the stream, and releases the slot. Any error other than Linux `EPIPE` can follow a partial payload that would end in a clean EOF if the socket were read further.
- **Linux `EPIPE` in `CLOSE_WAIT`** - Linux reports `EPIPE` once it holds the peer's FIN and this leg has not sent its own FIN, while retaining the unread payload and FIN in the receive queue. The worker records that the local error was consumed and lets the blocked QUIC write continue under the remote reader's pace so a completed upload is not withdrawn while the stream remains live and cancellable by revocation. Note that this exception applies only on Linux and only to `BrokenPipe`. It does not apply on macOS or in Linux `LAST_ACK`.

The following alternatives were rejected:

- **Aborting unconditionally on Linux `EPIPE`** would withdraw a completed upload behind a paused reader whenever the closing peer's kernel reported `EPIPE` in `CLOSE_WAIT`.
- **Adding a fixed write deadline** would abort healthy transfers behind a legitimately slow reader.
- **Polling the local socket on a timer** adds per-stream wakeups when both kernels already deliver socket errors as events.

## Stalled Slot Recovery and Cancellation

The [stalled upload check](stalled.py) fills all 32 slots on one session with paused readers until every upload blocks behind flow control. In the reset phases, all 32 senders reset while every reader remains paused, and the check verifies that all 32 replacement controls are held simultaneously before any paused reader drains, that all 32 paused readers then observe a reset with no clean EOF, and that 32 fresh controls succeed. In the cancellation phases, the session closes while all 32 uploads are blocked and the check verifies resets on all 64 sockets and 32 fresh controls on a new session.

On the unmodified base (`1d79a48`), `stalled.py` exited 3 on both macOS and Ubuntu with `only 0 of 32 slots returned in 15 s` in both directions and the terminal reason `slots stayed occupied while paused readers held reset uploads`. On the candidate (`d34f391c`), all three quiet rounds exited 0 on both systems. Times below are seconds (application sender / target sender).

| Round | macOS First Slot | macOS All 32 Held | macOS Cancel Stop | Ubuntu First Slot | Ubuntu All 32 Held | Ubuntu Cancel Stop |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.009 / 0.009 | 0.021 / 0.022 | 0.001 / 0.007 | 0.003 / 0.002 | 0.028 / 0.025 | 0.004 / 0.005 |
| 2 | 0.008 / 0.009 | 0.021 / 0.021 | 0.001 / 0.008 | 0.003 / 0.004 | 0.024 / 0.031 | 0.008 / 0.011 |
| 3 | 0.009 / 0.009 | 0.022 / 0.022 | 0.001 / 0.009 | 0.003 / 0.006 | 0.032 / 0.048 | 0.005 / 0.006 |

## Desktop Revocation and Socket Cleanup

The release desktop probe (`host::load_tests::revoke_under_load`) ran in the quiet window on both systems. Both platforms completed 100 clean cycles with three IP sockets before and three IP sockets after, followed by 120 owner revocations across four rows of 30 revocations each. Times are median / slowest in milliseconds.

| Row (30 Revokes Each) | macOS Median / Slowest (ms) | Ubuntu Median / Slowest (ms) |
| --- | ---: | ---: |
| 1 active, stalled None | 16.238 / 22.953 | 3.641 / 5.154 |
| 32 active, stalled None | 17.239 / 21.514 | 3.541 / 4.661 |
| 32 active, stalled Uploads | 27.329 / 31.322 | 15.707 / 24.068 |
| 32 active, stalled Downloads | 21.860 / 33.424 | 11.139 / 14.413 |

On Ubuntu, the dedicated live desktop test `host::load_tests::revocation_interrupts_a_blocked_download_after_linux_epipe` passed both in the desktop suite and in a standalone release invocation. The test verifies a blocked QUIC write, a stable unread tail with FIN in `/proc/net/tcp` `CLOSE_WAIT`, positive consumption of `EPIPE` on that leg, continued liveness and advertised grant status immediately before `desktop::revoke`, acknowledgment within the two-second bound, cancellation and closure of the watched leg, client stream reset, and grant withdrawal. Note that the standalone test completed in 0.32 seconds total. The test asserts the two-second acknowledgment bound without printing the exact revoke latency.

The cross-platform test `host::load_tests::revocation_interrupts_a_stalled_download` passed on both macOS and Ubuntu.

## Kernel Observations and Precondition Repeatability

The [kernel probe](kernel.py) ran with `--hold 75` on Ubuntu (Linux 6.8.0-147-generic) with positive assertions on each kernel event:

- **Overfill reset in `ESTABLISHED`** - Pending error `ECONNRESET`, then 127,168 of 2,706,944 bytes followed by clean EOF, confirming why non-`EPIPE` errors must abort rather than read to EOF.
- **Unread payload, FIN, and reset in `CLOSE_WAIT`** - Pending error `EPIPE`, then all 32,768 bytes and clean EOF.
- **Unread payload, FIN, and ordinary close in `CLOSE_WAIT`** - Pending error `EPIPE` at 65.279 seconds, then all 32,768 bytes and clean EOF.
- **Unread payload, FIN, own overfill, own FIN, and close in `LAST_ACK`** - Pending error `ECONNRESET`, then all 32,768 bytes and clean EOF.

The integration test `a_finished_payload_outlives_a_reset_behind_a_paused_reader` was updated to wait directly for stream-window saturation with a non-repeating payload and a bounded 50 ms settle under the 12-second watchdog. It passed 20 of 20 consecutive isolated release runs on macOS and 20 of 20 consecutive isolated release runs on Ubuntu. Note that these repeats verify the revised precondition and cannot establish why the earlier fixed-sleep Mac fixture failed intermittently.

## Ordinary Close Behind a Paused Reader (Open)

**This delivery issue remains open and is tracked separately from the 32-slot recovery result above.** The [paused-reader probe](pause.py) pauses the reader for 80 seconds across twelve payload sizes from 256 KiB to 12,288 KiB on direct TCP and both forwarded directions (the largest short send observed in the matched runs was 6,144 KiB).

- **Ubuntu functional run** (separate from the matched comparison) - Exited 3 with 3 of 24 forwarded sends ending short in a reset (app 2,816 KiB, target 2,816 KiB, and target 3,072 KiB, totaling 8,531,149 missing bytes). All 12 direct controls completed, and all four child runners exited normally.
- **Ubuntu matched comparison** - Four serial runs (`base`, `candidate`, `candidate`, `base`) all exited 3 with 48 of 48 direct controls complete, zero timeouts or corrupt clean EOFs, and all 16 child runners exiting normally. Base (`1d79a48`) recorded 7 of 48 short forwarded sends (24,935,920 missing bytes). Candidate (`d34f391c`) recorded 6 of 48 short forwarded sends (24,142,750 missing bytes). All 13 short senders closed before the reader resumed and sampled `CLOSE_WAIT` (twelve with 0 bytes queued and one base app 6,144 KiB row with 802,952 bytes queued at the 30-second sample). Note that two samples per build cannot establish a change in frequency.
- **macOS ordinary-close limits** - macOS discards an ordinarily closed socket after `fin_timeout` (about 60 seconds) with `ECONNRESET` and does not preserve the unread tail behind `EPIPE`. Earlier paired macOS queue observations recorded two target responses completing only on base (2,944 and 3,584 KiB) and seven completing only on candidate, without comparable queue depths. In the 13 pairs where both builds sampled positive queues, both builds ended short in all 13, the earlier candidate delivered fewer bytes in each (median 409,035 against 2,031,616 on base), and only two queue depths matched. These earlier observations do not establish an R3 regression.

Independent pause-log auditing (`pause-audit.py` in the Ubuntu verification handoff) verified all 5 Ubuntu pause logs (180 rows across 1 functional and 4 matched runs, plus 20 normal child exits) for exact row grammar, expected byte counts, sender timing, observed terminal events, labels, totals, and exit status, and rejected ten synthetic contradictory controls (including contradictory sender timing, malformed timestamps, and duplicate total labels).

## Throughput, Paused Readers, and Separate Open Items

Six alternating-order release benchmarks ran in each system's quiet window (`base` vs `candidate`). Every benchmark verified all bytes equal, shut down normally (`Stopped - listener closed.`), and exited 1 solely with `median throughput below 50% of direct TCP`. Loopback throughput below 50% is tracked separately and does not block acceptance of this forwarding change. Rates are median useful MiB/s (Download / Upload) and share of direct TCP.

| Platform and Round | First Build | Base Download / Upload | Candidate Download / Upload |
| --- | --- | ---: | ---: |
| macOS Round 1 | Base | 170.42 (2.6%) / 174.19 (2.6%) | 175.61 (2.6%) / 171.68 (2.5%) |
| macOS Round 2 | Candidate | 189.43 (2.9%) / 174.17 (2.6%) | 186.50 (2.9%) / 177.81 (2.6%) |
| macOS Round 3 | Base | 175.65 (2.7%) / 171.93 (2.6%) | 182.42 (2.8%) / 172.84 (2.6%) |
| Ubuntu Round 1 | Base | 751.75 (21.7%) / 785.23 (23.8%) | 782.64 (22.4%) / 776.88 (23.6%) |
| Ubuntu Round 2 | Candidate | 664.82 (19.1%) / 630.68 (20.2%) | 804.31 (22.3%) / 765.29 (22.7%) |
| Ubuntu Round 3 | Base | 801.20 (22.5%) / 679.33 (20.5%) | 714.48 (20.0%) / 656.74 (20.5%) |

- **External reader keepalive on macOS** - On Ubuntu, `reader.py` exited 0. On macOS, `reader.py` passed the 45-second idle check, both 16-second paused 8 MiB transfers, and all 60 forwarded reads with external keepalive enabled, and exited 1 on 7 upload and 10 download timeouts without external keepalive (matching the historical macOS limitation documented in [halfclose.md](halfclose.md#paused-readers-and-throughput)).
- **Retained stop notifications** - Addressed in the separate follow-up change recorded in [registrations.md](registrations.md) (provisional per-connection limits, verified on Ubuntu, with one unexplained macOS test failure).
- **Repeated suites** - Python harness tests (11 of 11), desktop Clippy with warnings denied, `network` tests (64 passed, 1 ignored on both systems), `desktop` tests (149 passed, 5 ignored on macOS and 147 passed, 5 ignored on Ubuntu), `capacity.py`, and `crash.py` passed on both platforms. On Ubuntu, `halfclose.py` passed with both its default intervals (15 s / 90 s) and `--wait 75 --long 0`. On macOS, `halfclose.py` ran with `--wait 3 --long 0` (covering reset recovery, ordinary-close late-byte recovery, and the 3-second healthy check while skipping the 90-second mixed ordinary-close phase).
- **Scope limits** - All runs used synthetic loopback targets on a single Apple M2 Pro (macOS 27.0.1 ARM64) and an offline Ubuntu 24.04.5 ARM64 QEMU guest on that Mac. Hosted CI and two-physical-computer verification remain open.

## Verification Inputs and Reproduction

The verified code tree is `d34f391c04e4d8af2c063d4f3d70030a4f902491` on base commit `1d79a48ab1ec4ee2c52c9cb010d7085baf8fad22` (tree `5119cc118a8912b0f0321a93fa180878820984d1`), with Rust and Cargo 1.100.1 and an unchanged `Cargo.lock` (`9a4ed97a24e2ad1fadbdbc9aa833f90077117d3165d45d7073d04e13c1a2daa9`). No manifest, lockfile, or dependency changed.

| Artifact | SHA-256 |
| --- | --- |
| macOS base release runner (`1d79a48`) | `fc77b0dcddb5c4f536c1a53210131d2c0c9b27143aa597fe2e0b9273c3cab1d8` |
| macOS candidate release runner (`d34f391c`) | `efb8d7e0e7d5820426cb9d1d72d1ee65d32e11a37d17e4c87f8b4b63c5c0415e` |
| Ubuntu base release runner (`1d79a48`) | `af55cb0df1e3db9f2d3f06d4f5e30b1e46d57143ef9cd70b8d0322c01771c573` |
| Ubuntu candidate release runner (`d34f391c`) | `920feedf5781a2bd5a93819d8021ff0a077ff47dbe8bd5e472f98704914f64f8` |

1. Verify the code and lab inputs against [stalled-inputs.sha256](stalled-inputs.sha256) and use a dedicated `CARGO_TARGET_DIR` so binaries from different revisions cannot mix.

   ```sh
   shasum -a 256 -c lab/forward/stalled-inputs.sha256
   export CARGO_TARGET_DIR="$(mktemp -d)"
   cargo build --release --frozen -p portchime-forward-lab --features probe
   export PORTCHIME_LAB="$CARGO_TARGET_DIR/release/portchime-forward-lab"
   ```

2. Run the functional, desktop, and stalled-upload checks. On Linux, also run the dedicated post-`EPIPE` desktop revocation test, `kernel.py --hold 75`, and `halfclose.py --wait 75 --long 0`. On macOS, the R3 functional run used `halfclose.py --wait 3 --long 0` (omit those flags to include the 90-second mixed ordinary-close phase). Audit every `pause.py` log independently with the Ubuntu handoff's `pause-audit.py` (which checks row grammar, byte counts, sender timing, malformed timestamps, duplicate totals, terminal events, labels, totals, and exit status rather than relying on `check.sh` alone).

   ```sh
   python3 -B -m unittest discover -s lab/forward -v
   cargo clippy --frozen --all-targets -p portchime --features desktop -- -D warnings
   cargo test --release --frozen -p portchime --features desktop -- --nocapture
   python3 -B lab/forward/stalled.py
   python3 -B lab/forward/capacity.py
   python3 -B lab/forward/crash.py
   python3 -B lab/forward/halfclose.py
   python3 -B lab/forward/pause.py
   ```

3. On an idle machine, run three rounds of `stalled.py`, three alternating-order `run.py --benchmark` pairs against the frozen base runner, and `revoke_under_load`.

   ```sh
   cargo test --release --frozen -p portchime --features desktop --lib \
     host::load_tests::revoke_under_load -- --ignored --exact --nocapture --test-threads=1
   ```
