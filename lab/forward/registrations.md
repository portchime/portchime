# Retained Stop Notification Bound Verification

The Portchime registration checks verify that the stop notifications which noq 1.7.0 keeps for each QUIC connection stay within a fixed cap, and that a connection which approaches the cap refuses new work while its existing transfers finish.

**All 42 instrumented cases passed on macOS and Ubuntu on 16 December 2026, and Ubuntu passed every step of its first full run. The full macOS run failed one desktop test while the test set up a local listener, and the cause is unknown.** A separate repeat of that suite passed. See [Full Runs](#full-runs) for both results, the [supplemental probe](#supplemental-probe) for two further cases, and [What These Results Do Not Cover](#what-these-results-do-not-cover) for the limits. The two numeric limits are provisional - each connection retires at 984 permanent charges and never holds more than 1,024 entries. Ordinary-close short resets behind an 80-second paused reader, external reader timeouts on macOS, and loopback throughput below 50% remain open and separate. See the [build inputs](registrations-inputs.sha256) and the preceding [stalled-upload record](stalled.md).

## Cause

`SendStream::stopped()` adds an entry to `conn.stopped` as soon as it is called. noq removes that entry only when the peer stops the stream, when the peer acknowledges a clean finish, or when the connection closes. A stream that ends in a local reset produces neither event, and neither does a registration made after the peer has already stopped the stream. Those entries stay until the connection closes, so an application that resets its sockets (or a peer that does so deliberately) grew the map without limit.

The [forwarding worker](../../crates/portchime/src/forward/mod.rs) needs the notification because a stop on an idle sender has no other signal, and noq offers no way to cancel it. As such, Portchime bounds the entries and replaces the connection instead.

## Change

Each endpoint keeps one registration budget per QUIC connection. The [transport](../../crates/portchime/src/transport/mod.rs) registers a connection when its handshake completes and owns that registration until the connection closes, so the budget lasts exactly as long as the entries it counts. It outlives a cancelled `serve` call, and it is released with the connection when an endpoint or its runtime is dropped without being closed.

1. **One entry per stream, reserved first.** A stream reserves its entry before it registers, and holds that single registration from the dial through the copy. The client reserves before it opens the stream so that a local refusal never causes a dial on the host.
2. **Returned only after a confirmed removal.** An entry returns to the budget only when the registration was pending on its first poll and noq later reports a stop or an acknowledged finish. Every other ending charges the entry permanently, including a reset, a revocation, a dial that is cancelled locally, and a stop that arrived before registration. The one exception is an endpoint whose runtime shuts down. It withholds the entry without a charge, because the connection is about to close. Note that a charge is conservative. It also counts the rare entry that noq had already removed when Portchime last looked, so the count can only overstate what noq keeps. The close of a connection removes every entry, so transfers that a close interrupts are not charged and do not retire the connection. Note that if the peer closes the connection at the same moment as a retired endpoint does, noq keeps only the local reason.
3. **Held through the acknowledgement.** When a worker finishes cleanly, its forwarding slot and sockets are released at once, but its entry stays reserved until the peer acknowledges the finish. The wait runs on the endpoint's runtime, which also drives the connection, because the one that started a transfer can stop before the acknowledgement arrives.
4. **Retirement on permanent charges alone.** A connection retires at its 984th charge, without waiting for another open and regardless of how many slots are in use. An entry that a live transfer or a pending acknowledgement can still return never causes retirement. If such entries use up the rest of the cap below the threshold, a new open is refused as `Busy`, and the same connection accepts work again once one returns.
5. **Drain.** A retired connection refuses new opens before it dials a target or registers anything. It still answers `List`, refuses unauthorized opens as `Denied`, and honors revocation and cancellation until the close. The host closes the connection once the last admitted transfer has ended and every finish has been acknowledged. A request that is still being read is not an admitted transfer, so a stalled or repeated request cannot hold the connection open.
6. **Explicit restart.** The refusal uses QUIC application error code 2, which leaves the v1 request and status framing unchanged. A v1 client reports an interruption. An updated client releases its local port, tells the operator once and at the same moment to start a new session, and lets its existing transfers finish. It never reconnects or replays bytes.

On the desktop path, the policy owner applies the refusals in a fixed order under one lock - `Denied`, `Busy` on a control-only session, retirement or entry exhaustion, and then `Busy` when no forwarding slot is free. The single-service path takes a slot before it reads a request so that a stalled partial request still counts against capacity, and it reads the request even when no slot is free so that `Busy` cannot hide a denial or a retirement.

The following alternatives were rejected:

- **Polling the sender instead of registering** missed a stop for the four seconds observed behind a full connection window and delayed an idle stop from 236 microseconds to 700 ms.
- **Closing the connection at the limit** would reset healthy transfers because of unrelated failures.
- **Retiring when no entry is free** would end a connection that can recover as soon as a healthy transfer finishes.
- **Retiring only when all 1,024 entries are charged** would let one long transfer (a WebSocket, for example) hold the last entry. Every other open would then be refused as `Busy` for as long as that transfer lives, with no instruction to start a new session.

## Limits

| Scope | Sessions | Most Entries |
| --- | ---: | ---: |
| Connection, at each endpoint | 1 | 1,024 |
| Peer on a desktop host | 4 | 4,096 |
| Desktop host | 64 | 65,536 |

Control-only sessions register nothing and are not included. Memory per entry was not measured, so only counts are reported.

The cap covers permanent charges, live transfers, opens that have reserved an entry, and unacknowledged finishes together, including after retirement. It holds for any threshold. 1,024 is a starting point that allows 30 full waves of 32 resets before an operator must start a new session.

The margin of 40 entries between the threshold and the cap equals `SESSION_CREDIT`, the number of streams that a host lets one session have open. It exists so that a connection can retire while ordinary transfers still hold entries. What it covers differs between the endpoints:

- **Host** - noq returns stream credit only after both halves of a stream are released, so an unacknowledged finish still uses one of the 40 credits after its worker exits. An unretired host therefore has an entry for every stream that the peer can open. Note that noq can return the credit shortly before Portchime returns the entry, so an open that arrives in between can still be refused as `Busy` for a moment.
- **Client** - The client reserves an entry before it waits for stream credit, and its limit of 40 counts running workers rather than unacknowledged finishes. A burst of finishes can therefore use more than 40 entries. Near the threshold, the client can then refuse opens as `Busy` while the host still has free slots. It does not retire, and it accepts work again once the acknowledgements return. No larger margin would make this a guarantee, because packet loss can raise the count further.

An unretired host connection can hold 32 transfers once its earlier streams have been released. All 32 slots are not usable at every moment, because noq can withhold up to five of the 40 credits, and an open that finds no credit waits up to five seconds before it times out. The slots are also shared across the peer's connections, so a new session can use only those that draining sessions have released.

Two consequences remain visible to an operator:

- A draining session occupies one of the peer's four forwarding sessions until its last transfer has ended, the last finish has been acknowledged, and the connection has closed. When all four are draining, a fifth session can list services but can never forward, because that is decided when it connects. To forward again, the operator must close that fifth session if it is still open, wait until one of the four has closed, and then start a new session. Note that an open fifth session still counts, so a replacement started beside it would also be limited to listing services.
- A peer that acknowledges other traffic but never a particular finish can hold that entry, and delay the close of a retired connection, for as long as it keeps the connection alive. This remains true after Portchime releases its own handle to the connection. On the host, the stream credit limits it to 40 such entries. It gains nothing that an idle session would not already give it.

## Instrumented Results

The [registration check](registrations.py) builds a scratch copy of the tests against an instrumented copy of the pinned noq source. It records the limits of each budget and the size of `conn.stopped` after each registration, then checks every connection against its own cap. It also rejects a second registration on any stream. The last column lists the limits that each test used. Each peak below is the most entries that one connection kept at once, shown against that connection's cap. The values come from the two full runs, which agreed on every peak except one. That cell shows macOS, then Ubuntu. Peaks can differ by an entry or two between runs, because they depend on how acknowledgements overlap.

| Test | Client Peak | Host Peak | Retires At |
| --- | ---: | ---: | ---: |
| `abandoned_dials_reset_and_release_all_slots` | None | 32 of 1,024 | 984 of 1,024 |
| `reset_after_half_close_frees_every_slot_while_the_other_peer_stays_silent` | 32 of 1,024 | 33 of 1,024 | 984 of 1,024 |
| `repeated_local_resets_leave_the_session_usable` | 101 of 1,024 | 101 of 1,024 | 984 of 1,024 |
| `client_resets_without_a_stop_reset_every_target` | None | 101 of 1,024 | 984 of 1,024 |
| `ten_thousand_local_resets_in_either_direction_retire_at_the_stop_budget` | 984 of 1,024 | 984 of 1,024 | 984 of 1,024 |
| `client_without_stop_retires_host_session_at_the_stop_budget` | None | 984 of 1,024 | 984 of 1,024 |
| `clean_transfers_refund_permits_and_exceed_small_stop_budget` | 1 of 6 | 2 of 6 | 2 of 6 |
| `preregistration_stops_consume_budget_and_retire_at_limit` | None | 4 of 6 | 4 of 6 |
| `zero_leak_saturation_at_small_limit_returns_busy_without_retiring` | 4 of 4 | 4 of 4 | 1 of 4 |
| `one_returned_entry_admits_one_of_two_opens_without_retiring` | 2 of 1,024 | 4 of 4 | 3 of 4, 984 of 1,024 |
| `retiring_boundary_preserves_sibling_races_one_slot_and_recovers_on_new_session` | 2 of 1,024 | 6 of 6 | 5 of 6, 984 of 1,024 |
| `concurrent_final_charges_retire_once_within_the_cap` | 1 of 1,024 | 9 of 9 | 5 of 9, 984 of 1,024 |
| `half_closed_transfer_drains_after_its_own_entry_returned` | 1 of 1,024 | 2 of 2 | 2 of 2, 984 of 1,024 |
| `partial_request_from_before_retirement_cannot_delay_the_drain` | 1 of 1,024 | 2 of 5 | 1 of 5, 984 of 1,024 |
| `client_entry_stays_reserved_until_a_finished_upload_is_acknowledged` | 1 of 1 | 1 of 1,024 | 1 of 1, 984 of 1,024 |
| `host_entry_stays_reserved_and_delays_the_close_until_acknowledged` | 1 of 1,024 | 2 of 2 | 1 of 2, 984 of 1,024 |
| `retired_host_answers_until_the_last_finish_is_acknowledged` | 1 of 1,024 | 2 of 3 | 1 of 3, 984 of 1,024 |
| `host_margin_covers_every_slot_and_drains_the_other_transfers` | 32 of 1,024 | 32 of 41 | 1 of 41, 984 of 1,024 |
| `client_burst_is_busy_until_acknowledgements_return_without_retiring` | 32 of 41 | 9 of 1,024 | 1 of 41, 984 of 1,024 |
| `acknowledgements_progress_after_the_first_callers_runtime_stops` | 1 of 2 | None | 1 of 2 |
| `dropped_transport_releases_connections_with_unacknowledged_finishes` | 2 of 3 | None | 2 of 3 |
| `moved_handshake_is_tracked_on_the_runtime_that_drives_it` | 1 of 2 | None | 1 of 2 |
| `transport_shutdown_beside_surviving_handles_is_not_a_retirement` | 1 of 4 | None | 2 of 4 |
| `ordinary_close_beside_held_entries_is_not_a_retirement` | 1 of 3 | 1 of 3 | 1 of 3 |
| `non_session_errors_are_not_mislabeled_as_exhaustion` | 1 of 5 | 4 of 5 | 3 of 5 |
| `new_requests_cannot_keep_a_drained_retiring_connection_alive` | 1 of 7 | 4 of 7 | 3 of 7 |
| `cancelled_and_reentered_serve_shares_connection_stop_budget` | None | 4 of 6 | 4 of 6 |
| `concurrent_serve_on_same_connection_is_rejected_without_truncating_siblings` | 1 of 1,024 | 1 of 4 | 2 of 4, 984 of 1,024 |
| `reentered_serve_wakes_and_closes_when_cancelled_worker_consumes_final_permit` | None | 1 of 3 | 2 of 3 |
| `budget_close_aborts_unfinished_upload_after_completed_download` | 1 of 1,024 | None | 984 of 1,024 |
| `service_retired_connection_reports_session_limit_at_full_stream_capacity` | 30 of 1,024 | 3 of 3, 4 of 5, 30 of 32 | 3 of 3, 3 of 5, 20 of 32, 984 of 1,024 |
| `retiring_session_preserves_healthy_sibling_live_revoke_and_fifth_control` | 1 of 5 | 4 of 5 | 2 of 5 |
| `pending_dial_stop_refunds_and_local_revoke_consumes_stop_budget` | None | 3 of 4 | 3 of 4 |
| `client_forward_run_drains_healthy_sibling_frees_fixed_port_and_keeps_second_service` | 1 of 4, 1 of 1,024 | 4 of 4 | 3 of 4, 984 of 1,024 |
| `retiring_preserves_final_transfer_behind_paused_tcp_reader_in_both_directions` | 2 of 2, 1 of 1,024 | 4 of 4 | 1 of 2, 3 of 4, 984 of 1,024 |
| `retired_session_reports_session_limit_at_full_peer_capacity_while_preserving_denied_busy_control_and_list` | 31 of 1,024 | 31 of 40 | 5 of 40, 984 of 1,024 |
| `client_run_reports_busy_until_an_entry_returns_then_restarts_once` | 2 of 1,024 | 4 of 4 | 3 of 4, 984 of 1,024 |
| `four_draining_sessions_keep_control_access_and_return_one_session_slot` | 1 of 1,024 | 3 of 6 | 2 of 6, 984 of 1,024 |
| `retired_host_still_lists_and_refuses_until_the_last_acknowledgement` | 1 of 1,024 | 2 of 3 | 1 of 3, 984 of 1,024 |
| `client_reports_retirement_while_only_an_acknowledgement_remains` | 1 of 3 | 2 of 1,024 | 1 of 3, 984 of 1,024 |
| `client_reports_an_ordinary_close_at_the_threshold_as_an_interruption` | 3 of 4 | 3 of 1,024 | 1 of 4, 984 of 1,024 |
| `production_threshold_retires_host_and_client_beside_a_two_way_transfer` | 985 of 1,024 | 986 / 985 of 1,024 | 984 of 1,024 |

The cases made 9,740 registrations on macOS and 9,743 on Ubuntu. Each was made on a stream that was still open, except for the four in the pre-registration case, where the peer's stop had arrived first. No registration was made on a closed stream. The ten thousand reset case drives each direction on its own connection, and 10,000 is the most attempts it allows. Both directions retired at exactly 984.

Two cases use a cap of 41 and retire at the first charge, which is the margin that production has left at 983 charges. They are separate from the cases that run 984 real charges under the production limits.

- **Host** - 32 transfers held 32 entries, and one more open was `Busy` because no slot was free. One reset then retired the connection, and the other 31 transfers carried data both ways and finished.
- **Client** - 32 unacknowledged finishes left nine entries. Of 12 further opens, nine took them and three were refused locally as `Busy`, although all 32 host slots were free when the burst began. The client did not retire, the nine completed once the acknowledgements returned, and a later open succeeded. The budget reached 41 of 41 here. The table shows 32 because an open registers only after the host accepts it.

Twenty-one defects were reintroduced one at a time in scratch copies while this change was reviewed, including the retirement rules and the faults that review found in earlier revisions. Seventeen ran on the eighth revision, two on the ninth, and two on this one, the tenth. Tests caught 19 of them, and the registration check caught a second registration on one stream. One was not caught. An incoming handshake that runs on a caller's parked runtime could in principle delay the release of an endpoint's other connections, but noq usually closes those connections itself, so the test for it also passes without the correction.

## Full Runs

Both full runs used tree `8fc925794647234a604553503c91a91c74d9253e`. Only Markdown has changed since. The same driver applied the patch to a clean export of the base commit, checked formatting and Clippy with warnings denied, and then ran the suites and lab checks in order.

| Check | macOS | Ubuntu |
| --- | --- | --- |
| Driver steps | **16 of 17** | 18 of 18 |
| Release `network` suite | 97 passed, 1 ignored | 97 passed, 1 ignored |
| Release `desktop` suite | **Failed**, described below | 191 passed, 5 ignored |
| Live revocation after a Linux `EPIPE` | Does not apply | Passed in the suite and alone |
| Registration check | 42 of 42 | 42 of 42 |
| Python harness tests | 11 of 11 | 11 of 11 |
| `stalled.py`, all 32 slots returned (app / target) | 37 / 39 ms | 42 / 38 ms |
| `halfclose.py`, 16 closed slots returned beside waiting peers | 60.2 s | 65.8 s |
| `capacity.py`, `crash.py`, and the remaining `halfclose.py` rows | Passed | Passed |

Ubuntu 24.04.5 ARM64 (Linux 6.8.0-147) ran offline in a QEMU guest on the same Mac, and passed on its first attempt without a retry. macOS was 27.0.1 ARM64. Both used Rust and Cargo 1.100.1. These were functional checks on machines that also ran other work, so the times are observations and not benchmarks.

**The macOS desktop suite failed in `retiring_preserves_final_transfer_behind_paused_tcp_reader_in_both_directions`.** The first direction had finished. While the test prepared the second, it chose a free loopback port, released it, and could not claim it again ("requested loopback port unavailable"). The library reported 135 passes and one failure, and Cargo did not start the other desktop test programs. Another socket may have taken the port in between, but the log does not show that, and the same message covers other listener errors. The following later results did not reproduce the failure and do not explain it:

- A separate repeat of the desktop suite from a clean export of the same tree passed (193 passed, 5 ignored).
- The test passed 40 of 40 runs alone, 59 of 59 beside the test that makes 984 real charges, and as one of the instrumented cases in the failed run.
- A desktop suite run on this tree combined with other accepted changes passed on its first attempt (193 passed, 5 ignored). That build was not optimized and used four test threads.

The cause was found on 24 December 2026, after another test failed with the same message. On macOS, a forward also reserves its port on the wildcard address. The reservation fails if a process of another user (e.g. a system service) has a connection from the same port on any address, even though the port is free on loopback. In full passes over the 16,384 automatic ports on one Mac, the old way of choosing a port was refused 6 to 10 times, always on the same ports within a pass. The tests now choose a port that a forward can claim, and three more passes had no refusals. Note that the original log cannot confirm this explanation for the earlier failure, although the message and the step are the same.

The evidence is identified by the SHA-256 of each manifest or log:

| Evidence | SHA-256 |
| --- | --- |
| macOS run, including the failure (`logs.sha256`) | `9e9d11d3eb31d5206e5883e5e0d49bb179164821d25bf21e4d499974fe56ead8` |
| macOS desktop repeat (`desktop.log`) | `e686ddbf88723dedb14b3613a044c5e981f523dc41adde3b74cd4618952649d3` |
| Ubuntu run (`evidence.sha256`) | `a6b474172ad6781502b41fc0c5d5ff46d9fe2ee4f3452484d83d8e97dd6d31b1` |
| macOS release runner | `fbfc308a82346c997bcb7d718c02d5812c5ccbf3a3b0645a6d035b7edd789736` |
| Ubuntu release runner | `4bfd3715d1e71b106337032907f446747e18a378cab2c3680af8e6d8ebd0299f` |

The fourth revision also passed on Ubuntu. It is a comparison only, because it returned `Busy` instead of the restart instruction when every slot was full.

## Supplemental Probe

The tests refuse an open with all 32 slots occupied, and they finish a half-closed transfer after its own entry has returned, but they check those separately. A probe combined them in two cases, one where the host retires and one where the client does. It adds test code to a scratch copy of the tested tree and is not part of the test suite.

In each case, one endpoint had finished its own half of a transfer and its entry had returned. With all 32 slots occupied, the next open was `Busy`. A separate reset then retired the connection, and another transfer took the released slot. Two further opens were told to restart, and the half-closed transfer delivered its remaining 256 KiB in full.

| Case | Cap and Threshold | macOS | Ubuntu |
| --- | --- | --- | --- |
| Host retires | 3 entries, 2 charges | Passed, 66 registrations, host peak 2 of 3 | Same |
| Client retires | 3 entries, 1 charge | Passed, 66 registrations, client peak 1 of 3 | Same |

The admitted streams account for all 66 registrations in both cases, so no refused open registered anything. Where the host retires, 32 ordinary transfers registered on both sides, and two raw streams registered on the host only (32 x 2 + 2). Where the client retires, 33 ordinary transfers registered on both sides (33 x 2). Note that the comment in `run-probe.sh` describes both cases as one registration on each side, which is not accurate for the host case. Its check for exactly 66 is correct. The tests also confirmed that no refused open dialed a target. The output was identical on both systems. The probe ran in an unoptimized build. It ran once on Ubuntu and twice on macOS, first as separate steps and then as the script below.

The script needs a clean checkout of the base commit, and the other three files beside it:

```sh
bash run-probe.sh /path/to/clean-portchime-at-1d79a48
```

| File | SHA-256 |
| --- | --- |
| `run-probe.sh` | `1d696149146fc0283bfe97be784157843472e1d8e752f19246a6b05978cac021` |
| `probe.patch` | `849478d4a69f8cc116ba072cef1bedf766eda8d5412a3493d7a1022744ee6ffe` |
| `candidate.patch` (for the tested tree) | `27ae2f2cd5d88fe6ada420570d0729068b444f279e9e3389aaf3272ee454d72a` |
| `candidate.sha256` (for the tested tree) | `0c536b05e7d40cf9bfc84a1d69e3b11878a9d4acb5e5c2c6d949273526943393` |
| macOS output (`out.sha256`) | `1eecb54d55a8d78011a1b4ed34b2d917d647cd05278c66760331c99cebc7a60e` |
| Ubuntu output (`out.sha256`) | `120dadfa63e4ee30e579618115b3e1b010c0fdd01cc81ef1c31826d5a911a772` |

## What These Results Do Not Cover

- **One combination on the desktop path.** The supplemental probe above ran through the single-service path only. The desktop tests refuse an open with all 32 slots occupied, and they drain healthy transfers, but no desktop test does so beside a half-closed transfer whose entry has already returned.
- **The macOS listener failure.** Its cause is unknown, so it can recur.
- **A pending call that a caller moves between runtimes.** Review of the source found two cases, and neither was run. `Endpoint::connect` can panic if the runtime that first polled it has been dropped, or miss its deadline if that runtime is parked. `Endpoint::bind` with a relay route can tie later handshakes to the runtime that finishes the call. The desktop host, the desktop client, and the lab runner keep these calls on one runtime, but the transport functions are public.
- **Rare orderings.** The test for an endpoint that is dropped without being closed depends on the order of iroh's tasks, and catches the fault with high probability instead of certainty. Reuse of a connection's address could not be reproduced. That protection rests on the weak handle that each registration holds.
- **Connection histories.** The registration check tests every connection against its own cap while it runs, but its output keeps only the highest peak for each endpoint and cap.
- **The final limits.** 984 and 1,024 remain provisional, and memory per entry was not measured.
- **Other environments.** Both systems used synthetic loopback targets on one Mac. Hosted CI, two physical computers, and throughput were not part of these runs.

## Reproduction

1. Verify the inputs, and use a dedicated target directory so that binaries from other revisions stay separate.

   ```sh
   shasum -a 256 -c lab/forward/registrations-inputs.sha256
   export CARGO_TARGET_DIR="$(mktemp -d)"
   cargo build --release --frozen -p portchime-forward-lab --features probe
   export PORTCHIME_LAB="$CARGO_TARGET_DIR/release/portchime-forward-lab"
   ```

2. Run the release suites, the registration check, and the lab checks. The registration check needs the dependencies to be fetched already and takes one to two minutes.

   ```sh
   cargo test --release --frozen -p portchime --features network -- --nocapture
   cargo test --release --frozen -p portchime --features desktop -- --nocapture
   python3 -B -u lab/forward/registrations.py
   python3 -B -u lab/forward/stalled.py
   python3 -B -u lab/forward/capacity.py
   python3 -B -u lab/forward/crash.py
   python3 -B -u lab/forward/halfclose.py
   ```
