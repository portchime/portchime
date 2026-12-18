# Half-Close Slot Recovery Verification

The Portchime half-close checks verify that a TCP peer which finishes sending and then resets frees its forwarding slot without any action from the silent peer at the other end, and that a healthy half-closed stream keeps its slot and still receives its complete reply.

**The fix passed on macOS and Linux in both directions, and an independent review asked for the corrections recorded here.** Five items were open at the time of this half-close record and are [reported separately](#separate-observations). The stalled-upload item was later addressed in the [stalled-upload verification record](stalled.md), and the retained stop-notification item was addressed in [registrations.md](registrations.md) (provisional per-connection limits, verified on Ubuntu, with one unexplained macOS test failure). The remaining items stay open - an ordinary close after FIN holds its slot for about a minute unless the surviving peer writes first (and behind an 80-second paused reader can still end short in a reset), the wait that protects a finished upload is best effort, and both loopback routes remain below the unchanged 50% throughput requirement. See the [redacted observations](halfclose.txt) and [build inputs](halfclose-inputs.sha256). The earlier [session recovery results](recovery.md) describe the build before this change.

## Cause and Change

The [forwarding worker](../../crates/portchime/src/forward/mod.rs) holds its slot until both directions finish. After reading a TCP peer's end of file (EOF), the worker finished the QUIC sender and stopped reading that socket. No read was pending, so a later reset from that peer had no consumer while the other direction waited on QUIC. The stream, both sockets, and the slot stayed occupied until the silent peer wrote or closed. One client could hold all 32 slots this way.

After EOF the worker now waits for that socket's error condition alone, alongside the unfinished direction. The wait uses the kernel's own event (`Interest::ERROR` in Tokio), so it adds no timer, sends nothing, and can be cancelled safely. Error readiness alone is not treated as final. The worker reads the pending socket error and acts only when one is present, because a socket supplied by another caller can raise the same readiness for its error queue. When a pending error is found, the worker handles it as follows:

1. Wait up to five seconds for the remote endpoint to acknowledge the finished upload, because dropping the stream earlier would withdraw a complete payload that is still in flight. Note that this wait is best effort, as described under [Reply Followed Immediately by a Reset](#reply-followed-immediately-by-a-reset).
2. Drop the stream. This stops the unfinished direction, the remote worker ends and closes its TCP socket, and the host releases the slot.

In the recovery cases measured below, the finished direction had already reached the surviving peer, which had read a clean EOF, and its socket had been restored to an ordinary close when that direction finished. As such, that survivor learns of the abort when the kernel refuses a later write. Note that this does not hold in two other cases. If the acknowledgement does not arrive within five seconds, dropping the stream withdraws whatever the remote endpoint has not received. If the remote worker has not yet copied an acknowledged payload, it discards it and its peer sees a reset. In every case no bytes are replayed and no replacement connection is dialed.

The review also changed how the worker watches for a stop. The worker now makes one stop registration per stream and uses it for the stop check, for the check after `finish()`, and for the acknowledgement wait. An earlier form of this fix made a second registration after the stream had closed, and noq keeps such a registration for the life of the connection.

The following alternatives were rejected:

- **A fixed idle deadline** would close valid services, because a healthy peer may wait indefinitely for its reply after FIN
- **Writing to the peer as a probe** would insert bytes into an application stream
- **Waiting for ordinary readiness** spins, because a socket that has returned EOF stays readable
- **Reading the pending socket error on a timer** adds a timer per stream. Both kernels report the error as an event, so a timer is unnecessary
- **Stopping as soon as the error is seen**, as originally proposed, withdrew a finished upload that the remote endpoint had not yet acknowledged. See [Reply Followed Immediately by a Reset](#reply-followed-immediately-by-a-reset)

## Kernel Behavior

The [kernel probe](kernel.py) runs without either Portchime runner. It registered one loopback socket the way the runtime does (edge-triggered read and write interest) and applied Portchime's keepalive setting of five idle seconds, two-second intervals, and three retries. The peer sent one byte and FIN, then took one of three actions. An error event is `EPOLLERR` on Linux and an end-of-file event that carries an error code on macOS.

| Peer Action After FIN | macOS 27.0.1 | Ubuntu 24.04.5 (Linux 6.8.0-147) |
| --- | --- | --- |
| Reset | Error event at once, `ECONNRESET` | Error event at once, `EPIPE` |
| Ordinary close | Error event after 60.1 s, `ECONNRESET` | Error event after 65.9 s, `EPIPE` |
| Ordinary close, observer without keepalive | Error event after 60.0 s, `ECONNRESET` | No event in 100 s |
| Keeps waiting | No event in 100 s | No event in 100 s |

Both kernels discarded an ordinarily closed socket after their default `fin_timeout` of 60 seconds. macOS then sent a reset itself. Linux answered the next keepalive probe from Portchime's socket with a reset, so the existing keepalive setting is what makes this case observable on Linux. A peer that kept waiting acknowledged every probe and never raised an error. In every case that raised an error event, the pending socket error was present and reading it cleared it, which is why the worker reads it once and treats it as final.

Note that these are observations of the lab's own loopback sockets on two systems. They are not limits that Portchime sets or can promise.

## Half-Close Results

The [Rust tests](../../crates/portchime/tests/forward.rs) and the [process check](halfclose.py) fill all 32 slots on one session. Each peer on one side sends one marked byte and FIN. Each peer on the other side reads both, then stays open and silent. The application is local to the client and the target is local to the host, and every case runs once with each of them as the side that half-closes. The surviving sockets stay open and unwritten until the slots have returned and the original client forwards have ended, because a close or a write could free a slot or wake a stuck forward.

Each cell shows the application side, then the target side. Times are seconds until the last listed slot was held again by a fresh control, measured from the peers' departure or, in the fourth row, from the late bytes. The five-second limit covers the whole recovery, including an open that succeeds late.

| Case | Requirement | macOS | Ubuntu |
| --- | --- | ---: | ---: |
| Reset without FIN (control) | 31 slots return while the survivors stay silent, beside one healthy sibling | 0.017 / 0.017 | 0.024 / 0.023 |
| FIN, then reset | 31 slots return while the survivors stay silent, beside one healthy sibling | 0.016 / 0.014 | 0.022 / 0.022 |
| FIN, then reset by every peer | All 32 slots return while the survivors stay silent | 0.016 / 0.016 | 0.022 / 0.021 |
| FIN, then ordinary close | All 32 slots held through 2 s of silence, then returned after one late byte per survivor | 0.018 / 0.017 | 0.038 / 0.038 |
| Healthy half-close, 15 s | 32 silent streams keep their slots and read complete 32 KiB replies | Passed / Passed | Passed / Passed |
| Healthy half-close, 75 s | 32 silent streams keep their slots and read complete 32 KiB replies | Passed / Passed | Passed / Passed |
| Ordinary close among waiting peers, 90 s | Only the 16 closed slots return, and the 16 waiting peers keep theirs | 60.3 / 60.2 | 61.1 / 66.0 |

In every reset case of the process check the first slot returned within 2 ms, before any request had been refused. In the first two rows one sibling on the same session stayed connected throughout, kept its slot, and read its late reply through EOF. In the third row every peer reset, so all 32 slots returned by reset alone. Each case then held 32 fresh marked controls together on the original session. The 33rd request and a request on a second connection both received `Busy` with no destination accept, and all 32 controls exchanged distinct replies and clean EOF in both directions.

The check joins every original client forward before any survivor writes. The runner counts interruptions and `Busy` replies separately. Its interruption count equaled the number of peers that reset, its `Busy` count equaled the refusals that the check had provoked, and it recorded no other failure. A refused request counts as an occupied slot only once the runner has reported `Busy` for it.

The last row holds 16 ordinarily closed peers and 16 waiting peers under the same silence. Only the closed slots returned, and only when the kernel reported an error. A 17th control never opened during the 90 seconds, and all 16 waiting peers then read complete replies. Portchime therefore did not infer failure from silence.

The checkpoint `17a3e24` failed the "FIN, then reset" case on both systems. With only the forwarding source restored to the checkpoint, the Rust test and the process check both stopped with `only 0 of 31 slots recovered` after five seconds, and the "FIN, then ordinary close" test stopped with `only 0 of 32 slots recovered` because the checkpoint needed a second late write. With the unit test `reset_after_eof_aborts_only_the_unfinished_direction` added to the checkpoint source, the test timed out because the copy never ended. The healthy tests passed on both builds. The original diagnostic against the unmodified checkpoint runner also reproduced the reviewed table on both systems.

The Rust reset test uses the arrangement of 31 peers and one sibling, and joins the 31 client forwards before any survivor writes. The tests are `reset_after_half_close_frees_every_slot_while_the_other_peer_stays_silent`, `silent_half_closed_peers_keep_their_slots_and_receive_late_replies`, and `ordinary_close_after_half_close_holds_its_slot_until_a_late_write_is_refused`, with the unit test named above for the order of the stop and the finished upload. In release mode the Rust reset test recovered its 31 slots in 27.3 and 12.7 ms on macOS and in 26.8 and 3.0 ms on Ubuntu. Note that its first attempt after an application-side reset was refused once on each system, because the test asks again before the stop has crossed the session. The limit therefore applies to the recovery as a whole and not to the first attempt.

No meaningful increase in idle CPU use was observed. Over 60 seconds of silence with 32 waiting streams, each runner process used at most 0.03 s of CPU time on both builds and both systems.

## Reply Followed Immediately by a Reset

A separate probe measured the one sequence in which the new wait could do harm. One peer sent a 32 KiB reply and FIN and then reset without a pause, while the other peer had sent one byte and kept its sending half open. Each cell shows complete replies in 100 trials for the direction in which the target replies, then the direction in which the application replies. No truncated reply ended in a clean EOF.

| Build | macOS | Ubuntu |
| --- | ---: | ---: |
| Direct TCP, no forward | 100 | 100 |
| Checkpoint `17a3e24` | 1 / 7 | 100 / 100 |
| Candidate | 7 / 4 | 100 / 100 |
| Candidate without the acknowledgement wait | Not built | 0 / 0 |

Linux reports the FIN before the reset. The checkpoint therefore delivered every reply and then kept the slot until the waiting peer acted. Stopping as soon as the error was seen freed the slot but lost every reply, because dropping the stream withdrew a finished payload that the remote endpoint had not yet acknowledged, and the remote worker gives a stop priority over data it has not yet copied. With the bounded wait for the acknowledgement, the candidate delivered every reply in these runs and still freed the slot.

**The wait does not guarantee delivery.** An acknowledgement shows that the remote endpoint received the payload, not that the remote worker has copied it to its TCP peer. That worker gives a stop priority over data it has not yet copied. The unit test `a_worker_that_starts_after_a_stop_never_ends_a_payload_cleanly` starts the remote worker only after the stop has arrived. The worker delivered 0 of 8 acknowledged payloads, and its peer saw a reset each time. No partial payload ended in a clean EOF. Closing this gap would require the remote worker to finish copying a payload that its peer completed before the stop. That changes the reviewed stop behavior and could leave that worker blocked on a slow reader, so it is not part of this fix. The review agreed with keeping the wait on these terms.

Note that macOS reports the reset in place of an unread FIN, so both builds treat this sequence as an ordinary abort there and the reply is usually lost in flight. Direct TCP on macOS delivered the complete reply in every trial. This difference predates the fix and is unchanged by it. The existing decision still applies - a reset is preserved, and delivery is not promised on an aborted stream.

## Separate Observations

These results are outside the half-close fix. They are recorded here so that passing half-close checks are not read as covering them.

### Retained Stop Notifications

**The transport keeps one stop notification for every stream that ends in a local reset, until the connection closes.** This predates the fix and applies to every abort path, including an ordinary application reset. noq 1.7.0 removes a stream's notification only when the peer stops the stream or acknowledges a clean finish. Acknowledging a reset frees the stream without either event, and dropping the stream does not remove the entry.

At the time of this half-close record, the [registration check](registrations.py) built the forwarding tests in a scratch copy against an instrumented copy of the pinned noq source, counted the entries, and exited unsuccessfully to retain the unbounded result. It now asserts the limits described in [registrations.md](registrations.md).

These are the historical measurements of the half-close build, before the limit existed:

| Test on One Session | Registrations | Most Kept at Once |
| --- | ---: | ---: |
| `abandoned_dials_reset_and_release_all_slots` | 930 / 924 | 32 / 32 |
| `reset_after_half_close_frees_every_slot_while_the_other_peer_stays_silent` | 320 / 320 | 33 / 33 |
| `repeated_local_resets_leave_the_session_usable` | 602 / 602 | 101 / 101 |
| `client_resets_without_a_stop_reset_every_target` | 202 / 202 | 101 / 101 |

Each cell shows macOS, then Ubuntu. No registration was made on a stream that had already closed, which is the defect that the review found in the earlier form of this fix.

The recovered half-close streams left nothing behind, because each ended in a stop or an acknowledged finish. The last two tests ended 100 streams per direction by reset on one session, and the map grew by one entry per stream. In that build, a peer could cause this at will by resetting its own sender and never stopping the host's. Each entry was small, but the count was bounded only by the life of the session.

Portchime cannot remove these entries directly, because noq offers no way to cancel a registration and no way to observe a stop without one. The per-connection registration budget and drain-on-retirement design that bounds these entries was implemented and verified separately in [registrations.md](registrations.md). With that change, a connection retired at 984 permanent charges in both reset directions on macOS and Ubuntu, under a provisional cap of 1,024 entries for each connection at each endpoint.

### Stalled Uploads

**A sender that resets while its upload is stalled still occupies its slot.** This is a different state from a half-close. The reader never reads, so the upload stops behind flow control before the worker reaches the sender's EOF. The worker is then blocked writing to QUIC and is not reading the local socket, so the reset again has no consumer.

The [stalled upload check](stalled.py) fills 32 slots this way and resets every sender. On both systems, in both directions, and on both the checkpoint and the candidate, all 32 slots stayed occupied for 15 seconds while every request in that time received `Busy`. Once the paused readers drained, every reader saw a reset, none saw a clean EOF, and 32 fresh controls were then verified on the same session. The check exits unsuccessfully in order to retain this result. Note that the "Reset without FIN" control in the earlier diagnostic covered only uploads that were not stalled.

A possible remedy is to watch the same error condition while a QUIC write is blocked, which would mirror the existing check for a blocked TCP writer. It was not part of the half-close change and was implemented and verified separately in [stalled.md](stalled.md).

### Ordinary Close

An ordinary close after FIN puts nothing further on the wire, so Portchime cannot tell that peer from one that still waits. The slot returned on the first late byte from the surviving peer, or after about 60 seconds when the closing kernel discarded the socket (66 seconds was the longest observed, on Linux). Both times come from the operating system and are observations, not bounds. A system with a longer `fin_timeout`, or a Linux build of Portchime without keepalive, would hold such a slot for longer.

**This behavior is accepted for now.** Any Portchime deadline would infer failure from silence and could close a healthy stream, and the review reached the same conclusion. The decision is recorded as an open item to revisit, because it rests on kernel defaults and a keepalive setting that could change.

### Paused Readers and Throughput

The following results predate the fix and are unchanged by it. Alternating the checkpoint and candidate runners three times on each system showed no difference beyond the variation between runs. The route between two guests was not repeated, because the per-chunk copy path and the transport are unchanged.

- **Paused readers** - With default socket options in the external reader, the [reader probe](reader.py) again timed out on macOS. Nine alternating runs per build on an idle Mac recorded 114 timeouts in 540 forwarded reads for the checkpoint and 112 in 540 for the candidate, between 2 and 15 in each group of 30. Neither build timed out once the reader enabled keepalive, and direct TCP without it timed out in 267 and 269 of 270 reads. Ubuntu had no timeouts. No abort returned a clean EOF
- **Throughput** - Both loopback routes remain below the unchanged 50% requirement, so the performance item stays open. All measured bytes matched

| Route | Direction | Direct TCP | Forward | Share of Direct | Transport Only | Result |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Ubuntu loopback | Download | 3,565.58 | 771.37 | 21.6% | 601.45 | Failed |
| Ubuntu loopback | Upload | 3,146.53 | 487.54 | 15.5% | 612.53 | Failed |
| macOS loopback | Download | 6,639.58 | 178.43 | 2.7% | 153.91 | Failed |
| macOS loopback | Upload | 6,682.82 | 170.65 | 2.6% | 155.20 | Failed |

Rates are median useful MiB/s over five alternating 64 MiB transfers per path and direction. The median and slowest small-message latencies were 0.179 and 0.304 ms direct against 0.535 and 0.747 ms forwarded on Ubuntu, and 0.125 and 0.182 ms direct against 0.283 and 0.446 ms forwarded on macOS. Note that the guest was paused for the macOS measurements, and that the Mac was otherwise idle for the Ubuntu measurements.

The forwarded rate on Ubuntu loopback falls into two groups, near 500 and near 660 MiB/s, on both builds. Over 36 alternating runs per build, the mean download rate was 659.9 MiB/s for the checkpoint and 656.4 for the candidate, and the mean upload rate was 615.2 against 612.4. On macOS, 12 alternating runs per build gave 179.6 against 178.8 down and 172.2 against 169.5 up. As such, a single run on Ubuntu can land in either group and should not be read as a change.

## Repeated Checks

The existing checks were repeated on the candidate so that the fix is not qualified on the new cases alone. The dependency policy, four target feature checks, formatting, and Clippy with warnings denied passed on both systems.

| Suite | Tests Before | Tests Now | macOS | Ubuntu |
| --- | ---: | ---: | --- | --- |
| Default | 13 | 13 | Passed | Passed |
| `host` | 28 | 28 | Passed | Failed once, see below |
| `network` | 51 | 58 | Passed | Passed |
| `host,network` | 66 | 73 | Passed | Passed |
| Relay | 3 | 3 | Passed | Passed |

Counts include documentation tests and exclude the optional first echo, protected store, and port 80 checks. The seven new tests are two library tests and five forwarding tests, so the release run now has 21 network library and 22 forwarding tests. One existing library test was rewritten for the single stop registration. The debug [process check](run.py), the bounded [process exit check](crash.py), all three feature-enabled package builds, and the [exact 22-file archive and offline installation](../../ci/package.sh) also passed on both systems.

**The `host` suite fails intermittently on Ubuntu, and this predates the fix.** Two host unit tests (`failed_read_after_storage_preserves_the_key_reference` and `authentication_precedes_migration_and_readiness`) sometimes stop with "host profile already in use or cannot be locked". The suite failed in 6 of 50 runs on the candidate and in 3 of 50 on the unmodified checkpoint. The `host` build compiles none of the files changed here, because the forwarding source and its tests are built only with `network`. The same tests passed in the combined run and on macOS.

- **Capacity** - On each system, 11 Rust runs and 10 [process runs](capacity.py) each interrupted 600 requests and then held 32 marked controls on one session. All 672 controls per system worked, no interrupted request produced a clean EOF, and overflow reached no destination. Target resets were 4,720 and 2,769 on macOS and 5,665 and 2,415 on Ubuntu
- **Process exit** - The release signal matrix covered both runners with SIGKILL, SIGTERM, and SIGINT. All 16 incomplete reads per system observed a reset, and all four completed replies per system stayed readable through clean EOF. The separate lost-client check reset the application within 2 ms on both systems and the target after 30.1 s on macOS and 35.1 s on Ubuntu
- **Idle and slow readers** - A 45-second idle connection and two 8 MiB transfers paused for 16 seconds kept their bytes, half-closes, and replies on both systems

## Verification Inputs

The 13 December 2026 run used uncommitted changes on the signed checkpoint `17a3e2469bcbfa1cd26ca603c011341c33e06583`, with Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`. The lockfile and the dependency graph are unchanged, and the fix adds no dependency. The Tokio interest it uses is part of the already required `net` feature.

- Native macOS 27.0.1 ARM64 on an Apple M2 Pro, Python 3.13.4
- Ubuntu 24.04.5 ARM64 (Linux 6.8.0-147-generic, Python 3.12.3) in a disposable QEMU 10.0.2 guest on that Mac, with four virtual CPUs and 6 GiB of memory. The guest image matched its published SHA-256, and the guest received the checkpoint as a Git bundle with the changed files copied over it and compared by digest
- The unmodified checkpoint was rebuilt on both systems before any change. Both runners matched the digests in the [earlier record](recovery.md#verification-inputs), so the comparison builds are the reviewed ones
- The [input manifest](halfclose-inputs.sha256) lists the 28 earlier paths and the four new lab scripts. The [earlier manifest](inputs.sha256) still describes the checkpoint build
- An independent review read an earlier form of this fix and requested the corrections described above. Every result in this record was then repeated against the final source, in a second fresh guest. The kernel probe was not repeated, because it runs no Portchime code and the second guest used the same image and kernel

| Artifact | SHA-256 |
| --- | --- |
| Workspace lockfile (unchanged) | `fbb8bfe6e2c0e54464a499ce21176dc33b4a0e1c30b471b00c6a7bcd6946de7b` |
| Packaged lockfile (unchanged) | `04515a1d0f6f01f8664fc81fc9d19595d934b9793cc484fcb6bbadae92e9939d` |
| Uncommitted archive on both platforms | `2db527bdb77a4d8cd14d1f916d83d3a89f994ab46d06a7b612a65cb98ed866c7` |
| macOS release runner | `0df85a3b544c4dde727ebe574787606aca7c57513857168a0bbffa4dd7a5d255` |
| Ubuntu release runner | `fa3817849f75b61308064977b6026ba03aff89db0eccbf14843fe597dcbb6fac` |

Note that the archive digest records a dirty tree on the checkpoint. A package built from a commit will have different VCS metadata. Hosted CI has not run on this change, and verification on two physical computers remains open as before.

## Reproduction

1. Confirm the base commit and run the [dependency checks](README.md#local-check) before compilation on each system. Use a fresh target directory for a copied checkout, because copied timestamps can leave a stale library linked into a newly built runner.

   ```bash
   git rev-parse HEAD
   cargo fetch --locked
   cargo deny --locked --all-features --config ci/deny.toml check advisories licenses sources
   bash ci/features.sh
   export CARGO_TARGET_DIR="$(mktemp -d)"
   cargo build --release --frozen -p portchime-forward-lab --features probe
   export PORTCHIME_LAB="$CARGO_TARGET_DIR/release/portchime-forward-lab"
   ```

2. Run the regression tests and the process checks from the repository root. The second half-close command repeats the healthy case with a longer silence. Each command has an independent result. The stalled upload check and the registration check are expected to exit unsuccessfully until those limitations are addressed. The kernel probe needs no runner and takes about five minutes.

   ```bash
   cargo test --frozen --release --features network --lib --test forward -- --nocapture
   python3 -Bu lab/forward/halfclose.py
   python3 -Bu lab/forward/halfclose.py --wait 75 --long 0
   python3 -Bu lab/forward/stalled.py
   python3 -Bu lab/forward/registrations.py
   python3 -Bu lab/forward/kernel.py
   ```

3. To see the regression fail, work in a scratch copy of the tree. Save the unit test `reset_after_eof_aborts_only_the_unfinished_direction` from the forwarding source, restore the checkpoint's version of that file, and add the test back, because it lives in the file being replaced. Add `use std::pin::pin;` to its imports. Then rebuild the release runner in a separate target directory and repeat the second step there. The integration tests, the runner, and the process check stay as they are, because the checkpoint runner has no command for a second connection.

   ```bash
   git show 17a3e2469bcbfa1cd26ca603c011341c33e06583:crates/portchime/src/forward/mod.rs \
     > crates/portchime/src/forward/mod.rs
   export CARGO_TARGET_DIR="$(mktemp -d)"
   cargo build --release --frozen -p portchime-forward-lab --features probe
   export PORTCHIME_LAB="$CARGO_TARGET_DIR/release/portchime-forward-lab"
   ```

4. Repeat the [recorded commands](recovery.md#reproduction) for the feature combinations, packages, capacity, process exit, reader, and throughput checks. Run each measurement separately on an idle machine.
