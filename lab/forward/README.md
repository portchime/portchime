# Single Service Forwarding Lab

The Portchime forwarding lab verifies that a pinned client can open one named TCP service and that denied requests reach no destination.

See the [current results](recovery.md), [raw observations](recovery.txt), and [input digests](inputs.sha256) for the single-session capacity, reader, and process exit checks. The [half-close results](halfclose.md), [raw observations](halfclose.txt), and [input digests](halfclose-inputs.sha256) cover the fix for forwarding slots retained after a TCP half-close. The [stalled-upload results](stalled.md) and [input digests](stalled-inputs.sha256) cover the fix for stalled uploads blocked behind QUIC flow control. The [registration bound results](registrations.md) and [input digests](registrations-inputs.sha256) cover the limit on retained stop notifications. The two older verification sections below are historical.

The [controller](run.py) starts two [Rust processes](main.rs) so that each endpoint generates and retains its own private key. The controller exchanges public keys, a direct route, and two random 128-bit IDs through private pipes. Only the host receives the [fixture](fixture.py) destination and parses the one-entry `web` catalog. The 37-byte `Open` frame contains the operation, length, service ID, and grant ID. No application bytes are read from the client socket until the five-byte success frame arrives.

Note that the controller is trusted to configure both ends. The `network` library exposes an unstable, documentation-hidden forwarding module for integration tests and the separate `publish = false` runner. Hiding documentation provides no access control. The installed CLI has no path to the lab controller, disposable keys, or grant setup. No pairing state, key store, or persistent grant is used. The [compatibility checks](../README.md) run independently.

## Local Check

1. Run the dependency checks from the repository root before compilation so that the optional runner and production dependencies are both covered. The digest file records the specific build in the current results. Compare it only when reproducing that build because a rebase, lockfile update, or CI change can invalidate it.

   ```sh
   cargo fetch --locked
   cargo deny --locked --all-features --config ci/deny.toml check advisories licenses sources
   bash ci/features.sh
   ```

2. Run the network tests and the [network-only CI step](../../.github/workflows/ci.yml) so that the debug executable also exercises the slow reader and negative controls. Use Python 3.11 or later for the controller. The fixture uses only the standard library.

   ```sh
   cargo test --frozen --features network --lib --test forward
   cargo clippy --frozen -p portchime-forward-lab --features probe --all-targets -- -D warnings
   cargo build --frozen -p portchime-forward-lab --features probe
   python3 -B -m unittest discover -s lab/forward
   PORTCHIME_LAB="$PWD/target/debug/portchime-forward-lab" python3 -B lab/forward/run.py
   PORTCHIME_LAB="$PWD/target/debug/portchime-forward-lab" python3 -B lab/forward/crash.py --ci
   ```

3. Build the release runner and run the interruption check separately because a lost client requires the surviving transport to detect the loss. The controller kills only its own disposable processes. If a verification copy retains old file timestamps, use a fresh build directory or clean the copied project packages before building. Cargo can otherwise link a stale library even when the runner itself recompiles.

   ```sh
   cargo build --frozen --release -p portchime-forward-lab --features probe
   python3 -B lab/forward/capacity.py
   python3 -B lab/forward/halfclose.py
   python3 -B lab/forward/crash.py
   python3 -B lab/forward/run.py --crash
   python3 -B lab/forward/reader.py
   python3 -B lab/forward/stalled.py
   python3 -B lab/forward/registrations.py
   ```

   Note that the [reader check](reader.py) intentionally includes external readers with default socket options. A forwarded timeout or a clean EOF after an abort fails the check. Portchime cannot configure a separate application's receiving socket.

   The [half-close check](halfclose.py) takes about five minutes because it keeps healthy streams silent for 15 seconds and then for 90 seconds beside ordinarily closed peers. Use `--wait` and `--long` to change those intervals. The [kernel probe](kernel.py) repeats the operating system observations behind them without either runner. The [stalled upload check](stalled.py) passes on macOS and Ubuntu and exits 3 only when slots remain occupied while paused readers hold reset uploads. The [paused-reader probe](pause.py) records the separate open ordinary-close delivery issue behind an 80-second pause and exits 3 when completed sends end short in a reset. The [registration check](registrations.py) builds a scratch copy of the tests against an instrumented copy of the pinned noq source (leaving the checkout unchanged) and verifies that the stop notifications of every connection stay within that connection's own limit (provisionally 1,024 at each endpoint).

4. Run each measurement separately on an idle machine so that compilation and the other probe do not compete with the transfer. Note that `--benchmark` exits unsuccessfully on a timeout, any byte mismatch, or a median below 50% of direct TCP in either direction. The transport diagnostic cannot override this result.

   ```sh
   python3 -B lab/forward/run.py --benchmark
   python3 -B lab/forward/run.py --transport-only
   ```

## Two Computers

Use two disposable machines on an isolated network because the direct TCP control opens a separate unauthenticated fixture on the specified host interface. The actual service and the client listener stay on loopback. No public discovery, relay, or personal account is required.

1. Build the same revision on both computers and verify the SSH host key separately because SSH carries the setup data and target counts. The forwarded bytes travel directly between the Iroh endpoints.
2. On the client, replace the example addresses, SSH alias, and host checkout path with those of the test machines. Keep `--host-command` last because the remaining arguments belong to SSH.

   ```sh
   python3 -B lab/forward/run.py --client 192.0.2.1 --host 192.0.2.2 --benchmark \
     --host-command ssh -T -o BatchMode=yes lab-host \
     'cd portchime && python3 -B lab/forward/run.py --serve --host 192.0.2.2 --benchmark'
   ```

3. Replace `--benchmark` with `--transport-only` on both sides to isolate the same direct route. For the interruption test, specify `--crash` on the client and omit `--benchmark` on the host. Omitting the mode on both sides runs the functional checks only.

## Operator Check

| State | Required Observation |
| --- | --- |
| Denied | Incorrect client and host keys, classical-only TLS, an unsupported protocol, an unknown service, and malformed frames cause zero target accepts. A timeout cannot satisfy a TLS alert check. |
| Direct | Both peers report a selected IP path and `X25519MLKEM768`. Seven accepts cover HTTP 200, a WebSocket upgrade and masked exchange, both half-closes, and a paused download with concurrent HTTP and echo traffic. |
| Application reset | Both sides exchange partial payloads. The application aborts its socket, the target observes a reset, the runner counts one failed forward, and a fresh HTTP request succeeds. Nine accepts in total. |
| Interrupted | The controller closes the session after exchanging another pair of prefixes. Both open TCP sockets must report a reset. Ten accepts in total. |
| Recovered | Between connections, the host replaces its immutable grant. The same client retries the previously working handle and receives a denial with no additional accepts. The replacement opens once on the original listener. Eleven accepts in total. |
| Stopped | The controller verifies the expected failure count and checks that the listener has stopped accepting connections. |

The additional `--crash` check withholds a handshake response and waits for the host to count the timed-out attempt before the normal sequence. After recovery, a twelfth connection exchanges prefixes and the controller kills the client without sending a QUIC close. The local application must see a reset and the surviving host must reset the target. The separate [signal check](crash.py) independently reads both sockets after terminating each process. CI runs both SIGKILL cases in parallel under a three-minute step deadline. It checks partial replies after each half-close and complete 32 KiB replies left unread until after process exit. The full local command also checks SIGTERM and SIGINT. Note that killing a process bypasses its local cleanup. An EOF or bytes already delivered to an application cannot be withdrawn.

## Forwarding Behavior

- [Session framing](../../crates/portchime/src/protocol/session.rs) rejects invalid lengths before allocating a payload. A five-second request timeout and an unsupported operation each end only their stream. Three malformed requests close the connection. The [transport](../../crates/portchime/src/transport/mod.rs) withholds stream credit until admission because the stream flag observed later cannot establish when the data arrived.
- [Forwarding](../../crates/portchime/src/forward/mod.rs) checks the peer and both IDs before a five-second loopback dial. Up to four connections share 32 opening or active TCP slots. After transport and service admission, the host grants 40 bidirectional QUIC streams per forwarding connection. The [capacity check](capacity.py) holds all 32 forwards on one reused connection and requires `Busy` on the next request with zero additional target accepts. An active stream uses two 16 KiB buffers in addition to transport and kernel buffers.
- Both TCP legs use `TCP_NODELAY` for small request and response writes. Portchime enables keepalive on both of its own TCP sockets because a reset can be lost behind a closed receive window. An external reader can still stall, as shown in the [macOS control](recovery.md#paused-readers). Clean FINs preserve the reverse half. Both while a QUIC upload write is blocked behind flow control and after a TCP peer's FIN, no read is pending on that socket, so the forward watches its error condition alone (`Interest::ERROR` plus `take_error`). On Linux, `BrokenPipe` (`EPIPE`) in `CLOSE_WAIT` preserves an unread completed payload while the stream remains cancellable by revocation. Any other socket error while blocked aborts the upload immediately and frees the slot, as verified by the [stalled upload check](stalled.py). After FIN, a pending socket error stops the unfinished direction after allowing up to five seconds for the remote endpoint to acknowledge the finished one, and the [half-close check](halfclose.py) verifies that all 32 slots return. That allowance is best effort, because the remote worker gives a stop priority over a payload it has not yet copied. A peer that still waits for its reply raises no error and keeps its slot for as long as it stays connected. A pending `STOP_SENDING` takes precedence over simultaneous EOFs because the QUIC sender can report a successful finish after being stopped. Use `forward::Listener::bind` and `accept` to arm zero linger before listening and rearm it on acceptance. The client also arms the socket on entry to `forward`, and the host arms its outgoing socket before connect. This requests an abortive close even when a killed process cannot run cleanup. The forward clears linger after writing the full payload for that direction and receiving QUIC FIN, immediately before TCP write shutdown. Waiting until both TCP halves close can make macOS reject the change with `EINVAL`. Portchime uses `socket2` to disable linger without setting a positive interval that could block the runtime.
- The [integration tests](../../crates/portchime/tests/forward.rs) require a marker on each positive control socket and check for an extra accept after denials. Tests also cover a fifth connection, full slot recovery after timeouts, a reset or an ordinary close after a half-close, late replies to silent half-closed peers, dropping the service task, client status timeout, a blocked TCP writer, and healthy sibling traffic. A pending dial and a socket connected to the wrong target exercise the host failure paths without relying on a particular kernel backlog size.

## Transfer Integrity Verification

**Historical build.** These results and the [integrity input digests](integrity-inputs.sha256) predate the single-session capacity and keepalive changes. The [current verification](recovery.md) uses a different build.

The 13 December 2026 integrity run used the local changes on `d17c5b466af15264b6f75e2f0213beb756015841` (`0.1.0-alpha.3`). Both endpoints ran as separate release processes over direct IPv4 loopback on each platform. The [raw results](integrity.txt) include the original failures, the successful reruns, and the separate throughput check.

- Native macOS 27.0.1 (26A434), Apple M2 Pro, ARM64, Python 3.13.4 for release probes
- Disposable Ubuntu 24.04.5 ARM64 guest (Linux 6.8.0-147-generic), QEMU 10.0.2 with five virtual CPUs and 6 GiB of memory on the same Mac, Python 3.12.3
- Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b` on both platforms

### Process Termination

Each case exchanges and verifies an upload prefix and a reply prefix before either TCP writer has sent EOF. The probe checks the selected process's exit signal, verifies that its peer stays alive, and requires a connection reset at both the application and target. Missing observations, timeouts, extra data, and clean EOF fail the check. The six cases use independent listeners and disposable keys, and run concurrently so the observation windows overlap.

With the preceding executables, all six local sockets on each platform returned clean EOF. The remote sockets eventually reset. With the current executables all 24 socket observations were resets. Times below are seconds from sending the signal. The application is local to the client and the target is local to the host.

| Process | Signal | macOS Application | macOS Target | Linux Application | Linux Target |
| --- | --- | ---: | ---: | ---: | ---: |
| Client | `SIGKILL` | 0.002 | 35.003 | 0.001 | 35.006 |
| Client | `SIGTERM` | 0.002 | 30.001 | 0.001 | 35.010 |
| Client | `SIGINT` | 0.002 | 35.005 | 0.001 | 30.010 |
| Host | `SIGKILL` | 35.005 | 0.001 | 35.039 | 0.001 |
| Host | `SIGTERM` | 35.005 | 0.002 | 35.032 | 0.001 |
| Host | `SIGINT` | 35.005 | 0.002 | 35.016 | 0.001 |

Note that a process kill cannot force an immediate decision on the remote machine. The surviving endpoint must detect connection loss. An abort may discard bytes still in flight. A previously completed TCP half remains complete. The cancellation test after each clean half-close verifies that the reader still waiting for the reverse payload gets a reset.

### Connection Admission and Capacity

Before the fix, three deterministic regression tests on each platform observed unexpected EOF when cancelling a submitted dial after the target accepted, dropping an unpolled client forward, or rejecting the client admission. All three now require a reset. Constructing the client future arms the socket synchronously. The host arms its socket before calling connect because cancellation can win before the completed socket reaches the copy loop. The lab also sets zero linger on its listener to cover accepted sockets before dispatch.

Each [race test](../../crates/portchime/tests/forward.rs) abandons 600 authorized requests with explicit stream resets. Dropping a QUIC sender alone can imply a legitimate FIN. The first request waits for success so that zero accepts cannot pass. Later requests vary cancellation timing. The target counts only accepted sockets because some cancellations precede a dial.

| Platform | Release Runs | Abandoned Requests | Target Resets | Empty EOFs | Successful Marked Controls |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS | 11 | 6,600 | 4,518 | 0 | 352 |
| Ubuntu | 11 | 6,600 | 5,642 | 0 | 352 |

Each run holds 32 successful opens simultaneously before sending a distinct marker on each, half-closing, and verifying the echo and EOF. Sixteen use the original connection and sixteen use another connection against the same service. The QUIC implementation batches stream credit updates, so a single reused connection can have fewer than 32 advertised credits even after every application slot has been released. The controls have their own count because these sockets must carry data and finish cleanly.

### Build and Check Commands

Run the dependency checks in [Local Check](#local-check) first. The following commands ran in the checkout on macOS and in an isolated verification copy on Linux. The network release suite includes the first race run. The loop adds ten more. The standalone signal probe also ran against a copy of the preceding release binary via `PORTCHIME_LAB` to establish the failure. The release commands below use `$PY` for the selected Python interpreter.

```sh
shasum -a 256 -c lab/forward/integrity-inputs.sha256
cargo fmt --all -- --check
cargo build --frozen --release -p portchime-forward-lab --features probe
cargo test --frozen --release --features network --lib --test forward -- --nocapture
for i in {1..10}; do
  cargo test --frozen --release --features network --test forward \
    abandoned_dials_reset_and_release_all_slots -- --exact --nocapture
done
cargo clippy --frozen --workspace --all-targets --features network -- -D warnings
cargo clippy --frozen -p portchime-forward-lab --features probe --all-targets -- -D warnings
cargo test --frozen --workspace --features network
cargo build --frozen -p portchime-forward-lab --features probe
python3 -B -m unittest discover -s lab/forward
PORTCHIME_LAB="$PWD/target/debug/portchime-forward-lab" python3 -B lab/forward/run.py
cargo clippy --frozen --workspace --all-targets -- -D warnings
cargo test --workspace --frozen
cargo package --frozen --allow-dirty -p portchime --features network
bash ci/package.sh "$(rustc -vV | sed -n 's/^host: //p')"
PY=python3
if [ "$(uname -s)" = Darwin ]; then PY=/opt/homebrew/bin/python3.13; fi
"$PY" -Bu lab/forward/crash.py
"$PY" -Bu lab/forward/run.py --crash
"$PY" -Bu lab/forward/run.py --benchmark
```

### Integrity Results and Limitations

The dependency checks, formatting, Clippy with warnings denied, default suite (13), network suite (49), and two Python lab tests passed on both platforms. The 17 network library tests and 17 forwarding integration tests passed in debug and release builds. Both platforms passed the network package build and [exact 22-file archive check](../../ci/package.sh), including offline installation of the default CLI.

The release tests and lab runs on both platforms covered HTTP, masked WebSockets, clean half-closes in either direction, cancellation after a half-close, a slow reader, and a healthy sibling stream. The client and target observed resets after interruption, the replacement grant worked, and denials caused zero target accepts. The modified `--crash` check measured the client application's reset as well as the target's reset. The separate signal matrix also terminated the host.

The [integrity input digests](integrity-inputs.sha256) cover the source and test files for that build. The archive contains the forwarding implementation and tests. The disposable runner and its signal probe remain outside the installed package.

| Artifact | SHA-256 |
| --- | --- |
| macOS release runner | `28baeff9583518c26d2e435c0c83b66fcbd95e7fb2a8558b44bf530adf746a55` |
| Ubuntu release runner | `0e38da116c534e27d0256dfa2868386ccc5b2746839e97d6a756520294d25d5e` |
| Crate archive on both platforms | `9f9c9542b435dd5998f67195e0ef4dd1f2e6f247c8f3be7a10b52a7f19de6774` |
| Packaged lockfile | `5f336d3c46f93ff4c877b9bb7c38b1108254b3a8edbe63e1673c620f74a0c395` |

**All 40 measured 64 MiB transfers matched byte for byte. Both loopback comparisons still failed the unchanged 50% threshold.** The figures below are median useful throughput in MiB/s for five alternating direct and forwarded transfers in each direction. The [raw results](integrity.txt) also include the small-message samples and CPU seconds.

| Platform | Direction | Direct TCP | Forward | Share of Direct |
| --- | --- | ---: | ---: | ---: |
| macOS | Download | 5,842.08 | 170.78 | 2.9% |
| macOS | Upload | 6,090.57 | 163.39 | 2.7% |
| Ubuntu | Download | 3,566.13 | 676.88 | 19.0% |
| Ubuntu | Upload | 2,958.11 | 641.88 | 21.7% |

These results cover native macOS and one disposable Ubuntu guest. Two physical computers, real network changes, hosted CI, and operator sign-off remain open. The cross-guest and transport-only figures below belong to the earlier build.

## Earlier Verification Results

**Historical build.** The following hashes, counts, [measurements](measurements.txt), and two-guest results precede the process termination fix. They describe a separate test run. The earlier crash check observed only the surviving target.

The 13 December 2026 checks used the uncommitted P03 changes on `d17c5b466af15264b6f75e2f0213beb756015841` (`0.1.0-alpha.3`), Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`. The only additional lockfile entry is the unpublished runner. Both platforms passed dependency policy and feature checks before compilation.

| Input | SHA-256 |
| --- | --- |
| Base workspace lockfile | `56d6e22457d937f232e688a9c8c00af85ccdbd65248d334e2421dfbd225310e6` |
| Candidate workspace lockfile | `d4633ee555a810623cbb15bd41d9b3c18316b559194da728658af15052d94367` |
| Packaged lockfile | `5f336d3c46f93ff4c877b9bb7c38b1108254b3a8edbe63e1673c620f74a0c395` |
| Crate archive on both platforms | `5e98b0d9a7f322aa70edbf74021c48c4602ac7ea5ed7a8fde0ccfa8b895e5172` |
| macOS release runner | `dc60227007e462cd496cdf08d438ea4e3b875145754f70bd4950db44f4afea32` |
| Linux release runner on both guests | `1fa3d1da9e7c4df04e5ea85038b854e394f5b27cfb790075fb918acc0ce8cb92` |

On macOS, nine integration regressions and the simultaneous stop and EOF test failed against the initial implementation. Both platforms passed formatting, Clippy with warnings denied, and the default (13), `network` (44), `host` (28), combined (59), and separate relay (3) suites. Counts include documentation tests and exclude the optional transport latency, protected store, and port 80 checks. The 15 forwarding integration tests and 14 network library tests passed in debug and release builds.

Both platforms passed the [exact 22-file archive check](../../ci/package.sh), offline installation, and separate package builds with `network` and `host`. Default and network CLI help matched the base CLI on macOS. The default production dependency versions and features matched the base on all four checked targets. The 14 release policy tests and seven existing compatibility lab tests passed on macOS. Cargo metadata identifies only Portchime as publishable. No release workflow was invoked.

The [release-plz FAQ](https://release-plz.dev/docs/faq#what-packages-does-release-plz-publish) excludes packages marked `publish = false` from publication. Note that the [local release policy](../../ci/release.py) also checks which files a release PR changes. The pinned hosted workflow with both unpublished members remains unverified.

### Live Results

The operator sequence passed locally on macOS 27.0.1 (Apple M2 Pro) and Ubuntu 24.04.5 ARM64 (Linux 6.8.0-147-generic). The exact debug runner command in the network job took 3.912 seconds on macOS (system Python 3.9.6) and 3.273 seconds on Linux (Python 3.12.3). Those times exclude compilation and include the 64 MiB slow reader with its 15-second deadline. In the Linux guest, the initial lab Clippy and debug builds took 18.28 and 23.28 seconds with some dependencies already cached. Note that these timings do not establish the duration of a cold hosted job.

The release checks used Python 3.13.4 on macOS and Python 3.12.3 on Ubuntu. QEMU 10.0.2 ran two separate guests on the same Mac. The client had four virtual CPUs and 6 GiB of memory. The host had two virtual CPUs and 2 GiB. Their test interfaces shared a private virtual Ethernet link. The Linux loopback check used the client guest for both processes.

An initial Linux release run detected clean EOF after an application reset. A timestamp-preserving copy had left a previously compiled forwarding library in the release cache. Recompiling that library changed the runner digest. Both guests then used the identical release binary listed above and passed the reset controls. The [redacted results](measurements.txt) use the rebuilt executable.

On all three routes, an incomplete handshake timed out with zero target accepts, the next admitted session worked, and all negative controls reached no destination. After a deliberate client process kill, the surviving target observed a reset after 35.090 seconds on macOS, 30.070 seconds on Ubuntu loopback, and 35.078 seconds across guests. This is a loss detection measurement. No physical computers on separate networks, real route migration, or human interaction sign-off were available.

### Performance Method

The base revision has no forward, so the [comparison](benchmark.py) uses the identical direct TCP fixture on each route. Both peers verified a selected direct IP path and `X25519MLKEM768`. No shaping or throughput cap was applied.

1. Alternate 30 direct and 30 forwarded requests on fresh TCP sockets to include connection setup, the two-write request, and the last byte of the two-write reply. The forwarded requests share an admitted QUIC session. Each timeout fails the run.
2. Alternate five direct and five forwarded 64 MiB downloads, then repeat for uploads. Timing starts before TCP connect and ends at download EOF or receipt of the complete upload and EOF. Both sides use the same SHAKE128 payload generated before timing. Upload verification requires a second receipt, and download verification compares every byte locally.
3. Run the [transport diagnostic](diagnostic.rs) separately to remove both TCP legs and the session protocol. The two Rust processes use the same P02 transport, private pins, fixture bytes, and two Tokio workers each. Each direction uses a warm-up and five samples in 16 KiB chunks. Both directions require byte equality. Note that the diagnostic has a different transfer loop and warm-up. Subtracting the rates cannot isolate the exact cost of forwarding.

### Throughput and Latency

**The two guests passed both throughput checks. Both loopback routes failed both checks.** All transfers matched byte for byte, and the latency probes had no timeouts. The table gives median useful rates in MiB/s. The 50% minimum applies independently to each direction.

| Route | Direction | Direct TCP | Forward | Forward / Direct | Transport Only | Result |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Ubuntu guests | Download | 99.73 | 83.99 | 84.2% | 80.01 | Passed |
| Ubuntu guests | Upload | 161.86 | 120.56 | 74.5% | 98.07 | Passed |
| Ubuntu loopback | Download | 3,384.73 | 696.78 | 20.6% | 619.45 | Failed |
| Ubuntu loopback | Upload | 3,370.15 | 678.41 | 20.1% | 651.00 | Failed |
| macOS loopback | Download | 6,617.61 | 184.54 | 2.8% | 143.55 | Failed |
| macOS loopback | Upload | 6,349.18 | 157.72 | 2.5% | 143.00 | Failed |

Latency is reported as median / slowest in milliseconds. CPU is reported as client / host seconds (user and system time for the Rust processes over the full run). Forward CPU includes the functional checks. Transport CPU includes the warm-ups. Neither includes the Python processes or hypervisor.

| Route | Direct Latency | Forward Latency | Forward CPU | Transport CPU |
| --- | ---: | ---: | ---: | ---: |
| Ubuntu guests | 0.933 / 1.188 | 1.363 / 1.612 | 4.386 / 4.433 | 7.073 / 6.410 |
| Ubuntu loopback | 0.209 / 0.343 | 0.644 / 0.839 | 1.110 / 1.192 | 1.497 / 1.517 |
| macOS loopback | 0.121 / 0.176 | 0.262 / 0.354 | 4.425 / 4.667 | 6.989 / 7.024 |

Both guests were shut down before the Mac runs. The Mac reported 73.71% idle CPU before the first loopback comparison. A repeat at 92.59% idle reached 176.99 MiB/s down and 171.93 MiB/s up (2.7% and 2.6% of direct TCP). The separate transport repeat reached 154.41 and 153.58 MiB/s. Note that the idle readings are snapshots, and other work shared the Mac during these tests.

Removing the TCP legs and session framing did not recover the missing loopback throughput. Even the transport alone was well below half of direct TCP on both loopback routes. The virtual link had a much slower direct control. These measurements do not establish a fixed CPU ceiling or an improvement from adding the forward.

A separate macOS `sample` run observed only the disposable transport client for two seconds at 2 ms intervals, starting after its first measured download. The [selected stack counts](measurements.txt) include 229 samples in `__sendmsg`, 182 in `__recvmsg`, and 10 in the AES-GCM decryption routine. The counts include blocked threads and cannot be interpreted as CPU percentages. Packet processing and wake-ups warrant further measurement before attributing the shortfall to encryption or changing the transport.

The [offline benchmark](../../ci/benchmark.py) alternated 30 release invocations per executable against a 1,000-service catalog on macOS. Median / slowest times were 4.482 / 8.428 ms on the base and 4.441 / 7.767 ms on the candidate. No invocation timed out.

**Open checks** include the loopback throughput shortfall, the run on two physical computers, hosted CI, and operator review. Recheck the archive list and regenerate the evidence after combining the session and pairing changes because the packaged files and build inputs will differ.
