# Session Recovery Verification

The Portchime session recovery checks verify that one admitted session can reuse all 32 forwarding slots after interrupted transfers and that a process exit does not turn a partial payload into a successful end of file (EOF).

**The capacity and process exit checks passed on macOS and Linux.** The [paused reader check](#paused-readers) still fails for some external macOS readers with default socket options. Both loopback routes remain below the original 50% throughput requirement. See the [redacted observations](recovery.txt) and [build inputs](inputs.sha256).

## Session Capacity

The previous macOS release runner held only 30 of 32 simultaneous connections after 600 interrupted transfers. The last two reset after five seconds each. Releasing six controls allowed six more to open. With the stricter Rust tests, Ubuntu also stopped at 30 on a reused session and both platforms timed out waiting for `Busy` at capacity.

The [transport](../../crates/portchime/src/transport/mod.rs) still starts with zero stream credit. After verifying the completed handshake, pinned key, group, and session protocol, the server grants 32 bidirectional streams. The [service](../../crates/portchime/src/forward/mod.rs) increases that connection's allowance to 40 only after its own admission and connection limit checks. A rejected peer cannot reach this step. Pairing and the initial transport tests are independent of this allowance.

- **Transport flow control** - The pinned `noq-proto` 1.7.0 implementation (`StreamsState::queue_max_stream_id`) batches credit updates until the number of freed streams exceeds one eighth of the window. With a window of 32, as many as four credits can be withheld. With 40, as many as five can be withheld. After replenishment, at least 35 credits are available for 32 forwards and an overflow response.
- **TCP admission** - One semaphore permits 32 opening or active forwards across the peer's four possible connections. Additional requests can receive `Busy` before the host dials. The larger window has a cost - each connection can have eight additional QUIC streams and bounded request tasks. Rejected work does not allocate TCP sockets or copy buffers. Increasing the semaphore would have increased the number of destinations reached and left the credit batching issue in place.

The [Rust race test](../../crates/portchime/tests/forward.rs) holds all 32 controls on the original connection. It checks `Busy` on both that connection and another connection sharing the same service. The controls exchange distinct markers and close cleanly. The [process check](capacity.py) interrupts 600 real application sockets, drains client tasks, holds 32 marked connections on the same session, and verifies one additional `Busy` and zero extra target accepts before and after the controls close.

| Platform | Rust Runs / Target Resets | Process Runs / Target Resets | Working Controls | Overflow Dials |
| --- | ---: | ---: | ---: | ---: |
| macOS | 11 / 4,867 | 10 / 2,777 | 672 of 672 | 0 |
| Ubuntu | 11 / 5,502 | 10 / 2,429 | 672 of 672 | 0 |

Each run makes 600 interruptions. Some precede a TCP dial, so only actual accepts count towards target resets. No interrupted request produced a clean EOF in these capacity checks.

## Paused Readers

The [reader probe](reader.py) writes 300,000 bytes, waits 1 ms, and aborts the sender while the receiving application has yet to read. It verifies the delivered prefix and allows 16 seconds to observe a reset. An external reader is the application or target outside Portchime. The plain TCP control omits both runners. Each cell shows resets / timeouts in 30 trials. No abort returned clean EOF.

| Route | External Keepalive | macOS | Ubuntu |
| --- | --- | ---: | ---: |
| Direct TCP | Off | 0 / 30 | 30 / 0 |
| Direct TCP | On | 30 / 0 | 30 / 0 |
| Forwarded upload | Off | 25 / 5 | 30 / 0 |
| Forwarded upload | On | 30 / 0 | 30 / 0 |
| Forwarded download | Off | 25 / 5 | 30 / 0 |
| Forwarded download | On | 30 / 0 | 30 / 0 |

A closed receive window can leave a peer waiting after an abort. Each Portchime TCP socket now probes its local peer after five idle seconds, with a two-second interval and three retries on macOS and Linux. A healthy TCP peer can acknowledge probes even while its application is idle, so this avoids a read deadline that would terminate legitimate quiet connections. The trade-off is extra loopback traffic while idle. The timers do not change QUIC loss detection.

The previous macOS runner still had outstanding client work before reader cleanup in all four forwarded groups. The current runner completed all 30 client tasks in each group on both platforms before the probe closed the readers. A 45-second idle connection and concurrent 8 MiB transfers paused for 16 seconds in both directions preserved the bytes, half-closes, and replies.

**An external application controls its own receiving socket.** Portchime cannot enable keepalive there or guarantee timely notification of a lost TCP reset. The ten macOS external timeouts count as failures. Enabling keepalive in the disposable readers eliminated the observed stalls in this sample. Note that this is a timing-sensitive check. The counts do not establish a maximum wait or a failure probability for another system.

## Process Exit and Completion

Use `forward::Listener` so zero linger is requested before listen and again before dispatch. On the tested Mac an accepted socket reported 120 seconds even when the listener reported zero. An application can also disconnect while waiting for accept. In that case socket setup can fail with `EINVAL`. The listener reports an aborted connection and the runner counts the failed forward and continues. An ordinary external listener leaves the interval before `forward()` unprotected.

The sender checks for a stop after `finish()` because a peer can stop between the initial poll and the final write. Success reports local copy completion. It cannot attest that the application processed the data. A reset can still discard in-flight bytes. A clean half-close remains final.

[CI](../../.github/workflows/ci.yml) runs the [process exit check](crash.py) only in the network job on both platforms. The two SIGKILL cases run concurrently, with a 55-second observation window and a three-minute step deadline. Each case observes both application sockets, repeats with each half-close order, and waits for FIN without consuming two completed 32 KiB replies. The readers verify those bytes and EOF after process death. Local debug executions took 35.313 seconds on macOS and 35.194 seconds on Ubuntu. Hosted CI remains open.

The release runs also covered SIGTERM and SIGINT with an inherited ignored SIGINT. The controller restores default signal delivery in the children. These signals exercise the same exit path because the runner installs no signal handlers. All 16 incomplete reads on each platform observed resets and all four completed replies per platform survived. The separate lost-client check also passed across the two guests. A session can retain a connection slot for about 30 to 35 seconds while detecting a lost peer.

## Verification Inputs

The 13 December 2026 run used local, uncommitted changes on `d17c5b466af15264b6f75e2f0213beb756015841` (`0.1.0-alpha.3`), Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`.

- Native macOS 27.0.1 ARM64 on an Apple M2 Pro, Python 3.13.4 for release checks
- Ubuntu 24.04.5 ARM64 (Linux 6.8.0-147-generic, Python 3.12.3) on two disposable QEMU 10.0.2 guests on that Mac. Four virtual CPUs and 6 GiB for the client and loopback tests, two virtual CPUs and 2 GiB for the host. Both guests used the same release binary and a private Ethernet link
- The [input manifest](inputs.sha256) is a dated snapshot. It identifies the checked source, tests, lab, feature policy, and CI configuration. Comparing it after a rebase or another edit requires a fresh run. The [previous input manifest](integrity-inputs.sha256) applies only to the [earlier integrity build](README.md#transfer-integrity-verification)

| Artifact | SHA-256 |
| --- | --- |
| Workspace lockfile | `fbb8bfe6e2c0e54464a499ce21176dc33b4a0e1c30b471b00c6a7bcd6946de7b` |
| Packaged lockfile | `04515a1d0f6f01f8664fc81fc9d19595d934b9793cc484fcb6bbadae92e9939d` |
| Uncommitted archive on both platforms | `e02c5a6d4d0ba3872e9706c62f7dce5c0197c818166b514285266dfd31ea29c9` |
| macOS release runner | `bc697e6815a7929c445430131026e0641d86234c3fc8a1deefb6ef9bf3327eee` |
| Ubuntu release runner | `3d59bbb15f821ea959b84ca4cbb4a94e8f0d789b11e65af0a40e5439a72d27ba` |

The dependency policy, four target feature checks, formatting, and Clippy with warnings denied passed. The default (13), `host` (28), `network` (51), combined (66), and separate relay (3) suites passed on both platforms. Counts include documentation tests and exclude the optional first echo, protected store, and port 80 checks. The 19 network library and 17 forwarding tests also passed in release mode. All three feature-enabled package builds and the [exact 22-file archive and offline installation](../../ci/package.sh) passed. Only Portchime is publishable. The 14 release policy and seven existing compatibility lab tests also passed on macOS.

The default dependency versions and features matched the base for all four checked targets. The base, default, and network CLI help matched. The network feature uses `socket2` directly to configure TCP options. The dependency was already locked at 0.6.5 with the same features. Tokio 1.50 is the minimum for both zero-linger methods. The lockfile still selects Tokio 1.54.1.

## Throughput and Latency

The [comparison](benchmark.py) alternates the same direct and forwarded TCP fixture, with 30 fresh connections per path for small messages and five 64 MiB transfers per path and direction for throughput. Timing includes setup and ends at download EOF or the complete upload receipt. Both directions verify the entire payload outside the timing interval. The base has no forwarding implementation.

All measured transfers matched and no latency probe timed out. Both peers verified the selected direct IP path and `X25519MLKEM768`. The 50% minimum applies separately to each direction. Rates are median useful MiB/s.

| Route | Direction | Direct TCP | Forward | Share of Direct | Transport Only | Result |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Ubuntu guests | Download | 94.31 | 75.01 | 79.5% | 78.82 | Passed |
| Ubuntu guests | Upload | 117.58 | 93.74 | 79.7% | 87.35 | Passed |
| Ubuntu guests repeat | Download | 98.36 | 83.44 | 84.8% | Not repeated | Passed |
| Ubuntu guests repeat | Upload | 169.35 | 117.68 | 69.5% | Not repeated | Passed |
| Ubuntu loopback | Download | 3,505.10 | 733.33 | 20.9% | 591.37 | Failed |
| Ubuntu loopback | Upload | 3,315.77 | 528.76 | 15.9% | 608.41 | Failed |
| macOS loopback | Download | 6,692.43 | 188.48 | 2.8% | 153.69 | Failed |
| macOS loopback | Upload | 5,462.69 | 172.41 | 3.2% | 158.28 | Failed |

Latency is median / slowest in milliseconds, including connection setup and the two-write request and reply. The socket tests check `TCP_NODELAY` directly because these timings cannot establish its effect on established connections. CPU seconds are client / host process user and system time over each full run, including functional checks for the forward and warm-ups for the diagnostic.

| Route | Direct Latency | Forward Latency | Forward CPU | Transport CPU |
| --- | ---: | ---: | ---: | ---: |
| Ubuntu guests | 1.408 / 1.901 | 2.006 / 2.886 | 6.589 / 5.269 | 6.822 / 6.903 |
| Ubuntu guests repeat | 0.957 / 1.169 | 1.260 / 1.513 | 4.601 / 4.558 | Not repeated |
| Ubuntu loopback | 0.189 / 0.531 | 0.585 / 0.711 | 1.092 / 1.179 | 1.637 / 1.652 |
| macOS loopback | 0.121 / 0.147 | 0.270 / 0.338 | 4.193 / 4.209 | 6.376 / 6.460 |

The Mac reported 33.33% idle CPU before the first guest comparison and 89.49% before the repeat. Both results are retained because the guests share the Mac and the link rates vary. Both guests were shut down before the native comparison. A separate [diagnostic](diagnostic.rs) removed the TCP legs and session frames, used the same transport and payload, and also fell below half of direct TCP on loopback. Its transfer loop and warm-up differ. Treat its rate as a separate measurement, not an upper bound or an estimate of exact forwarding overhead.

An isolated macOS build enabled only the additional `iroh/fast-apple-datapath` feature and its corresponding `noq` and `noq-udp` features. Its SHA-256 was `c98dbab20a63d9150e3278263ba87ca4399c22774b599516555d876a6925553e`. It reached 174.62 MiB/s down and 168.58 MiB/s up (2.8% and 2.4% of its direct control), with transport-only medians of 154.57 and 150.88 MiB/s. The feature compiles support for private Apple calls. The socket state in `noq-udp` 1.7.0 starts with the fast path disabled, and the experiment did not verify use of those calls. There is no demonstrated benefit from changing the production features. The loopback shortfall remains unresolved.

The separate offline CLI benchmark alternated 30 release invocations against a 1,000-service file on macOS. The base median and slowest times were 4.133 and 7.649 ms. The candidate recorded 4.099 and 7.338 ms.

## Reproduction

1. Run the [dependency checks](README.md#local-check) before compilation on each system. The following commands exercise the feature combinations independently, including relay isolation. Use a fresh target directory if moving the checkout between machines because copying timestamps can leave a stale build.

   ```bash
   set -eu
   cargo fmt --all -- --check
   for args in '' '--features host' '--features network' '--features host,network'; do
     cargo clippy --frozen --workspace --all-targets $args -- -D warnings
     cargo test --workspace --frozen $args
   done
   cargo clippy --frozen -p portchime-relay-tests --features relay --all-targets -- -D warnings
   cargo test --frozen -p portchime-relay-tests --features relay
   cargo clippy --frozen -p portchime-forward-lab --features probe --all-targets -- -D warnings
   cargo build --frozen -p portchime-forward-lab --features probe
   python3 -B -m unittest discover -s lab/forward
   PORTCHIME_LAB="$PWD/target/debug/portchime-forward-lab" python3 -B lab/forward/run.py
   PORTCHIME_LAB="$PWD/target/debug/portchime-forward-lab" python3 -B lab/forward/crash.py --ci
   for features in host network host,network; do
     cargo package --frozen --allow-dirty -p portchime --features "$features"
   done
   bash ci/package.sh "$(rustc -vV | sed -n 's/^host: //p')"
   ```

2. Run the release tests to cover both raw QUIC streams and real TCP applications. Use Python 3.13.4 on the Mac and 3.12.3 in the Ubuntu guest to match the recorded probes. The full signal check also tests the inherited ignored interrupt signal. Run the reader and benchmark commands independently so that a failed comparison does not skip the next measurement.

   ```bash
   cargo build --frozen --release -p portchime-forward-lab --features probe
   cargo test --frozen --release --features network --lib --test forward -- --nocapture
   for i in {1..10}; do
     cargo test --frozen --release --features network --test forward \
       abandoned_dials_reset_and_release_all_slots -- --exact --nocapture
   done
   for i in {1..10}; do python3 -Bu lab/forward/capacity.py; done
   (trap '' INT; python3 -Bu lab/forward/crash.py)
   python3 -Bu lab/forward/run.py --crash
   python3 -Bu lab/forward/reader.py
   python3 -Bu lab/forward/run.py --benchmark
   python3 -Bu lab/forward/run.py --transport-only
   ```

3. Use the [two-computer commands](README.md#two-computers) with the test machines' interface addresses and a verified private SSH connection. The guest runs used one release binary with the same digest on both sides. The interruption, throughput, and transport-only modes ran separately.
4. To reproduce the additional macOS experiment, use a temporary target directory so that the measured release runner cannot be overwritten. The feature is absent from the candidate manifests.

   ```bash
   cargo deny --locked --all-features --features iroh/fast-apple-datapath \
     --config ci/deny.toml check advisories licenses sources
   work=$(mktemp -d)
   cargo build --release --frozen -p portchime-forward-lab \
     --features probe,iroh/fast-apple-datapath --target-dir "$work"
   PORTCHIME_LAB="$work/release/portchime-forward-lab" python3 -Bu lab/forward/run.py --benchmark
   PORTCHIME_LAB="$work/release/portchime-forward-lab" python3 -Bu lab/forward/run.py --transport-only
   ```

## Remaining Decisions

- The prototype retains the existing empty `Invalid` reply for malformed frames, unsupported operations, and request timeouts because the session version defines no distinct timeout or unsupported status. Only malformed frames count towards connection closure. Unsupported operations do not gain service access. Separate rate limits for sustained unsupported traffic need a policy that preserves optional operation compatibility.
- The unstable Rust API remains callable under `network`. Only the unpublished runner creates disposable trust. A separate public API or feature decision belongs with persistent grants and their callers. The installed CLI does not expose the lab.
- The forwarding limit does not change the route timeout or the four-connection ceiling. Repeated process loss can occupy connection slots until the transport detects the loss. Shortening that timer without testing quiet and changing routes could interrupt real sessions.
- Verification on two physical computers, a route change, hosted CI, the hosted release workflow, a real application such as stock T3, and human interaction sign-off remain open. Neither the guest results nor a passing functional check changes the throughput requirement.
