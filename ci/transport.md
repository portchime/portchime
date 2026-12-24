# Transport Policy Verification

The P02 checks exercise Portchime's opt-in `network` feature with disposable identities, a direct IPv4 loopback route, and a private HTTPS relay.

## Test Environment

The 13 December 2026 runs used the same source tree on macOS 27.0.1 (Apple M2 Pro) and Ubuntu 24.04.5 (an ARM64 virtual machine on the same Mac with five virtual CPUs and 5 GiB of memory). Both used Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`.

| Input | Revision or SHA-256 |
| --- | --- |
| Clean `main` | `46771acaf7c8e4a8a0cd2e66c3b418d2ba414f9a` |
| Baseline lockfile | `d476ce6d3bb15a15373458e5c08f517eb5a4bcfd0c6e26e358cc321d45b5232c` |
| Candidate Git tree (excludes this report) | `416c28a44f533ae6ff6942f3d5002fda417a0498` |
| Candidate lockfile | `05daba8a39063294db7601bfd8bd3a2e01d4c7722a4c2ae1d68b3537fc92bc25` |
| Packaged lockfile | `7e4c2686361ec4a74ef7d60bf1827d1510a0bfe81d7f0852ee9265d5a655d804` |

The approved one-time Cargo age exception covers `iroh`, `iroh-base`, `iroh-dns`, and `iroh-relay` 1.7.0, and `rustls` 0.23.49. The tested combination also includes `noq` 1.7.0 and AWS-LC (`aws-lc-rs` 1.19.0). Before compilation, Cargo resolved three other dependencies under the normal age policy - `keccak` 0.2.3 to 0.2.2, `ml-kem` 0.3.8 to 0.3.7, and `module-lattice` 0.2.7 to 0.2.6. The repository retains its three-day minimum age.

The [dependency policy](deny.toml) allows additional licenses for specific crates and covers the same Linux and macOS targets as the [feature check](features.sh), as well as the Android app. The initial scan of every target also found [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) through the Windows dependencies of `netwatch` 0.20.3. Note that the policy reports this advisory if `chrono` becomes active on a supported target, including in tests.

The [relay fixture](relay/Cargo.toml) is an unpublished workspace member. Its separate feature prevents Cargo from enabling the relay server and a second TLS provider in the default and network test suites. Cargo excludes the fixture and its server-only dependencies from the packaged lockfile. The packaged and workspace production graphs matched.

## Reproduction

1. Fetch the lockfile dependencies, then check the graph before building so that the native compiler, build scripts, and procedural macros only run after the dependency checks pass.

   ```sh
   cargo fetch --locked
   cargo deny --locked --all-features --config ci/deny.toml check advisories licenses sources
   bash ci/features.sh
   ```

2. Run each suite separately so that the direct tests use the production Iroh, iroh-relay, noq, and rustls features. Both platforms passed formatting, Clippy, 12 default tests, 23 network-enabled tests, three relay tests, and 14 release policy tests. The network-enabled count includes the default tests. The two optional checks below run separately.

   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --frozen -- -D warnings
   cargo test --workspace --frozen
   cargo clippy --workspace --all-targets --frozen --features network -- -D warnings
   cargo test --workspace --frozen --features network
   cargo clippy --frozen -p portchime-relay-tests --features relay --all-targets -- -D warnings
   cargo test --frozen -p portchime-relay-tests --features relay
   cargo test --release --frozen -p portchime --features network --test transport
   cargo test --release --frozen -p portchime-relay-tests --features relay
   python3 -B -m unittest discover -s ci
   ```

3. Verify both packaged builds offline so that a missing source file or feature declaration fails before release. The CLI archive passed on both native ARM64 targets. The Linux x86-64 musl CLI also passed under `qemu-x86_64` using Rust's bundled linker. Note that the local network build ran on ARM64 only. Hosted CI remains open.

   ```sh
   bash ci/package.sh "$(rustc -vV | sed -n 's/^host: //p')"
   cargo package --frozen --allow-dirty -p portchime --features network
   ```

4. Compare the default production dependencies with clean `main` to check for changes to crate versions and features. Run the following command at each revision for each target in [features.sh](features.sh). Exclude the root package line because Cargo prints the local checkout path. The resulting lists matched on all four targets. CI also checks the [default package names](offline-dependencies.txt) and exact transport features so that a dependency change requires review.

   ```sh
   cargo tree --frozen -p portchime --target "$target" --edges normal,build \
     --prefix none --format '{p} {f}' | grep -v '^portchime v' | LC_ALL=C sort -u
   ```

## Live Results

The [direct tests](../crates/portchime/tests/transport.rs) and [relay tests](relay/relay.rs) passed in debug and release builds on both platforms. The echo tests verify both peer keys, the negotiated peer group, the application protocol, the selected paths, and five echoed bytes. Relay-only endpoints have no IP transports. An independent TLS connection checks the group offered by each relay listener because the peer handshake cannot establish the outer TLS group.

| Case | Observation |
| --- | --- |
| Portchime direct and forced relay | Both peers selected the expected path and negotiated `X25519MLKEM768` and `portchime/session/1`. Both echoes passed. |
| Stream credit after admission | The client held 32 open bidirectional streams. A 33rd stream, a host-initiated stream, and both unidirectional opens remained blocked. |
| Stalled handshake | A loopback proxy forwarded the first client datagram and withheld the server reply. The pinned client connected within two seconds and echoed successfully. The same test timed out before concurrent admission. |
| X25519-only client or server | Both roles failed the direct TLS handshake. The classical client also reached a compatible relay and failed the inner peer handshake. No application connection was returned. |
| Incorrect host key or unsupported protocol | Handshake failure before either side obtained a usable connection. |
| Unknown client key | Direct and relayed clients received no bidirectional credit updates and sent zero stream frames. A retained host handle independently showed zero received stream frames and zero credit updates on denial. A trusted client echoed on each route. |
| X25519-only HTTPS relay | A compatible pair echoed over that listener with a hybrid peer handshake. Portchime reported a TLS rejection and the waiting host received no incoming connection. |
| Incorrect relay trust root | Certificate verification failed before peer connection. |
| Resumed client | With the second handshake held, a permissive host allowed five early bytes. With Portchime, each stream open remained blocked during its 150 ms observation window, datagrams were disabled, and zero stream frames arrived before admission. The resumed connection then echoed normally. A Portchime client obtained no early handle. |

The endpoint permits up to eight concurrent handshakes so that one stalled peer cannot block the next attempt. Excess attempts are refused while all slots are occupied. Note that this bounds the work Portchime starts. Iroh still owns the queue of incoming packets. The tests cover normal QUIC clients, including resumption, and do not simulate a peer that violates QUIC flow control.

A relay timeout alone cannot identify a TLS failure. If Iroh still reports an empty relay status after three seconds, Portchime makes one bounded TLS probe using the endpoint's provider and trust roots. The diagnostic distinguishes certificate and TLS failures from unavailability. Only the test listener configuration establishes which group was offered.

### Relay Probe Control

Iroh's default captive portal check contacts the relay host over HTTP on port 80. Portchime disables that check and retains the HTTPS probes needed to select the configured relay. Port mapping is also disabled explicitly because another dependency can enable Iroh's port mapping feature.

The [optional test](relay/relay.rs) requires an isolated IPv4 loopback interface with port 80 available to the test process. Run the following command in that environment. The test fails on any HTTP connection attempt during a forced relay TLS failure.

```sh
cargo test --frozen -p portchime-relay-tests --features relay \
  relay_failure_does_not_probe_cleartext_http -- --ignored --exact
```

In a disposable Linux network namespace, a control build with the captive portal check enabled triggered the listener. The candidate received a TLS rejection without a connection to port 80. Build the control and candidate in separate target directories because Cargo can reuse the same binary path for both source trees. The original manual control also observed three HTTP requests during the forced echo and certificate test before disabling the probe, and zero afterward.

## Bind to First Echo

Clean `main` has no transport. The control uses a bare Iroh pair restricted to the same hybrid group with 32 bidirectional streams available at bind. Portchime grants that credit after verifying the completed handshake. Each release run discards one warm-up pair per implementation, then alternates 30 fresh pairs per implementation so that initialization does not inflate the first control sample. Timing starts before the first bind and ends after byte equality, excluding key generation, compilation, and shutdown. A timeout fails the test.

```sh
cargo test --release --frozen --features network --test transport compare_first_echo -- --ignored --exact --nocapture
```

| Platform | Iroh Median / Slowest | Portchime Median / Slowest | Timeouts |
| --- | --- | --- | --- |
| macOS | 7.573 / 7.832 ms | 7.587 / 8.283 ms | 0 |
| Ubuntu VM | 2.614 / 3.331 ms | 2.609 / 2.879 ms | 0 |

The Portchime median was 0.014 ms higher on macOS and 0.005 ms lower on Linux. Both passed the proposed 100 ms limit. Run this check separately on an idle machine because concurrent builds can affect loopback timing.

The default macOS build retained the baseline production dependency tree, CLI help, and version. Running `python3 ci/benchmark.py BASELINE_EXE CANDIDATE_EXE` with both release binaries on the 1,000-service catalog gave medians of 4.058 and 4.041 ms and slowest results of 9.916 and 110.359 ms, respectively (30 runs each, no timeouts). The initial standalone baseline had a 4.043 ms median and a 111.310 ms slowest result. The CLI check applies its limit to the median.

Note that these checks cover application stream admission on isolated endpoints. TCP forwarding and target accept counts remain open for P03.
