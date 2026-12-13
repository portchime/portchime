# Pairing Verification

Portchime pairs two protected profiles over a direct connection so that the owner can recognize a device before granting access to any service.

Pairing requires both `host` and `network`. The default CLI remains offline. The host accepts one invitation at a time and the client uses its own profile so that joining requires neither a service configuration nor a running host on the client. Note that this build has no command to list, grant, forward, or revoke services.

The first activation migrates the database to schema version 3 in the same transaction as catalog reconciliation. The peer table stores only the full public key, local label, and approval time. Host profiles retain their canonical configuration path. Client profiles use an empty configuration binding so that a join cannot repurpose a host profile. Note that a build which understands only schema versions 1 and 2 will refuse to open the migrated database.

## Operator Check

1. Use two disposable macOS or Linux environments with unlocked test key stores. Run the following commands in the checkout before compiling so that dependency changes are checked before any build script runs. Linux requires the D-Bus and OpenSSL development packages and a persistent Secret Service collection on a private session bus.

   ```sh
   cargo fetch --locked
   cargo deny --locked --all-features --config ci/deny.toml check advisories licenses sources
   bash ci/features.sh
   cargo build --release --frozen -p portchime --features host,network
   ```

2. Put the resulting executable on the test path on each computer. On the host, create a private working directory, start a disposable loopback TCP listener, and use its actual address in the sample configuration so that the fixture can count unexpected connections. Run setup once to create the protected host identity. Leave the host running in the foreground.

   ```sh
   portchime init
   # Set web to the test listener in portchime.yaml.
   portchime --profile ./server host setup
   portchime --profile ./server host run
   ```

3. From a second host terminal in the same directory, issue an invitation. Use the host's local IP address on the private test link so the client can reach the ephemeral UDP port. The examples use the two test guest addresses. Both commands default to IPv4 loopback for a single-computer test.

   ```sh
   portchime --profile ./server pair invite --bind 10.73.5.1
   ```

   The terminal displays a QR code and the same invitation as text. Allow 80 columns and 40 rows so that the entire QR code fits on the screen. Treat both as secrets because another person can consume the invitation. Keep the terminal private and exclude its scrollback from logs and screenshots. Note that invitations expire after two minutes. The host keeps pending state in memory and rejects a claim or approval when either its monotonic deadline or its wall-clock expiration passes. This prevents a backward clock change or a paused monotonic clock during sleep from extending the normal window. A slow client clock can shorten the usable window on the host side, so the client caps its own wait at two minutes. If the client reports expiration or a clock discrepancy, check both clocks before issuing another invitation.

4. On the client, specify the expected host address separately so an invitation cannot redirect the client to another address. Scan the QR with a local reader or transfer its text privately. Enter the text only at the hidden prompt. Use `--create-profile` once because a retry must retain the original key.

   ```sh
   portchime --profile ./client pair join --create-profile --bind 10.73.5.2 --host 10.73.5.1 --label laptop
   ```

   Note that the CLI reads from the controlling terminal. It has no camera integration. If the default profile already belongs to a host, choose a separate directory with `--profile` because the host profile is bound to its configuration.

5. On the host, request the comparison for the single claimant. Compare all eight hexadecimal digits on the two screens. If they match, enter the code shown on the other screen at each hidden prompt. The space between the two groups is optional. A pasted `yes` cannot approve a claim. A label identifies a local record only. The authenticated public key identifies the device.

   ```sh
   portchime --profile ./server pair approve --label phone
   ```

   Both terminals should report `Paired. No services granted.` Check the listener for zero accepts. After stopping the host, verify one peer on each side by comparing each saved public key with the opposite profile in the fixture. Keep the keys out of the report.

## Denial, Interruption, and Recovery

- **Abandoned approval** - Interrupt `pair approve` before the client joins. The owner can run it again against the same invitation. Once a client claims the invitation, closing either prompt consumes the claim so that it cannot be transferred to another connection.
- **Mismatch** - Press Enter on either device. Neither side should save trust. Use `pair cancel` on the host to withdraw an outstanding invitation without approving it.
- **Replay** - Repeat the join using a consumed invitation. Restart the host while a different comparison is pending and repeat with that invitation. Neither attempt should add a peer. Note that a crashed host cannot send a close packet, so the client may have to wait for a timeout.
- **Replacement** - Create another client profile and repeat the ceremony using the original host-side label. The host must reject the replacement so a name cannot transfer trust to a different key.
- **Interrupted completion** - The host commits first. Once committed, the owner sees that the host saved the peer even if the completion message or the client's report is lost. A late `pair cancel` cannot undo that write. If the owner process loses its administration connection before receiving the commit result, it reports an unknown outcome. If its reply is lost or the client cannot save it, the client reports incomplete pairing. Check storage, obtain a fresh invitation, and repeat both comparisons using the same profiles and labels (omit `--create-profile`). Matching an existing key and label preserves the original grant-free entry. A new key or name cannot overwrite it.

### macOS Client Recovery

An executable change can require permission to read the original Keychain entry. Ordinary joins suppress the system dialog. The retry flag applies only to an existing client profile so that an upgrade cannot silently create a replacement identity.

1. On a designated test Mac, select a disposable unlocked Keychain with `PORTCHIME_KEYCHAIN` and pair a client with a verified build so the fixture can record its public key privately.
2. Replace the executable with a different trusted build. Try another invitation without `--create-profile` and verify that a denied read recommends the client command. After checking the executable, retry with a fresh invitation and the same profile.

   ```sh
   portchime --profile ./client pair join --allow-keychain-prompt --bind 10.73.5.2 --host 10.73.5.1 --label laptop
   ```

3. Decline the system prompt, then repeat and approve it. Verify that denial leaves both records unchanged and that approval recovers the original key. Lock the disposable Keychain and repeat to check that the flag cannot unlock it. Note that the system dialog and lock steps remain manual.

## Protocol and Regression Checks

The one-use invitation contains the version byte, 32-byte host key, 16-byte ID, 32-byte independent secret, eight-byte expiration (Unix seconds), address family, 16 address bytes (IPv4 padded on the right with zeros), and two-byte port. Integers use network byte order. The QR and manual entry use unpadded URL-safe Base64 so that the decoder can require exactly 144 characters.

The pairing listener advertises only `portchime/pair/1`. P02's restricted builder starts with zero stream credit. After the completed hybrid handshake the host admits a single bidirectional stream per eligible connection and reserves the invitation for the first valid claim. The host limits pending handshakes and simultaneous claim reads to eight each, allows three claim reads per authenticated key, and times out a read after five seconds. An initial budget of 32 handshakes refills at one per second after exhaustion so that new traffic cannot end the invitation or cancel work in progress. Note that traffic can still delay a new handshake.

The claim contains only the ID and secret. The host sends Ready (`01`), then the client sends Confirm (`02`) and finishes its stream. Both sides derive the same comparison from the TLS exporter, the version, the invitation ID, and the ordered host and client keys. The code entered at each prompt is checked locally. No comparison value, label, destination, or grant crosses the network.

| Event | Owner Result |
| --- | --- |
| Decline, cancellation, expiry, or disconnect before the write | No peer added. A host refusal uses application close code `0x10` so that the client can distinguish a refusal from a lost reply. |
| Both approvals and durable host write | The owner socket receives the saved result before the host sends Complete (`03`) and finishes its stream. The invitation deadline no longer governs this write. |
| No acknowledgment of Complete | The host saved the peer. Delivery and client persistence are unconfirmed. |
| QUIC acknowledgment only | The host saved the peer and the transport delivered Complete. The client's write remains unconfirmed. |
| Client application close after processing Complete | `0x11` reports a successful client write and `0x12` reports a storage failure. A report is the peer's assertion about its own storage. |

The host waits up to three seconds for the report so a missing client cannot hold the invitation open. Stopping or cancelling during this wait preserves the host record. Note that these close codes are specific to this pairing implementation. They do not change the comparison exporter, its context, the displayed 32 bits, or the session protocol.

1. Run the [contribution checks](../CONTRIBUTING.md#testing) with the default features and repeat Clippy and the Rust tests with `--features host`, `--features network`, and `--features host,network` separately so a combined build cannot hide a missing dependency.
2. Run the [protocol vectors](../crates/portchime/src/protocol/pairing.rs), [two-profile tests](../crates/portchime/src/host/pairing_tests.rs), and [terminal tests](../crates/portchime/tests/pairing.rs) as part of the combined suite. The profile tests supply in-memory seeds so that running CI cannot add entries to the developer's key store.
3. On Linux, install `dbus-daemon` and `gnome-keyring`, then run `python3 -B ci/pairing.py target/release/portchime` after the combined build. The [CLI fixture](pairing.py) starts its own session bus and disposable login collection. It exercises private pseudo-terminals, checks redirected output and echo restoration, and inspects both databases after restart so an incorrect success message cannot pass the test.
4. Run the release probe on an idle machine to exclude build time and the operator's response. It alternates 30 fresh P02 handshakes with 30 new invitations after one warmup per case. The comparison starts before binding the endpoints and ends when both formatted codes are available to the prompts. A timeout or more than 500 ms of additional median latency fails the probe.

   ```sh
   cargo test --release --frozen -p portchime --features host,network \
     --lib compare_code_display -- --ignored --nocapture
   ```

## Local Results

The 13 December 2026 checks used the uncommitted changes on `d17c5b466af15264b6f75e2f0213beb756015841`, Portchime `0.1.0-alpha.3`, Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`. The workspace lockfile SHA-256 was `8655eba043edd021a7c1a2af193abf41c23b267c97a16b1b9d3ce1a22c291101`. The packaged lockfile SHA-256 was `d4aa7bf20ea5f8ba6c1623e4b65b55a67e4674f97fd47acccfe1be0a7b73b2f7`.

- **Builds** - On both systems the default, host-only, and network-only suites passed 13, 30, and 24 tests, respectively. The combined suite passed 66 tests on macOS and 64 on Linux (two additional macOS Keychain retry checks). Formatting, Clippy with warnings denied, three relay tests, and 14 release policy tests passed on both platforms. The local invitation codec uses Base64, QR encoding, and constant-time comparison in the host layer. Weak Cargo dependency features request Tokio signal support and nix terminal and process support only for the combined CLI. The host-only dependency warnings are gone.
- **Dependency and package checks** - The all-feature advisory, license, source, and dependency graph checks passed before the builds. The local Cargo registry index dates `qrcode` 0.15.0 to 19 November 2026. The normal three-day age policy remained enabled. The macOS archive check matched all 27 paths, verified the optional builds, and installed the default CLI offline. Linux installed the same unpacked crate offline with both features and passed the CLI fixture. The combined archive SHA-256 was `c0aa60f64faa9101447a7ed319ebdba368be504e6e13d050f47036555ff99823`.
- **macOS** - macOS 27.0.1 (Apple M2 Pro) used in-memory test seeds, real QUIC, the owner socket, and SQLite. The retry tests injected a Keychain denial, checked that the client could reopen its original identity, rejected a substituted key, and checked the mutually exclusive CLI options. No personal Keychain was used.
- **Linux** - Two Ubuntu 24.04.5 ARM64 guests ran the release CLI with separate GNOME Keyring 46.1 collections, D-Bus sessions, and private pseudo-terminals. UDP crossed a private virtual link on one Mac. The client rejected a blind `yes`. Killing the host after a claim preserved both identities without creating trust. A separate claim expired on both displays after 120.3 seconds, including setup and process exit. The old invitations and a replacement key under the original label failed. The successful retry saved reciprocal keys with zero grants and zero target accepts.

### Review Reproductions

The three saved review probes ran in disposable copies before and after the fixes. The test logs below are summarized to exclude invitation material, comparison values, and public keys.

| Probe | Before | After |
| --- | --- | --- |
| Cancel after commit with the client frozen | The owner saw an interruption or decline while the database held one peer. | The owner saw a saved host record with delivery and client save unconfirmed. Cancellation reported that the peer was already saved. |
| 33 wrong-key handshakes | The invitation ended and the valid client could not connect. | The owner continued waiting and the valid client reached comparison. |
| Abandon approval before a claim | A second approval could not attach. | The next prompt could wait for the client, and the owner could approve the valid claim. |

To repeat the first case across guests, send the correct code on the client, suspend only that process after Confirm reaches the host, and enter the correct code on the host. Run `pair cancel` from another terminal after the write. Repeat with `host stop`. Both runs reported the host save and an unconfirmed client. After restarting the host the fixture found exactly one grant-free peer. A fresh invitation with the original profiles and labels completed the client write. The Rust tests also cover an acknowledgment without a client report, expiry before and after commit, a lost Complete, write failures on either device, and withdrawal of a pending confirmation.

### Time to Display Both Codes

The base revision has no pairing command, so the control uses the existing P02 endpoint API in the same release test binary. All 30 attempts per case completed over IPv4 loopback with the profiles already unlocked.

| Platform | Handshake Median | Handshake Slowest | Both Codes Median | Both Codes Slowest | Additional Median |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS | 9.880 ms | 17.261 ms | 10.601 ms | 23.355 ms | 0.721 ms |
| Ubuntu guest | 2.467 ms | 2.807 ms | 2.960 ms | 3.920 ms | 0.493 ms |

A separate Ubuntu loopback check timed the release CLI from submitting the invitation to observing both confirmation prompts. Across 30 attempts after a warmup, the median was 63.419 ms and the slowest was 121.355 ms. That measurement includes loading the client identity and polling terminal input. It excludes scanning, typing, and comparison.

## Open Checks and Integration

- **Verification** - The two guests share one physical Mac. Independent hardware, actual suspend and clock changes, interactive macOS Keychain approval across builds, human interaction review, and hosted CI remain open. The automated checks model clock skew and sleep with separate time inputs. The physical laptop's settings were left alone.
- **Comparison** - Entering the other screen's code prevents blind approval with `yes`, although software cannot verify which display the user read. The vectors check ordered inputs and exporter formatting. Independent cryptographic review and comparison against a different TLS stack remain open. The review raised a possible attack involving invitation substitution and the 32-bit display. Neither its feasibility nor its cost was established. Changing the comparison or adding a commitment step requires a separate protocol decision.
- **P03** - Keep one network-gated `mod protocol` beside `mod config` and retain both child modules. P03 owns the crate visibility of `SESSION` and `STREAM_LIMIT`. Pairing retains its own ALPN and one-stream limit. Reconcile the test targets, Tokio features, lockfile, and sorted package entries. Run the network-only lab and the combined matrix after integration. The combined checks still need to be required in branch protection.
- **P06** - P05 has one temporary listener for the active invitation. Before accepting paired sessions, decide how a single policy owner will share the identity, database, and endpoint across both protocols. A peer record contains no reconnect route. Select an explicitly approved route before reconnecting. Preserve the client configuration binding during migration and handle stale labels through the planned unpair operation.
