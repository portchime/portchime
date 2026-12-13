# Pairing Verification

Portchime pairs two protected profiles over a direct connection so that the owner can recognize a device before granting access to any service.

Pairing requires both `host` and `network`. The default CLI remains offline. The host accepts one invitation at a time and the client uses its own profile so that joining requires neither a service configuration nor a running host on the client. Note that this build has no command to list, grant, forward, or revoke services.

## Profile Migration and Recovery

The first successful activation upgrades the profile database to schema version 3. This runs after the protected identity and profile binding have been verified, even in a host-only build. A host can therefore upgrade its database on `host run` before anyone requests an invitation. The offline configuration commands do not open the profile.

| Starting Profile | Effect of Activation |
| --- | --- |
| Version 1 (setup only) | Creates the service catalog and peer table in one transaction. The host populates the catalog from its validated configuration. A client profile has an empty configuration binding and no services. |
| Version 2 (existing catalog) | Adds the peer table and reconciles the catalog. Unchanged services retain their IDs, destinations, and revisions. Normal reconciliation still increments the revision for a changed destination and retires a removed service. |
| Version 3 | Reuses committed records. The stored public key must still match the protected identity. |

Both upgrades retain the profile ID, public key, protected key reference, directory, and configuration binding. The peer table starts empty. Each approved pairing records the peer key, local label, and approval time with zero grants.

**A build that supports only versions 1 and 2 cannot reopen an upgraded profile.** The database version and the CLI package version are independent.

1. To test without upgrading the working profile, select a separate `--profile` directory and a disposable key store before setup. Use a separate configuration for the test host so the working catalog is unaffected.
2. If startup fails, keep the profile and its original key store intact. Check the configuration, permissions, storage, and key store, then retry with a compatible build. An interrupted transaction leaves either the prior database or the committed migration. Do not assume a failed startup means the migration was rolled back.
3. If the protected key is lost or the integrity of the stored trust is uncertain, create a separate profile and identity and pair again. Do not lower the schema version or restore an older trust database to make a downgrade work. An older copy could reintroduce a peer that should no longer be trusted.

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

5. On the host, request the comparison for the single claimant. Compare all eight digits on both screens. Only if they match, type the client’s code into the host terminal and the host’s code into the client terminal. Both prompts hide input. Press Enter on a blank line to cancel. The space between the two groups is optional. A pasted `yes` cannot approve a claim. A label identifies a local record only. The authenticated public key identifies the device.

   ```sh
   portchime --profile ./server pair approve --label phone
   ```

   Both terminals should report `Paired. No services granted.` Check the listener for zero accepts. After stopping the host, verify one peer on each side by comparing each saved public key with the opposite profile in the fixture. Keep the keys out of the report.

## Denial, Interruption, and Recovery

- **Abandoned approval** - Interrupt `pair approve` before the client joins. The owner can run it again against the same invitation. Once a client claims the invitation, closing either prompt consumes the claim so that it cannot be transferred to another connection.
- **Failed setup** - If binding or setup fails before the host issues an invitation, `pair approve` and `pair cancel` report no pending invitation. Check the address and issue a fresh invitation. A previous peer record remains intact.
- **Expiry** - Let the invitation expire before a claim, while comparing, and after the client confirms first. A host deadline before the write prevents a new pairing. If the client's own deadline expires after sending Confirm, it reports expiry and an unconfirmed host save because the host may already have committed. Check the host's result. Verify both clocks if the client reports a discrepancy.
- **Mismatch or cancellation** - A wrong code declines the request. A blank line cancels it. Use `pair cancel` to withdraw the active invitation from another owner terminal. After an invitation ends, repeating that command reports the last outcome until another invitation or host restart. It cannot reverse a saved pairing.
- **Disconnect** - Dropping a client comparison or its pending confirmation queues a close on the original runtime and releases the profile lock. Await `cancel()` before shutting down the runtime so that the close can drain. If the runtime stops immediately or the connection disappears, the host may briefly show a code until the idle timeout. A code alone cannot save a peer.
- **Claim refused** - A wrong secret, a competing claim, and an exhausted claim limit receive the same refusal. A later connection is refused before a new claim can begin. A connection failure alone cannot establish that the invitation is spent. Check the address and whether the host is still waiting.
- **Replay** - Repeat the join using a consumed invitation. Restart the host while a different comparison is pending and repeat with that invitation. Neither attempt should add a peer. Note that a crashed host cannot send a close packet, so the client may have to wait for a timeout.
- **Replacement** - Create another client profile and repeat the ceremony using the original host-side label. The host must reject the replacement so a name cannot transfer trust to a different key.
- **Interrupted completion** - The host saves first. If the owner socket closes before the result arrives, the host write is unknown. A late cancellation cannot undo a committed record. Use the following recovery procedure to avoid replacing a trusted key.

### Recovering an Incomplete Pairing

1. Resume the original client and check its result first because it can process a buffered Complete even after a late cancellation or host shutdown. If the client reports success, no new invitation is needed.
2. If the client reports incomplete pairing, check storage on both devices and keep the original profiles. The host may already have saved the peer with zero grants.
3. Issue a fresh invitation and repeat both confirmations with the same protected identities and the same local labels. Omit `--create-profile` to reuse the client key. An exact retry keeps the original host record and approval time. A different key or label cannot overwrite it. No retry restores grants.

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

The pairing listener advertises only `portchime/pair/1`. The restricted endpoint starts with zero stream credit. The host requires a validated return address before spending a handshake attempt or occupying one of eight pending handshake slots. QUIC Retry establishes a return path. It cannot authenticate a peer. After the completed hybrid handshake the host admits a single bidirectional stream per eligible connection and reserves the invitation for the first valid claim. The host limits simultaneous claim reads to eight, allows three attempts per authenticated key, and times out each read after five seconds. A validated pairing handshake has five seconds to finish. The initial burst permits 32 attempts. After exhaustion, one attempt per second can no longer keep all eight slots occupied with unfinished handshakes. A burst of validated connections can still delay a legitimate client. After a successful claim the host aborts pending handshakes and refuses new arrivals until the endpoint closes. The session protocol keeps its own handshake policy.

The claim contains only the ID and secret. The host sends Ready (`01`), then the client sends Confirm (`02`) and finishes its stream. The code entered at each prompt is checked locally. No comparison value, label, destination, or grant crosses the network.

### Comparison Code

Both endpoints request **exactly four output bytes** from the completed TLS exporter with label `EXPORTER-portchime-compare-v1`. The 81-byte context concatenates the version byte (`0x01`), 16-byte invitation ID, 32-byte host public key, and 32-byte client public key, in that order. Display the four bytes in order as two groups of four uppercase hexadecimal digits separated by one space, preserving leading zeros. The requested length is part of the TLS derivation. A 32-byte request truncated to four bytes can therefore give a different code.

The [independent vectors](../crates/portchime/src/protocol/pairing.rs) use synthetic inputs and check both key orders. The expected codes remain `0EC0 4B11` and `EFCA A5D4`. Each differs from the first four bytes of the corresponding 32-byte export.

### Pairing Outcomes

| Event | Owner Result |
| --- | --- |
| Unaccepted claim | An authenticated claim refusal uses `0x16` without identifying which admission check failed. |
| Decline, cancellation, expiry, or disconnect before the write | No peer added. Application close codes identify refusal (`0x10`), expiry (`0x13`), cancellation (`0x14`), or a lost connection (`0x15`) when the reason is available. A missing response after confirmation can leave the host write unknown. |
| Both approvals and durable host write | The owner socket receives the saved result before the host sends Complete (`03`) and finishes its stream. The invitation deadline no longer governs this write. |
| No acknowledgment of Complete | The host saved the peer. Delivery and client persistence are unconfirmed. |
| QUIC acknowledgment only | The host saved the peer and the transport delivered Complete. The client's write remains unconfirmed. |
| Client application close after processing Complete | `0x11` reports a successful client write and `0x12` reports a storage failure. A report is the peer's assertion about its own storage. |

After committing, the host gives Complete and its stream finish a bounded write opportunity before observing cancellation. It waits up to three seconds for a report. Cancellation shortens that wait to a final 250 ms so QUIC can drain the buffered response without holding up the owner socket. Stopping or cancelling preserves the host record. Note that these close codes are specific to this pairing implementation. They do not change the comparison exporter, its context, the displayed 32 bits, or the session protocol.

1. Run the [contribution checks](../CONTRIBUTING.md#testing) with the default features and repeat Clippy and the Rust tests with `--features host`, `--features network`, and `--features host,network` separately so a combined build cannot hide a missing dependency.
2. Run the [protocol vectors](../crates/portchime/src/protocol/pairing.rs), [two-profile tests](../crates/portchime/src/host/pairing_tests.rs), and [terminal tests](../crates/portchime/tests/pairing.rs) as part of the combined suite. The profile tests supply in-memory seeds so that running CI cannot add entries to the developer's key store.
3. On Linux, install `dbus-daemon` and `gnome-keyring`, then run `python3 -B ci/pairing.py target/release/portchime` after the combined build. The [CLI fixture](pairing.py) starts its own session bus and disposable login collection. It exercises private pseudo-terminals, checks redirected output and echo restoration, and inspects both databases after restart so an incorrect success message cannot pass the test.
4. Run the release probe on an idle machine to exclude build time and the operator's response. It alternates 30 fresh P02 handshakes with 30 new invitations after one warmup per case. The comparison starts before binding the endpoints and ends when both formatted codes are available to the prompts. A timeout or more than 500 ms of additional median latency fails the probe.

   ```sh
   cargo test --release --frozen -p portchime --features host,network \
     --lib compare_code_display -- --ignored --nocapture
   ```

## Local Results

The 13 December 2026 checks used the follow-up to `845ef51a2f8ffcba00dd1e853c55f1d01164de33`, Portchime `0.1.0-alpha.3`, Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`. The workspace lockfile SHA-256 was `8655eba043edd021a7c1a2af193abf41c23b267c97a16b1b9d3ce1a22c291101`. The packaged lockfile SHA-256 was `d4aa7bf20ea5f8ba6c1623e4b65b55a67e4674f97fd47acccfe1be0a7b73b2f7`.

- **Builds** - On both systems the default, host-only, and network-only suites passed 13, 31, and 24 tests, respectively. The combined suite passed 79 tests on macOS and 77 on Linux (two additional macOS Keychain retry checks). Formatting, Clippy with warnings denied, three relay tests, and 14 release policy tests passed on both platforms. The local invitation codec uses Base64, QR encoding, and constant-time comparison in the host layer. Weak Cargo dependency features request Tokio signal support and nix terminal and process support only for the combined CLI. The host-only dependency warnings are gone.
- **Dependency and package checks** - The all-feature advisory, license, source, and dependency graph checks passed before the builds. The local Cargo registry index dates `qrcode` 0.15.0 to 19 November 2026. The normal three-day age policy remained enabled. The macOS archive check matched all 27 paths, verified the optional builds, and installed the default CLI offline. Linux installed both the default and combined builds from the unpacked crate offline. The default CLI passed the configuration smoke test and the combined CLI passed the pairing fixture. The tested archive SHA-256 was `7673339d29c6c1b9a04c646fed65fef8721f735f84d46fbb7c0f7a004f42fd1c` (local package before commit).
- **macOS** - On macOS 27.0.1 (Apple M2 Pro), Rust tests used in-memory identities with real QUIC, SQLite, and local administration. A separate scratch build used disposable seed files in place of the macOS key store for real CLI processes. Only that scratch copy used files for seeds. No personal Keychain was opened. The retry tests used a simulated denial.
- **Linux** - An Ubuntu 24.04.5 ARM64 guest on the same Mac ran the real CLI over IPv4 loopback with private D-Bus sessions, disposable GNOME Keyring collections, and separate pseudo-terminals. The debug, release, and unpacked combined builds passed the CLI fixture. It checks the actual prompts, hidden input, failed setup, repeated commands, suspended-client recovery, and unchanged peer keys, labels, and approval times across retry and restart. No TCP connection reached the target.
- **Migration** - Both platforms passed the v1 and v2 activation, identity, and catalog tests. The earlier migration check used host revision `d17c5b466af15264b6f75e2f0213beb756015841` to create v1 and v2 profiles. That older binary refused the v3 databases after upgrade. This follow-up does not change the schema.

### Review Reproductions

The saved probes reproduced both reporting defects on the reviewed revision on macOS and Linux. The shortened deadline test sets only the client deadline to one second so the result does not depend on clock alignment. A loopback fixture withholds replies after comparison to exercise a host commit that the client cannot observe.

| Exercise | Observed Result |
| --- | --- |
| Confirm first on the client and let its deadline expire | On the reviewed revision the owner reported connection loss. The candidate reported expiry on both screens. The client retained the unconfirmed-write warning. Without host approval neither database gained a peer. With a host commit and a withheld reply the host retained one peer and the client retained none. Later approval and cancellation requests agreed with the host record in each case. |
| Repeat the client-first case at the normal two-minute deadline | Three staggered macOS runs and one Linux run reported expiry on both screens and saved no peer. Repeated cancellation reported expiry. |
| Fail binding before issuance | The original commands reported an unknown save. Both subsequent commands now report no pending invitation, including after a previous success. A new invitation worked without changing the original peer record. |
| Cancel while the client is suspended after Confirm | The host reported a saved peer and an unconfirmed client. Two late cancellation attempts could not undo the write. The resumed client processed the buffered Complete. Retrying with the same keys and labels preserved both approval times. |
| Drop the client after the owner approves, or abandon the client's pending confirmation future | The waiting owner received cancellation, the profile lock was released, and neither side saved a peer. A fresh ceremony succeeded. |
| Submit competing claims, a wrong secret, or a late connection | The authenticated loser and wrong-secret client received the same claim refusal. A late connection failed in about 27 ms on macOS while the original comparison remained usable. The host refuses arrivals without starting another handshake. |
| Stall eight validated handshakes | The host refused excess work. The macOS probe could claim the same invitation again after about 5.1 seconds. Eight unvalidated attempts still left capacity for a legitimate client. |

The [two-profile tests](../crates/portchime/src/host/pairing_tests.rs) also cover a lost final response, missing client reports, failed storage, expiry after commit, and replay. A [server regression](../crates/portchime/src/pairing/server.rs) queues cancellation before the completion write. The peer still receives Complete. These results do not establish delivery across a broken route.

Note that shutting down the caller's runtime immediately after dropping a comparison can prevent the close packet from leaving the device. Only pairing uses a ten-second idle timeout and two-second keepalives. The macOS runtime-shutdown probe released the owner after about 12 seconds, compared with about 35 seconds on the reviewed build. A live peer can still delay other clients within the admission limits. After a claim the host drains new arrivals with a single refusal task. Iroh still controls buffering before the application receives an incoming attempt.

### Time to Display Both Codes

The control uses the existing P02 endpoint API in the same release test binary so both cases use the same transport policy. All 30 attempts per case completed over IPv4 loopback with the profiles already unlocked.

| Platform | Handshake Median | Handshake Slowest | Both Codes Median | Both Codes Slowest | Additional Median |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS | 9.277 ms | 10.217 ms | 10.295 ms | 12.217 ms | 1.018 ms |
| Ubuntu guest | 2.657 ms | 6.101 ms | 3.052 ms | 14.693 ms | 0.395 ms |

A separate Ubuntu loopback check timed the release CLI from submitting the invitation to observing both confirmation prompts. Across 30 attempts after a warmup, the median was 62.169 ms and the slowest was 68.208 ms. That measurement includes loading the client identity and polling terminal input. It excludes scanning, typing, and comparison.

## Open Checks and Integration

- **Verification** - These checks used one physical Mac and a local Ubuntu guest. Independent hardware, actual suspend and clock changes, interactive macOS Keychain approval across builds, the macOS firewall prompt, a second local macOS account, and human interaction review remain open. Check hosted CI on the proposed revision separately. The automated checks model clock skew and sleep with separate time inputs. The physical laptop's settings were left alone.
- **Comparison** - Entering the other screen's code prevents blind approval with `yes`, although software cannot verify which display the user read. The vectors check ordered inputs and exporter formatting. Independent cryptographic review and comparison against a different TLS stack remain open. A review raised a hypothesis about a substituted invitation, a fake host reachable at the expected address, and the 32-bit display. Neither feasibility nor cost was established. Before release qualification, decide separately whether the comparison needs a commitment step or a longer code. The exporter contract and existing vectors are unchanged.
- **P03** - Keep one network-gated `mod protocol` beside `mod config` and retain both child modules. P03 owns the crate visibility of `SESSION` and `STREAM_LIMIT`. Pairing retains its own ALPN and one-stream limit. Reconcile the test targets, Tokio features, lockfile, and sorted package entries. Run the network-only lab and the combined matrix after integration. The combined checks still need to be required in branch protection.
- **P06** - P05 has one temporary listener for the active invitation. Before accepting paired sessions, decide how a single policy owner will share the identity, database, and endpoint across both protocols. A peer record contains no reconnect route. Select an explicitly approved route before reconnecting. Preserve the client configuration binding during migration and handle stale labels through the planned unpair operation.
