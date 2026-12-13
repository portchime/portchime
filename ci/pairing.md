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
- **Expiry** - Let the invitation expire before a claim with `pair approve` waiting, then repeat after both terminals display a code. An expired invitation cannot add a peer. If a client reports a clock discrepancy, verify both clocks before starting over.
- **Mismatch or cancellation** - A wrong code declines the request. A blank line cancels it. Use `pair cancel` to withdraw the active invitation from another owner terminal. After an invitation ends, repeating that command reports the last outcome until another invitation or host restart. It cannot reverse a saved pairing.
- **Disconnect** - Closing a comparison releases the waiting peer. A dropped client comparison queues a close on the original runtime. Library callers should await `cancel()` before shutting down the runtime so the close can drain. An abrupt process or network failure can still require a timeout.
- **Replay** - Repeat the join using a consumed invitation. Restart the host while a different comparison is pending and repeat with that invitation. Neither attempt should add a peer. Note that a crashed host cannot send a close packet, so the client may have to wait for a timeout.
- **Replacement** - Create another client profile and repeat the ceremony using the original host-side label. The host must reject the replacement so a name cannot transfer trust to a different key.
- **Interrupted completion** - The host saves first. If client persistence is unconfirmed, resume the client and check its result. A buffered Complete can still let the client save the host after a late cancellation or host shutdown. If the client reports success, the existing pairing is usable without another invitation. If the client reports incomplete pairing, check storage and retry with a fresh invitation, the original profiles and labels, and no `--create-profile`. The host keeps its grant-free record. If the owner socket closed before the write result arrived, the CLI cannot establish whether the host saved the peer.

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

The pairing listener advertises only `portchime/pair/1`. The restricted endpoint starts with zero stream credit. The host requires a validated return address before spending a handshake attempt or occupying one of eight pending handshake slots. QUIC Retry establishes a return path. It cannot authenticate a peer. After the completed hybrid handshake the host admits a single bidirectional stream per eligible connection and reserves the invitation for the first valid claim. The host limits simultaneous claim reads to eight, allows three attempts per authenticated key, and times out each read after five seconds. An initial budget of 32 handshakes refills at one per second after exhaustion so that new traffic cannot end the invitation or cancel work in progress. Note that traffic can still delay a new handshake.

The claim contains only the ID and secret. The host sends Ready (`01`), then the client sends Confirm (`02`) and finishes its stream. The code entered at each prompt is checked locally. No comparison value, label, destination, or grant crosses the network.

### Comparison Code

Both endpoints request **exactly four output bytes** from the completed TLS exporter with label `EXPORTER-portchime-compare-v1`. The 81-byte context concatenates the version byte (`0x01`), 16-byte invitation ID, 32-byte host public key, and 32-byte client public key, in that order. Display the four bytes in order as two groups of four uppercase hexadecimal digits separated by one space, preserving leading zeros. The requested length is part of the TLS derivation. A 32-byte request truncated to four bytes can therefore give a different code.

The [independent vectors](../crates/portchime/src/protocol/pairing.rs) use synthetic inputs and check both key orders. The expected codes remain `0EC0 4B11` and `EFCA A5D4`. Each differs from the first four bytes of the corresponding 32-byte export.

### Pairing Outcomes

| Event | Owner Result |
| --- | --- |
| Decline, cancellation, expiry, or disconnect before the write | No peer added. Application close codes identify refusal (`0x10`), expiry (`0x13`), cancellation (`0x14`), or a lost connection (`0x15`) when the reason is available. A missing response after confirmation can leave the host write unknown. |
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

The 13 December 2026 checks used the follow-up to `05c19e5cd838d39d8a3a694c1deb298b427551ff`, Portchime `0.1.0-alpha.3`, Rust and Cargo 1.100.1, cargo-deny 0.22.3, and RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`. The workspace lockfile SHA-256 was `8655eba043edd021a7c1a2af193abf41c23b267c97a16b1b9d3ce1a22c291101`. The packaged lockfile SHA-256 was `d4aa7bf20ea5f8ba6c1623e4b65b55a67e4674f97fd47acccfe1be0a7b73b2f7`.

- **Builds** - On both systems the default, host-only, and network-only suites passed 13, 31, and 24 tests, respectively. The combined suite passed 73 tests on macOS and 71 on Linux (two additional macOS Keychain retry checks). Formatting, Clippy with warnings denied, three relay tests, and 14 release policy tests passed on both platforms. The local invitation codec uses Base64, QR encoding, and constant-time comparison in the host layer. Weak Cargo dependency features request Tokio signal support and nix terminal and process support only for the combined CLI. The host-only dependency warnings are gone.
- **Dependency and package checks** - The all-feature advisory, license, source, and dependency graph checks passed before the builds. The local Cargo registry index dates `qrcode` 0.15.0 to 19 November 2026. The normal three-day age policy remained enabled. The macOS archive check matched all 27 paths, verified the optional builds, and installed the default CLI offline. Linux installed both the default and combined builds from the unpacked crate offline. The default CLI passed the configuration smoke test and the combined CLI passed the pairing fixture. The tested archive SHA-256 was `9e71c48539194914413005916da26739e42003de80ae7a6b13be8591bc9de584` (local package before commit).
- **macOS** - macOS 27.0.1 (Apple M2 Pro) used in-memory test seeds, real QUIC, the owner socket, and SQLite. The retry tests injected a Keychain denial, checked that the client could reopen its original identity, rejected a substituted key, and checked the mutually exclusive CLI options. No personal Keychain was used.
- **Linux** - Two Ubuntu 24.04.5 ARM64 guests ran the release CLI with separate GNOME Keyring 46.1 collections, D-Bus sessions, and private pseudo-terminals. UDP crossed a private virtual link on one Mac. Both the release CLI and the unpacked installation passed the private terminal fixture. The checks covered exact prompt wording, hidden input, blank cancellation, a wrong digit, a signal, an abandoned approval, buffered completion, late cancellation, and restart.
- **Migration** - The prior host at `d17c5b466af15264b6f75e2f0213beb756015841` created two disposable Linux profiles. One stopped after setup (v1) and one ran the host (v2). The candidate upgraded each to v3, retained the complete profile row, populated or preserved the catalog, and started with zero peers and grants. The prior binary refused both upgraded profiles and left them unchanged. The candidate reopened both successfully.

### Review Reproductions

| Exercise | Observed Result |
| --- | --- |
| Wait for expiry before a claim and again with both comparisons open | The unclaimed run ended after 119.5 seconds. In the claimed run both terminals reported expiry after 120.5 seconds. Times include setup and process exit. Neither run saved a peer. Repeated cancellation reported expiry. |
| Decline with `yes`, then explicitly cancel a different comparison | Both terminals distinguished refusal from cancellation. Neither device saved trust. |
| Freeze the joining process after Confirm, approve on the host, and cancel after the write | The owner saw a saved peer with an unconfirmed client. After host shutdown, the resumed client processed the buffered Complete and saved the host without another invitation. Retrying with the same keys kept one record per side. Two late cancellation attempts reported completion. There were no grants or target accepts. |
| Drop either library comparison or drop the guest before attaching an owner | The remaining prompt terminated, the profile lock was released, and the abandoned invitation could not be approved. A fresh invitation succeeded. |
| Fill eight one-way routes without answering Retry | Before address validation the ninth client failed. With Retry, the eligible client completed both approvals and both profiles retained exactly one peer. Eight validated but stalled handshakes still enforced the slot limit. |
| Exceed the handshake burst or the per-key and simultaneous claim limits | The valid claim could complete. The classical-only and resumed-client controls still denied early application data. |

The [two-profile tests](../crates/portchime/src/host/pairing_tests.rs) also cover cancellation, stop, and expiry after commit, missing delivery reports, a lost Complete, failed writes, mismatched identities, and replay. A transport acknowledgment alone never establishes a successful client write.

### Time to Display Both Codes

The control uses the existing P02 endpoint API in the same release test binary so both cases use the same transport policy. All 30 attempts per case completed over IPv4 loopback with the profiles already unlocked.

| Platform | Handshake Median | Handshake Slowest | Both Codes Median | Both Codes Slowest | Additional Median |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS | 9.229 ms | 9.631 ms | 9.970 ms | 12.687 ms | 0.741 ms |
| Ubuntu guest | 2.443 ms | 3.115 ms | 3.032 ms | 3.844 ms | 0.589 ms |

A separate Ubuntu loopback check timed the release CLI from submitting the invitation to observing both confirmation prompts. Across 30 attempts after a warmup, the median was 61.578 ms and the slowest was 69.106 ms. That measurement includes loading the client identity and polling terminal input. It excludes scanning, typing, and comparison.

## Open Checks and Integration

- **Verification** - The two guests share one physical Mac. Independent hardware, actual suspend and clock changes, interactive macOS Keychain approval across builds, the macOS firewall prompt, a second local macOS account, and human interaction review remain open. Check hosted CI on the proposed revision separately. The automated checks model clock skew and sleep with separate time inputs. The physical laptop's settings were left alone.
- **Comparison** - Entering the other screen's code prevents blind approval with `yes`, although software cannot verify which display the user read. The vectors check ordered inputs and exporter formatting. Independent cryptographic review and comparison against a different TLS stack remain open. The review raised a possible attack involving invitation substitution and the 32-bit display. Neither its feasibility nor its cost was established. Changing the comparison or adding a commitment step requires a separate protocol decision.
- **P03** - Keep one network-gated `mod protocol` beside `mod config` and retain both child modules. P03 owns the crate visibility of `SESSION` and `STREAM_LIMIT`. Pairing retains its own ALPN and one-stream limit. Reconcile the test targets, Tokio features, lockfile, and sorted package entries. Run the network-only lab and the combined matrix after integration. The combined checks still need to be required in branch protection.
- **P06** - P05 has one temporary listener for the active invitation. Before accepting paired sessions, decide how a single policy owner will share the identity, database, and endpoint across both protocols. A peer record contains no reconnect route. Select an explicitly approved route before reconnecting. Preserve the client configuration binding during migration and handle stale labels through the planned unpair operation.
