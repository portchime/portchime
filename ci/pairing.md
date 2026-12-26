# Pairing Verification

Portchime pairs two protected profiles over a local network using a ten-digit code and a three-word comparison so that the owner can confirm both devices before granting access to any service.

Pairing on a computer requires the `desktop` feature (the phone uses `client`, and both enable the shared `pairing` feature). The default CLI remains offline. Each pairing command stays in the foreground on its own device, and the client uses its own profile so that joining requires neither a service configuration nor a running host on the client.

## Profile Migration and Recovery

The first successful activation upgrades the profile database to schema version 5. This runs after the protected identity and profile binding have been verified. Schema version 5 adds the local pairing attempt counters to the profile database so that rate limits survive restarts without a separate file. The offline configuration commands do not open the profile.

| Starting Profile | Effect of Activation |
| --- | --- |
| Version 1 (setup only) | Creates the service catalog, peer tables, grant tables, and pairing attempt counters in one transaction. The host populates the catalog from its validated configuration. A client profile has an unconfigured binding and no services. |
| Version 2 or 3 | Adds any missing peer, confirmation, grant, and attempt-counter tables, and reconciles the catalog. Existing identities, peer labels, approval times, and unchanged service revisions stay intact. |
| Version 4 (previous desktop schema) | Adds the pairing attempt-counter table and keeps all existing peers, confirmed peers, services, and grants intact. |
| Version 5 | Reuses committed records. The stored public key must still match the protected identity. |

**A build that supports only versions 1 through 4 cannot reopen a version 5 profile.** The database version and the CLI package version are independent.

1. To test without upgrading a working profile, select a separate `--profile` directory and a disposable key store before setup. Use a separate configuration file for the test host so that the working catalog is unaffected.
2. If startup fails, keep the profile and its original key store intact. Check the configuration, permissions, storage, and key store, then retry with a compatible build. An interrupted transaction leaves either the prior database or the committed migration, so do not assume a failed startup rolled the migration back.
3. If the protected key is lost or the integrity of the stored trust is uncertain, create a separate profile and identity and pair again. Do not lower the schema version or restore an older trust database to make a downgrade work, because an older copy can reintroduce a peer or grant that should no longer be trusted.

## Operator Check

1. Use two disposable macOS or Linux environments with unlocked test key stores. Run the following commands in the checkout before compiling so that dependency changes are checked before any build script runs. Linux requires the D-Bus and OpenSSL development packages, `dbus-daemon`, and `gnome-keyring`.

   ```sh
   cargo fetch --locked
   cargo deny --locked --all-features --config ci/deny.toml check advisories licenses sources
   bash ci/features.sh
   cargo build --release --frozen -p portchime --features desktop
   ```

2. Put the resulting executable on the test path on each computer. On the host, create a private working directory, start a disposable loopback TCP listener, and use its address in `portchime.yaml` so that the test can confirm zero unexpected connections. Run setup once to create the protected host identity, then leave the host running in the foreground.

   ```sh
   portchime init
   # Set web to the test listener in portchime.yaml.
   portchime --profile ./server host setup
   portchime --profile ./server host run --session 10.73.5.1:43773
   ```

3. From a second host terminal in the same directory, start pairing and give the host a local name for the joining device (`phone`). The host uses the address from `host run --session` unless `--bind` selects another interface. Leave this terminal open until pairing finishes.

   ```sh
   portchime --profile ./server pair invite phone --bind 10.73.5.1
   ```

   The terminal displays a ten-digit code and a fallback `Address` (`IP:PORT`), and stays in the foreground. The code lasts five minutes and works once. The host decides when the code expires so that clock skew between two computers does not look like a failed pairing.

4. On the client, start joining with a local name for the host (`laptop`). `--create-profile` creates a new client profile on first use and keeps an existing profile if repeated, so the first command can be run again as written. Omit `--address` on macOS to exercise Bonjour local discovery, or pass `--address IP:PORT` (or enter it when prompted) on Linux or on networks that block multicast.

   ```sh
   portchime --profile ./client pair join laptop --create-profile --bind 10.73.5.2
   ```

   Note that the CLI reads from the controlling terminal and keeps the code visible while typing so that typos are easy to catch. Spaces are optional, and a typo caught by the check digit can be re-entered without using up an attempt. The code is never a command argument, and a device name that looks like a code (ten digits starting with `0` and containing no letters) is refused.

   Note that Apple's Terminal does not need separate permission for the local network on macOS, while another terminal app can trigger a macOS local network prompt on either device. Allow it so that the two devices can connect. If the client cannot find the host, Portchime prompts for the `Address` shown on the host screen.

5. Both terminals now show three words in order and ask to type `match` only if all three words match in the same order on both screens. Compare all three words on both displays. Type `match` on each terminal only if every word matches in order, or press Enter on a blank line to cancel. Either side can confirm first, and the words stay visible while waiting for the other device.

   The host finishes with `Paired with phone. Nothing is shared yet.` (or `Paired with phone. Existing access has not changed.` when pairing again with a device that is already saved). The client finishes with `Paired with laptop. Pairing shares nothing by itself.`, because only the host knows what it shares. Check the loopback listener for zero accepts. After stopping the host, verify schema version 5, one confirmed peer on each side with matching public keys, and zero grants. Keep codes, words, keys, and private addresses out of logs and reports.

## Denial, Interruption, and Recovery

- **Mistyped code (free)** - Entering digits that fail the local check digit prompts `That is not a valid code. Check the ten digits and enter them again: ` without sending anything on the network or consuming one of the three attempts.
- **Host not found (free)** - If Bonjour finds no host (or is unavailable, as on Linux), Portchime prompts `Could not find the other Mac. Enter the address on its screen, or press Enter to cancel: `. Entering the host's `Address` continues without starting over, and pressing Enter cancels cleanly.
- **Two hosts use the same digits** - If more than one host answers for the same three public digits, Portchime refuses to guess and fails with `more than one device uses this code. Nothing was saved. Start again with a new code`.
- **macOS blocks the search (free)** - If macOS refuses the search or every packet to a typed address, Portchime fails with `macOS does not let this terminal app use the local network. Allow it in System Settings, Privacy & Security, Local Network, and try again`.
- **Host found but silent (free)** - The search can find the host while macOS still waits for permission on one of the two devices. Until someone answers, macOS refuses every packet from that terminal app. As such, the client keeps trying to connect for a minute. After ten seconds, it prints `The other Mac does not answer yet. If macOS asks for network access on either Mac, allow it. Press Control-C to cancel.` If nothing changes, it fails with `could not connect to the other device. Nothing was saved. Check its screen. If it is still waiting, allow the terminal app on each Mac in System Settings, Privacy & Security, Local Network, and enter the same code again`. The code still works in that case, because only a claim uses it up. Note that this applies only to a host that the search found. After a typed address, the host has just answered, so there is a single try of ten seconds.
- **Wrong secret digits** - Entering a syntactically valid code with different secret digits uses up the code on the first guess. Both devices fail with `the code did not match. Nothing was saved. Start again with a new code`.
- **Rate limit** - Each profile allows at most three codes shown and three codes entered in 15 minutes, counted separately and saved in the profile database before showing or sending a code. A fourth attempt fails with `three codes were used in the last 15 minutes. Try again in 12 minutes` (or `1 minute`) and shows no code. The limit uses the time of day. If a saved time is in the future, Portchime replaces it with the current time, so that a clock that was set back extends the limit by at most 15 minutes. Note that setting the clock forward lifts the limit early.
- **Failed setup** - A bad bind address (such as `0.0.0.0`) or a name that looks like a code (ten digits starting with `0`, with no letters) fails before showing a code and does not consume an attempt.
- **Different words, blank answer, or cancellation** - Typing anything other than `match` prompts again with `Type "match", or press Enter to cancel: ` so that a typo does not waste one of the three attempts. Cancelling works at every point with a blank line or Control-C. Before approval, the cancelling device reports `cancelled. Nothing was saved`, the other device reports `the other device cancelled. Nothing was saved`, and neither database saves a peer. If the client cancels after approving while waiting for the host, it reports `cancelled after you approved. Nothing was saved here, but the other device may have saved this one. Check its screen`.
- **Disconnected before approving** - If the connection drops before the local operator approves, Portchime fails with `the connection was lost. Nothing was saved. Start again with a new code`.
- **Expiry** - The code lasts five minutes for the claim, and the comparison has a separate five-minute window of its own. No attempt can outlast its time limits. If either deadline passes before pairing completes, Portchime reports `the code expired. Nothing was saved. Start again with a new code`.
- **Competing claim** - Anyone on the same network can see the first three public digits and connect first, consuming the code without being able to pair. The host stops announcing after the first valid claim, and any other claimant is rejected. Run `pair invite` again for a fresh code.
- **Name conflict** - Pairing a different key under an existing local name (or the same key under a different name) is rejected before showing the words so that a name cannot silently replace a trusted key.
- **One-sided save or disconnect after approval** - Both devices save with `State::save_peer` after receiving both approvals and then exchange a `saved` confirmation. If one device saves and the other does not confirm, it reports `this device saved <name>, but the other one did not confirm. Check its screen. If it shows an error, run both commands again with the same names`. If the connection drops after local approval before saving, it reports `the connection was lost after you approved. Nothing was saved here, but the other device may have saved this one. Run both commands again with the same names`.

### Recovering an Incomplete Pairing

1. Check both screens and keep both existing profiles intact. Do not delete the profile or replace the protected key.
2. Run `pair invite <device>` on the host and `pair join <host>` on the client again with the same local names. `--create-profile` keeps an existing profile intact, so repeating the initial `pair join` command also reuses the original key.
3. Compare all three words in order and type `match` on both screens. An exact retry preserves the original peer record and approval time on the side that already saved (printing `Paired with <name>. Existing access has not changed.` on the host and `Paired with <name>. Pairing shares nothing by itself.` on the client), completes the missing side, and grants no services.

### macOS Client Recovery

An executable change can require macOS permission to read an existing Keychain entry. Ordinary joins suppress the system dialog.

1. On a designated test Mac, select a disposable unlocked Keychain with `PORTCHIME_KEYCHAIN` and pair a client with a verified build.
2. Replace the executable with a different trusted build and retry without `--create-profile`. When Keychain access is denied, retry with `--allow-keychain-prompt` and the same profile.

   ```sh
   portchime --profile ./client pair join laptop --allow-keychain-prompt --bind 10.73.5.2
   ```

3. Decline the system prompt, then repeat and approve it. Verify that denial leaves both databases unchanged and that approval recovers the original key. Lock the disposable Keychain and repeat to confirm that the flag cannot unlock a locked Keychain. Note that the system dialog and lock steps remain manual.

## Protocol and Automated Checks

The ten-digit code consists of three public digits (`000` to `099`), six random secret digits, and a Luhn check digit over the first nine digits. Only the three public digits are used for discovery. On macOS, the host announces a Bonjour listing under those three digits (with no computer name, device name, permanent key, or service name) and also answers direct address lookups for networks that block multicast and for Linux and Android clients.

Both devices open a fresh temporary endpoint per attempt over `portchime/pair/2`, requiring `X25519MLKEM768` and no early data. The first valid claim consumes the code and stops discovery. Both sides commit to their permanent keys and random contributions before exchanging SPAKE2 shares for the six secret digits, verify both SPAKE2 confirmations before opening the commitments, sign the transcript including the connection's TLS exporter channel binding, and derive three words from a 2,048-word list. See [enrollment/mod.rs](../crates/portchime/src/enrollment/mod.rs) for the module boundaries.

1. Run the [contribution checks](../CONTRIBUTING.md#testing) across the supported feature configurations (`default`, `host`, `network`, `client`, and `desktop`) so that optional features stay properly isolated and the default CLI stays offline.
2. Run the automated CLI pairing fixture on both macOS and Linux after building with `--features desktop`. The [CLI fixture](pairing.py) creates a disposable macOS Keychain or a private Linux D-Bus session and GNOME Keyring, pairs over loopback with `--bind 127.0.0.1` and `--address`, and on macOS also runs a loopback pairing without `--address` to exercise Bonjour's local-only interface.

   ```sh
   cargo build --release --frozen -p portchime --features desktop
   python3 -B ci/pairing.py target/release/portchime
   ```

   The fixture checks failed setup (wildcard bind and a misplaced code in place of a name), a free check-digit typo, wrong secret digits, a non-match typo re-prompt followed by blank cancellation, a blank cancellation on the host, the 3-code rate limit on both profiles, an interrupted client (`SIGTERM`), first pairing (including confirming the host is still asking and has saved nothing after only the client approves), pairing again with the same names, distinct words across attempts, host restart, schema version 5, unchanged `approved_at`, zero grants, zero TCP accepts, restored terminal echo, and strict redaction of codes, words, and addresses from terminal redirected output, `host run` output, and CI errors.
