# Portchime Compatibility Checks

The Portchime lab tests the stock T3 client route, read-only Model Context Protocol (MCP) events, and private ntfy delivery before work begins on the Android client and notifications.

| Check | Result on 13 December 2026 | Open Item |
| --- | --- | --- |
| Phone (P09) | A local client paired and reconnected after the test listener was closed and restored. Android Debug Bridge (ADB) listed zero devices. | Repeat on a designated physical phone with the stock release. |
| Source (P11) | T3 reported individual requests, resolutions, and run outcomes. A truncated page still contained a new request. An approval lookup alone returned `Unknown`. | Establish the exact approval state after a gap, or retain **Check in T3**. |
| Delivery (P12) | A private ntfy server accepted encrypted hints for two successive registrations. Unauthorized requests failed. | Register and rotate through the installed Android distributor and verify receipt and decryption on the device. |

## Local Setup

1. Use an isolated Apple silicon Mac with a checkout under `/Users`, the Xcode command line tools, `sandbox-exec`, Go 1.26, CPython 3.13, and `uv`. Each run creates a separate home, project, and state directory so that no existing T3 server, provider login, or ntfy account is needed.
2. From the repository root, verify the scripts against the [recorded digests](verified.sha256) and prepare the tools. Adjust `LAB_PYTHON` to the local executable if necessary. The [setup script](prepare.sh) disables interpreter downloads, checks the archive and Python package hashes, and runs the package tools with a clean environment. The macOS ntfy release contains only the client, so the script builds the server from the release source with Firebase and payments disabled.

   ```sh
   shasum -a 256 -c lab/verified.sha256
   LAB_PYTHON=/opt/homebrew/bin/python3.13 bash lab/prepare.sh
   ```

3. Run the unit tests to check isolation, cleanup, and traffic detection before running the three independent probes. Only preparation requires package and release downloads. Each command exits with a nonzero status on failure. Note that a passing test can confirm a limitation (e.g. an approval lookup returning `Unknown`).

   ```sh
   lab/.scratch/.venv/bin/python -B -m unittest discover -s lab
   lab/.scratch/.venv/bin/python -B lab/phone.py
   lab/.scratch/.venv/bin/python -B lab/source.py
   lab/.scratch/.venv/bin/python -B lab/delivery.py
   ```

4. Remove the generated `lab/.scratch/` directory when the downloads, build cache, and virtual environment are no longer needed. If preparation fails, remove that incomplete directory before retrying so that the next build starts clean. Each probe removes its own `.run-*` directory on exit. After a forced termination, stop any surviving lab process and remove its private directory because it may contain credentials and application logs.

The [macOS sandbox profile](isolated.py) restricts the service processes and their children. The tests check loopback operation, denial of a non-loopback connection, denial of a sibling file read through both macOS paths, and denial of a write outside the run directory. Note that the profile allows system reads and file metadata. The parent test client and package builds run outside this profile. Use an isolated host because other local processes can reach loopback.

Keep the terminal private during the phone test because the one-time code is displayed there. Retain only versions, counts, status codes, and outcomes. Exclude terminal recordings, device identifiers, addresses, tokens, topic names, application data, and source IDs.

## Physical Phone Procedure

**Only use a phone explicitly designated for this test.** The previous emulator result used a nightly build. A phone with the stock release is required to check stable client behavior and route selection.

1. Record the Android version, T3 release and build number, installation source, server version, and ADB version. Use a clean test profile with no saved environments so that another T3 route cannot mask a failure. Keep Android connected to an isolated network with non-loopback access blocked for the app. Note that the emulator deferred WebSocket setup when Android reported no network.
2. Verify the designated serial privately with `adb devices`. Set `SERIAL` to that serial in a separate terminal and check `adb -s "$SERIAL" reverse --list`. Stop if the device or build is uncertain, if another route is available, or if TCP port 13773 is already in use. Do not replace an existing mapping.
3. Run `lab/.scratch/.venv/bin/python -B lab/phone.py --phone` in a private terminal. Set `PORT` in the ADB terminal to the host observer port printed by the script. The T3 server uses a separate ephemeral loopback port so that the mapping cannot reach a personal server on the default port. The script issues no ADB commands.

   ```sh
   adb -s "$SERIAL" reverse --no-rebind tcp:13773 "tcp:$PORT"
   adb -s "$SERIAL" reverse --list
   ```

4. Confirm the exact mapping before requesting the five-minute pairing code. Enter `http://127.0.0.1:13773` and the code in stock T3. The credential grants only `orchestration:read` and `access:read`. Verify the disposable project is online. Require an HTTP success, a WebSocket upgrade (101), and traffic in both directions.
5. Check the app process with `adb -s "$SERIAL" shell pidof com.t3tools.t3code` (verify the installed package name first). Force-stop T3 in Android settings, confirm the process is gone, retain the mapping, and advance the observer to the cold start phase. Reopen T3 from the launcher. Require a new process, the same project, and fresh traffic without a second pairing. Repeat the process check at each restart because a WebSocket reconnect alone cannot establish a cold start.
6. Force-stop T3, remove only the test mapping, and verify its absence. Advance the observer before reopening T3. Keep the observer and server running throughout the negative control.

   ```sh
   adb -s "$SERIAL" reverse --remove tcp:13773
   adb -s "$SERIAL" reverse --list
   ```

7. Confirm that T3 reports the environment as unreachable for the 15-second observation and that the observer accepted zero connections. A cached project screen alone is inconclusive. If T3 is online, stop and identify the alternate route before proceeding with P09.
8. Force-stop T3, restore the mapping with the commands in step 3, and advance the observer. Open T3 and require the same project, a fresh HTTP success, a new 101, and bidirectional traffic without pairing again.
9. On success, failure, or interruption, verify ownership of any remaining mapping and remove it with step 6. Forget the disposable environment on the test phone and exit the script so that the server and credentials are discarded.

The [observer](phone.py) counts HTTP successes and WebSocket upgrades, including upgrades on reused connections. The observer waits for earlier connections to close before resetting the counters for the next phase. An exchange requires a complete, nonempty text or binary frame in each direction on the same upgraded socket. The observer checks the mask direction and skips ping and pong frames so that control traffic alone cannot pass. It does not log headers, bodies, or frame contents.

## Local Evidence

The Portchime checkout was based on `46771acaf7c8e4a8a0cd2e66c3b418d2ba414f9a` (`0.1.0-alpha.3`). The lab files were local additions. [SHA-256 digests](verified.sha256) identify the exact scripts used for the recorded run. These checks run independently of Cargo.

- **Host** - macOS 27.0.1 (arm64), Python 3.13.4, uv 0.13.4, Go 1.26.2, and ADB 36.0.0
- **Python environment** - bcrypt 5.0.0, cffi 2.1.1, cryptography 51.0.1, http-ece 1.2.1, httptools 0.7.1, pycparser 3.12, setuptools 80.9.0, and websockets 15.0.1
- **ntfy** - release source with `go.sum` SHA-256 `27b5bd6a6dd97a1d22c8af462ad146bc488202080cb458454b757516a94ab930`

The seven unit tests passed. Separate interruption checks confirmed that `SIGHUP`, `SIGQUIT`, and `SIGTERM` stopped the lab T3 process and removed its private directory. Process group cleanup also stopped a helper that ignored `SIGTERM`. Note that this check covers helpers that stay in the group.

### Loopback Rehearsal

A local Python client paired once with [stock T3 0.1.16](https://github.com/pingdotgg/t3code/releases/tag/v0.1.16) through the observer. Pairing produced two HTTP successes and one 101. Closing the client and opening a fresh connection produced one HTTP success and one 101. Closing the observer listener caused a connection refusal. Restoring it on the same port produced one HTTP success and one 101 with the original session. Each successful connection exchanged a T3 Ping and Pong.

Note that no physical phone, Android cold start, USB mapping, Portchime forward, or cellular handoff was exercised in this rehearsal.

### Read-Only T3 Source

The [source test](source.py) uses a read-only OAuth grant (`orchestration:read`) for the MCP observer. A separate WebSocket client with `orchestration:read` and `orchestration:operate` creates the test thread, declines the approval, and answers the question. The [scripted provider](provider.py) replaces the model process so that no model credentials or command execution are needed. Stock T3 handles the requests, state transitions, persistence, and MCP responses.

- The observer verified the environment and selected the disposable project with subagents excluded. Polling the same cursor with a different project ID returned no requests. The observer obtained separate cursors for `thread.needs_input`, `thread.input_resolved`, and `thread.run_settled` before the initial snapshot. Replaying a one-event page and following `hasMore` returned the same events and request IDs.
- The reader's attempt to answer the fixture question returned `capability_denied`. The question remained pending. The same credential received HTTP 401 when requesting a WebSocket ticket. T3 returned `expires_in=2592000` (30 days) and no refresh token. The lab obtained another read-only grant with a disposable pairing code. Owner-authorized renewal for P11 remains open.
- One thread had two outstanding requests. Declining the approval produced an exact resolution while the question remained readable by its ID. Revoking the reader caused HTTP 401 and an `Unknown` lookup. A replacement reader recovered the same question ID. Once the operator answered it, both the retained and fresh cursors returned its resolution.
- **Truncation applies across event types.** Before either resolution, a poll for resolutions with `maxAgeMs=0` already reported truncation because the two input events had aged out of the selection. Advancing past both events cleared the flag. From that position, the ordinary poll returned the exact approval resolution and the age-limited poll returned a gap with no events. Advancing past that resolution cleared the flag again.
- **An approval lookup alone returned `Unknown` both before and after the decline.** The question list excluded approvals. The activity view showed a separate item ID. Reading an approval or an answered question by request ID returned `invalid_request`. Use the exact resolution event to establish that a request was handled. An empty list, a changed count, and error message wording are insufficient.
- After the server restarted, the default thread read returned only the latest failed run. An explicit `runLimit=10` and separate `t3_thread_wait` reads by run ID recovered both the completed and failed runs.
- A second approval and question opened on the same thread after restart, before the first recovery poll. All three old cursors reported truncation. The first input page still contained one request and the next page contained the other. Both IDs differed from the original pair. A null cursor returned neither. Continuing from the returned cursors recovered both resolutions and a fresh completion.

**Preserve events returned with a gap.** Read the snapshot and reconcile those events by ID, then continue from the returned cursors. Starting over with null cursors can skip an approval which the snapshot cannot identify. Note that the lab exercised an age limit and a real restart. It did not exhaust the retention buffer, test expiry or cancellation, or use a live model provider.

### Authenticated Delivery

The [delivery test](delivery.py) ran [ntfy 2.38.4](https://github.com/binwiederhier/ntfy/releases/tag/v2.38.4) on loopback HTTPS with a temporary trusted certificate, SQLite authorization, and `deny-all`. Each of two synthetic registrations had an exact topic, separate read-only and write-only tokens, a P-256 key pair, and an authentication secret. The receiver also decrypted the public [RFC 8291 example](https://www.rfc-editor.org/rfc/rfc8291.html#section-5).

| Operation | Result |
| --- | --- |
| Subscriber poll, publisher POST with `?up=1`, and subscriber retrieval | HTTP 200 in both generations |
| Web Push `aes128gcm` round trip | The 119 encrypted bytes matched exactly. Only the intended registration decrypted the original random 16-byte ID. |
| Anonymous read or write, publisher read, subscriber write, or cross-topic access | HTTP 403 |
| Restart with the same authorization database and a replacement topic, tokens, key pair, and secret | Both retired tokens returned HTTP 401 on both topics. The replacement registration received and decrypted a fresh ID. |

Note that the lab chose each topic before provisioning access and used bearer tokens with an HTTPS polling fixture. Verify how the installed distributor chooses a topic, how the operator can provision that exact topic, and which credentials the distributor accepts. The test did not exercise an installed distributor, Android endpoint changes, live token replacement without a restart, or delivery during Doze. Keep background delivery open until the installed distributor registers against a private instance, receives and decrypts a hint with the forward stopped, rotates successfully, and still denies anonymous access. If the distributor requires anonymous writes, retain manual access and foreground refresh.
