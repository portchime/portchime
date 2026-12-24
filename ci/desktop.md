# Desktop Verification

The opt-in `desktop` feature lets the owner of a running host grant a paired device access to a particular revision of a local TCP service.

## Profiles and Trust

The default executable remains offline. The `host,network` build supports [pairing](pairing.md) with schema version 3. Desktop activation upgrades both host and client databases to version 4, after verifying the configuration binding and protected key. Versions 1 and 2 also receive the earlier migrations. Existing identities, peer labels, approval times, and unchanged catalog entries are preserved. The grant table starts empty.

**Use separate profiles and disposable key stores for testing.** A build without desktop support cannot reopen a version 4 database. Keep the original database and key store together if recovery is needed. Restoring an older database could restore access that the owner revoked.

1. Transfer the private invitation directly from the trusted host display (or over an independently authenticated, confidential channel) because the invitation supplies the host key. Compare all eight digits on both screens and enter the other device's code only if they match. The separate host IP check limits where the client connects. It cannot establish who supplied the invitation.
2. Repeat pairing with the same protected profiles and labels for an upgraded client. Omit `--create-profile` because the key must stay the same. Earlier records do not establish how the invitation arrived, so both devices require completed desktop enrollment before the host grants access or the client reconnects. A retry creates no additional grants.
3. For each grant, check the device, service, destination, and revision on the host, then type the device's name to allow it. The name confirms the owner's intent. It does not identify the device, because the trusted invitation and the matching codes already did that during pairing. As such, a grant is only as trustworthy as the way the invitation traveled. A blank line cancels, and any other name is refused. A replacement grant closes the previous forwards and issues a fresh ID.

## Reproducing the Demo

The [CLI check](desktop.py) runs the actual executable in a temporary directory. It creates a separate macOS Keychain or a private Linux D-Bus session with an unlocked GNOME Keyring. Linux needs the native development packages listed in [the workflow](../.github/workflows/ci.yml), `dbus-daemon`, and `gnome-keyring`. Only run trusted builds because both the executable and the optional Rust integration test have access to the disposable store.

1. Build and run the fixture from the repository root so that it can reuse the forwarding and pairing fixtures. Keep the version and locked dependencies unchanged.

   ```sh
   cargo fetch --locked
   cargo build --release --frozen -p portchime --features desktop
   python3 -B ci/desktop.py target/release/portchime
   python3 -B -m unittest discover -s lab/desktop
   python3 -B -m lab.desktop.run target/release/portchime
   ```

   The fixture pairs with zero grants, refuses a blank or incorrect device name, grants only `code`, and verifies zero TCP accepts for `web` on denial. After both grants, it exchanges a masked WebSocket frame and an HTTP response. A successful revoke must close the old WebSocket, keep a fresh marker out of the target, and preserve both ends of the original HTTP connection. It checks a new request over the original session, restart, replacement, and unpair.

   The [independent lab](../lab/desktop/README.md) uses the same executable with its own targets, profiles, and acceptance checks. Both runners use [pairing.py](pairing.py) for terminal handling and the Linux key store, and [fixture.py](../lab/forward/fixture.py) for WebSocket framing. The lab controls deliberately reconnect HTTP, deliver a partial frame, and leave a socket idle so that a successful response or a quiet connection cannot conceal a failure. Note that the lab also checks the host's denial on the retained session because a fresh command looks up the service name in its own list first.

2. Run the Rust suite separately so that the protocol and cancellation checks do not depend on the Python fixture. The held dial stops after TCP connect and before promotion. The target can therefore accept a socket, but the opening cannot send success or application bytes after cancellation. A deferred SQLite constraint forces an error at commit. The tests also exercise simultaneous opens on four connections, real wire denials, and reuse of the requested IPv4 and IPv6 ports after an orderly close.

   ```sh
   cargo test --frozen -p portchime --features desktop
   ```

   The protected-store test is ignored in ordinary runs to keep personal key stores out of the test suite. To run it, pass the executable path printed by the first command below as the last argument to the second command.

   ```sh
   cargo test --release --frozen -p portchime --features desktop --test grants --no-run
   python3 -B ci/desktop.py target/release/portchime "$GRANTS_TEST_BINARY"
   ```

3. Run the load test alone on an idle computer because the test counts the IP sockets of its own process. Each of 30 rounds rotates the order of one active stream, 32 active streams, and 32 stalled uploads. All stalled writes must stop progressing for a full second before revocation. The readers stay paused through acknowledgment.

   ```sh
   cargo test --release --frozen -p portchime --features desktop --lib \
     host::load_tests::revoke_under_load -- --ignored --exact --nocapture --test-threads=1
   ```

   The probe fails on a timeout, an acknowledgment after two seconds, or a host socket still present at acknowledgment. It checks the socket count after each of 100 clean closes. Note that the measurement covers the owner socket, durable write, and teardown. It excludes CLI startup and operator input.

## Operation and Recovery

The host has one profile lock, protected identity, SQLite connection, and policy owner. A temporary invitation listener stops accepting after a claim, so sharing that listener would interrupt other connections. A separate session listener uses the same verified key and accepts only the session protocol. Both require the restricted transport. The client pins the saved host key and supplies an approved direct route on each invocation. An invitation address is never reused as a session address.

| Operation | Expected Result and Next Step |
| --- | --- |
| `host run --session 127.0.0.1:43773` | Accept direct sessions on the selected UDP address. An occupied port fails startup. Omit `--session` for local recovery. Add `--relay URL` to also accept paired devices through that relay. Nothing contacts a relay without it. |
| `list laptop --route 127.0.0.1:43773` | An empty list exits successfully. Each authorized line contains the name, service ID, and grant ID. The host rechecks each page. |
| `grant phone code` | Check the private prompt. A blank entry cancels. A wrong device name, another grant prompt, or an intervening policy change requires a fresh confirmation. |
| `open laptop code --route 127.0.0.1:43773 --listen 127.0.0.1:13773` | The name selects one grant when the command starts. Wait for `Listening.` before using the port. A port conflict fails without choosing another address. Each accepted TCP connection requires its own authorization. The application still needs its own login. |
| `status` and `config apply` | Status shows local labels, the path in use (direct or relayed), the state of the relay, grants, and opening and active counts. Apply reads the running profile's bound file. Invalid edits leave the earlier catalog active. Use `host stop` for an immediate stop. A changed destination or recreated name requires fresh consent. |
| `revoke phone code` | Wait for durable removal and host socket teardown across all connections. A retry reports an absent grant. The listener can remain bound until the client receives a denial or the operator stops it. |
| `unpair phone` | Cancel any pending enrollment before removing the peer so an earlier vote cannot restore it. All grants and sessions for that key end. Pair again before issuing fresh grants. |
| Interrupted route | The running `open` closes its application connections, keeps its local ports, and reconnects under the same grants. It never resends application data. It exits if the host has removed the device or if no grant is left. |
| Interrupted owner command | Check `status` before retrying the change because the commit may already have completed. |
| Commit failure | Service stops for the profile. Repair storage, start with `host run` without `--session`, check `status`, repeat the failed change, and verify the result before enabling sessions. A previous grant can still be on disk. |

For a LAN session, supply `--bind` on both `list` and `open` because the default client address is IPv4 loopback. Use the same address family and loopback scope as the approved route. Through a relay, omitting `--bind` keeps the session on the relay. A reconnect uses the original address if the client still has it, and otherwise the address the system would use for that route. As such, a direct forward bound to a VPN address can retry from another interface if the VPN drops. Each invocation creates a separate session. Four simultaneous forwards share 32 stream slots per device. Note that this applies to direct routes. A relay delivers only to the newest connection from a device key, so use one `open` command with `--also` there. A fifth session is reserved for control requests so that List remains available. A fifth `open` can bind locally but receives Busy for every Open until one of the other sessions ends. A sixth session is refused until one closes.

A service missing from the list fails locally before Open. A denial on a running listener also prints `Host refused Open on the active session.` because the client received a host response. If teardown takes longer than 1.5 seconds, the owner fails the operation and stops the profile, including other sessions. Check the committed policy before restarting with network access.

Note that revocation cannot retract delivered bytes, reverse an application action, or invalidate an independent application credential. Keep invitations, comparison codes, keys, and private prompts out of diagnostic output.
