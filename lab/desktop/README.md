# Desktop Acceptance Lab

The desktop acceptance lab verifies that revoking `code` stops an active WebSocket while the original `web` connection continues to serve HTTP requests.

## Run the Lab

1. Use a trusted Portchime executable built with the `desktop` feature because the lab creates profiles and grants access to two disposable loopback services. The lab uses Python 3.9 or later and creates a separate Keychain on macOS. On Linux, install `dbus-daemon` and `gnome-keyring` so that the lab can start a private Secret Service.
2. From the repository root, supply the same executable used for the [desktop CLI check](../../ci/desktop.md#reproducing-the-demo) so that both checks exercise the same build. An absolute path also works for a build in another worktree.

   ```sh
   python3 -B -m lab.desktop.run target/release/portchime
   ```

3. Check for `Desktop acceptance passed` and exit status 0. A failed check stops the run. The lab closes the sockets, stops its child processes, and removes the temporary profiles and key store on exit. Use Ctrl+C to interrupt a run so that cleanup can finish.

## Read the Results

- **Before revocation** - The initial list must be empty. With only `code` granted, the list must omit `web`, the open must fail with `access denied`, and the HTTP target must have zero accepts. Both targets must then exchange a marker before the lab revokes `code`.
- **After revocation** - The command must confirm removal within two seconds. The lab tries a fresh masked frame on the original WebSocket and requires both ends to close with zero additional bytes at the target. Note that the local write can complete before the client learns of the closure. Both the running listener and a fresh command must report denial, and the HTTP target must receive the next marker on connection `#1`.
- **After restart** - Only `web` remains available. A fresh grant must allow a new WebSocket while the old handle still fails. Each target should finish with two accepts. Connection `#2` is intentional after restart.

The lab transfers the entire invitation between private terminals, supplies the expected loopback address separately, compares all eight digits, and enters the other terminal's code on each side. Before each grant, the lab reads the full key from the client's terminal again, compares it with the verified key, and checks the service, destination, and revision. Only the test markers and connection numbers appear in the traffic summary.

The first join supplies a different IPv4 loopback address. The client must reject the mismatch before creating its profile, and the same invitation must still work with the correct address.

Note that a fresh command can reject a selector based on the service list alone. The running listener must report both the interruption of the original stream and the host's refusal of Open on the existing session so that a local denial cannot satisfy both checks. On Linux, the retry can reset during connect or on the first read. Both cases require the same command output, a closed socket, and zero additional target accepts.

## Test the Fixtures

Run the tests from the repository root to check the fixtures without an executable or key store.

```sh
python3 -B -m unittest discover -s lab/desktop -v
```

The controls include a WebSocket that still delivers data and an HTTP client that deliberately reconnects. The second HTTP request returns 200, but the change in the target's connection number must fail the continuity check. The retry controls exercise both runners with resets at each stage. They also check that a missing host denial, a refused connection, a timeout, or a received byte still fails the run.
