# Desktop Acceptance Lab

The desktop acceptance lab verifies that revoking `code` stops an active WebSocket while the original `web` connection continues to serve HTTP requests.

## Run the Lab

1. Use a trusted Portchime executable built with the `desktop` feature because the lab creates profiles and grants access to two disposable loopback services. The lab uses Python 3.9 or later and creates a separate Keychain on macOS. On Linux, install `dbus-daemon` and `gnome-keyring` so that the lab can start a private Secret Service.
2. From the repository root, supply the executable path so that the lab can exercise a build in another worktree.

   ```sh
   python3 -B -m lab.desktop.run ../portchime-p06-desktop/target/release/portchime
   ```

3. Check for `Desktop acceptance passed` and exit status 0. A failed check stops the run. The lab closes the sockets, stops its child processes, and removes the temporary profiles and key store on exit. Use Ctrl+C to interrupt a run so that cleanup can finish.

## Read the Results

- **Before revocation** - The initial list must be empty. With only `code` granted, the list must omit `web`, the open must fail with `access denied`, and the HTTP target must have zero accepts. Both targets must then exchange a marker before the lab revokes `code`.
- **After revocation** - The command must confirm removal within two seconds. The lab tries a fresh masked frame on the original WebSocket and requires both ends to close with zero additional bytes at the target. Note that the local write can complete before the client learns of the closure. Both the running listener and a fresh command must report denial, and the HTTP target must receive the next marker on connection `#1`.
- **After restart** - Only `web` remains available. A fresh grant must allow a new WebSocket while the old handle still fails. Each target should finish with two accepts. Connection `#2` is intentional after restart.

The lab transfers the invitation between private terminals, compares both codes, and verifies the client's full public key and the grant destination. Only the test markers and connection numbers appear in the traffic summary. Note that a fresh CLI command checks the service list before binding. The retry on the running listener exercises a new Open on the existing session.

## Test the Fixtures

Run the tests from the repository root to check the fixtures without an executable or key store.

```sh
python3 -B -m unittest discover -s lab/desktop -v
```

The controls include a WebSocket that still delivers data and an HTTP client that deliberately reconnects. The second HTTP request returns 200, but the change in the target's connection number must fail the continuity check.
