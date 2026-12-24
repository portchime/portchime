# Two-Computer Desktop Test

The two-computer test verifies that a paired device can use two local services over a private network or through a relay, and that revoking one service leaves the other connection intact.

The host and client each run one command in a private foreground terminal. The [test harness](run.py) uses the desktop executable, temporary profiles, and a separate macOS Keychain or Linux Secret Service on each computer. The operator compares both displays and approves the grants. The disposable Mac Keychain stays unlocked during sleep and long pauses, because starting a host or a client command reads its key and a locked store would fail the run for a reason unrelated to forwarding. It holds only the test keys and never asks for a password. The harness runs the traffic checks, removes the test pairing, stops its processes, and deletes its disposable stores on exit.

## Preparation

1. Select two physical Macs or Linux computers on the same private IPv4 network. Use a trusted, isolated link for the optional speed comparison because it opens a temporary, unauthenticated TCP listener for synthetic data. Keep both computers awake and idle during the measurements. Do not change the system clock, firewall rules, or personal key stores.
2. Build the same source on both computers so that differences in the code cannot affect the comparison. Use Python 3.11 or later, Rust via rustup, and the native build tools. On Ubuntu install `build-essential`, `cmake`, `pkg-config`, `libssl-dev`, `libdbus-1-dev`, `dbus-daemon`, and `gnome-keyring`. On macOS use the Xcode Command Line Tools. Run the following from the extracted source directory on each computer.

   ```sh
   python3 --version
   cargo fetch --locked
   cargo build --release --frozen -p portchime --features desktop
   python3 -B lab/physical/run.py --help
   ```

   Note that the default release executable is offline. A different trusted desktop build can be selected with `--exe PATH`. The report records the executable digest separately from the source digest because the platforms can produce different binaries.

3. Set `HOST_IP` and `CLIENT_IP` in each terminal to the actual addresses on the test link. The examples use a private subnet. Use the intended interface on each computer because the client binds to its own address and verifies the host address independently of the invitation.

   ```sh
   HOST_IP=192.168.50.10
   CLIENT_IP=192.168.50.11
   ```

   The host uses UDP port 43773 for service sessions and a temporary UDP port for the invitation. Use the same `--port` on both computers if 43773 is occupied. Both application targets and all client listeners stay on loopback. No SSH access or public discovery is needed, and the harness contacts a relay only with `--relay`. Use `--link wifi`, `--link ethernet`, or `--link mixed` to record the connection type. The examples assume Wi-Fi.

## Run the Test

1. Run the appropriate command below on each computer with `--preflight` appended first. Compare the mode and source fingerprint on both screens because a different build or a missing benchmark option can invalidate the comparison. This check does not start a host or create a profile. The harness also checks the complete source fingerprint over the first approved forward. Use the same source on both computers, including `Cargo.lock`, `ci/desktop.py`, and `lab/physical/run.py`, because the harness compares their contents even when the command lines are identical. On an isolated test link use the following commands to run both the functional checks and the speed comparison. For the functional checks alone, remove `--benchmark --client "$CLIENT_IP"` on the host and `--benchmark` on the client.

   **Host**

   ```sh
   python3 -B lab/physical/run.py host --bind "$HOST_IP" --link wifi \
     --benchmark --client "$CLIENT_IP" --report p06-host.json
   ```

   **Client**

   ```sh
   python3 -B lab/physical/run.py client --bind "$CLIENT_IP" --host "$HOST_IP" --link wifi \
     --benchmark --report p06-client.json
   ```

   The optional comparison accepts 40 direct TCP requests in a fixed sequence from the specified client, for up to five minutes. It defaults to TCP port 43774. Set the same `--control-port` on both computers to use a different port. The comparison alternates 30 pairs of small requests and five pairs of 64 MiB transfers in each direction (1.25 GiB of transfer payload in total). The functional run allows 120 seconds for a 64 MiB paused download (about 4.5 Mbit/s of useful throughput). The optional benchmark keeps the 15-second limit per 64 MiB transfer (about 36 Mbit/s). Use an unmetered connection.

2. Start either command first. Wait for the client to display its private invitation prompt before typing `ready` on the host because the v1 invitation lasts ten minutes from issuance. The invitation timer has not started at this prompt. Type `ready` again to correct a typo, or press Enter on a blank line to stop.
3. Transfer the entire 144-character invitation directly from the trusted host display or over a private, independently authenticated channel because the invitation supplies the host key. Keep the separate expected host address check. Enter the invitation at the hidden client prompt. If the CLI rejects the format or expected address, verify both independently before entering the invitation again. Stop if the address differs because a new entry cannot establish that the host is the intended device. Compare all eight hexadecimal digits on both screens and enter the other screen's code on each device only if they match. Press Enter on a blank line at either comparison to cancel so that the other computer can receive the cancellation. Note that Ctrl-C also interrupts the local host process, so the client may have to wait for its session to time out. If the operating system prompts for network access, verify the executable before deciding. Record whether a prompt appeared and how you answered it separately.
4. Wait for the client to print `Waiting for code on the host.` before answering the first grant, because the client checks its empty list first. At each host prompt, compare the service and disposable loopback destination with the expected destination that the test prints above it, then type `phone` to allow the grant. The three grants are `code`, `web`, and `code` again after restart. No value has to be moved between the computers for a grant. A wrong name or a stale preview allows up to two retries. Check the destination and current revision again because each retry starts a fresh approval. The harness never reuses an answer. A blank line cancels immediately.
5. Wait for both commands to finish because the host checks the actual targets and the client checks the application sockets. Share **only the JSON reports**. The client report is the most useful single file for performance analysis. The host report includes target counts, the local revoke time, and the client's benchmark medians. Both are useful if the commands disagree. Never send a terminal transcript, QR code, invitation, comparison code, profile directory, or database.

## Test Through a Relay

The relay run takes synthetic services through the same steps as the trial for the remote alpha, so that a forwarding problem shows up before a real application is involved. **It does not run T3 Code, so a pass is not evidence that T3 Code recovered.** The owner still has to check T3 Code itself on the second network, after sleep, and after a change of network, using the signed build and the original `open` command.

The run starts on a shared network, because v1 pairing needs a direct connection, and then the client leaves that network.

1. Add the same `--relay` URL to both commands and leave out the benchmark options, because the speed comparison needs a direct link. Note that a public relay can see both IP addresses, the device IDs, and the amount and timing of traffic. The harness uses throwaway keys and synthetic data.

   ```sh
   RELAY=https://use1-1.relay.n0.iroh.link./
   python3 -B lab/physical/run.py host --bind "$HOST_IP" --relay "$RELAY" --report relay-host.json
   python3 -B lab/physical/run.py client --bind "$CLIENT_IP" --host "$HOST_IP" --relay "$RELAY" --report relay-client.json
   ```

2. Pair as described above. The client then asks to be moved. Connect it to the other network (e.g. a phone hotspot), type `ready` on the client, and wait for `Waiting for code on the host.` Only then type `ready` on the host and approve `code` and `web`.
3. With both services open, the client asks for five minutes of sleep and then for a change of network. Do each one and type `ready` once the computer is back online. The client allows 60 seconds from that point for `web` to answer through the original command, and then checks `code`. The `answered_s` entry in the client report is the time from typing `ready` to that answer. It leaves out any reconnecting that happened before then, so it cannot be compared with a recovery target.
4. The harness revokes `code` while `web` stays open, restarts the host, and checks that the same command recovers and that `code` is still blocked. Approve `code` once more to finish.

The client opens both services with one `open --also` command because a relay delivers only to the newest connection from each device. As such, the harness runs no other client command while that one is open. The transfers are 1 MiB rather than 64 MiB because iroh limits its public relays.

The `pauses` entries in the client report record how long the computer slept (`slept_s`) and whether its local address changed (`address_changed`), without the address itself. The client asks once more if it slept for less than four minutes or kept the same address after a move. If the step still cannot be confirmed, the run continues and ends as `unverified` on the client. Note that two networks can happen to assign the same address, and the report cannot tell that apart from a skipped step. **Read the client's result for these steps**, because the host cannot observe them.

The host requires a relayed path at each check. The client leaves out `--bind` with a relay, so a direct path would mean that the run tested something else.

## Timing and Recovery

- **Invitation** - The host displays approximate reminders at 60, 30, and 10 seconds remaining. The v1 deadline covers both the transfer and comparison. If the invitation expires before a save, check both screens and clocks. Type `ready` again on the host only if both commands are still waiting. Use the fresh invitation and repeat both comparisons. The harness keeps the existing profiles. Note that the client creates its profile only after the first valid invitation passes the initial checks.
- **Interrupted confirmation** - Stop and compare both reports because one computer may have saved the pairing. A missing receipt does not prove the other save failed. The harness checks the local disposable database after the writer stops and before cleanup. Only an ordinary expiry with no evidence of a local save allows an in-place retry. An uncertain result ends the disposable run. See [Recovering an Incomplete Pairing](../../ci/pairing.md#recovering-an-incomplete-pairing) for retained v1 profiles.
- **Grant** - The host can leave the private prompt open beyond 180 seconds. The client allows 25 seconds for a list request and all of its retries. An unchanged list starts a 1.25-second pause before the next poll. An unchanged list means the operator can still be deciding. While waiting for a grant, only a failed read-only list can retry automatically. A connection failure, interruption, or network timeout allows up to two retries within the same 25-second budget. The report retains each category and count under `grant_poll_failures`. A third consecutive failure, an exhausted budget, an unexpected grant change, or another error stops the run. Press Ctrl-C on either computer to interrupt its command.
- **Network** - The harness allows 25 seconds for an ordinary socket operation or network command. In a relay run the host waits up to an hour for the client at each pause. After a grant the host can wait up to 180 seconds for the next target connection because the client must finish several bounded checks before connecting. This wait starts after the grant. It cannot expire the approval prompt. The functional download and optional comparison retain their separate limits above. Increasing these limits to cover human input would delay detection of stalled traffic.

## Expected Evidence

| Check | Expected Result |
| --- | --- |
| Pairing and denial | The initial list is empty. Granting only `code` leaves `web` unavailable. The client finds no `web` in its list and refuses to open it (`client_rejected_unlisted_web`). The host observes zero `web` accepts. An occupied local port is refused. |
| Active traffic | A masked WebSocket echo and persistent HTTP request succeed. The host reports the selected path with one active stream for each service. A run without `--relay` requires a direct path. Applying an unchanged catalog removes no grants. |
| Revoke | The host observes TCP teardown when the local command returns, within two seconds including process startup. Only then does the client attempt a new masked frame. The target receives no further bytes. A new request through the original listener reaches the host, which refuses Open (`retained_session_denied`). In a relay run the same command also carries `web`, so the check is that the request closes, the command reports that access to `code` was removed, and it keeps running. A second HTTP exchange succeeds on the original socket at both ends. |
| Restart and replacement | The previous HTTP connection ends. The `web` command from before the restart answers again on the same port without being restarted (`answered_s`). Only `web` remains authorized, and a new command can reuse the port. Regranting `code` changes its grant ID. The [Rust tests](../../crates/portchime/src/host/grant_tests.rs) separately send stale and unauthorized Open requests to the host. |
| Forwarding and unpair | Both half-closes, concurrent traffic during a paused download, and byte checks pass. Unpair closes both live services, denies the client another list, and leaves no peer or grant in the host database. A complete direct run expects three `code` accepts and at least 11 `web` accepts (51 with the comparison). An attempt cut off by the restart adds one and is counted in `interrupted_probes`. |

Schema 4 reports identify the base commit separately from the source tree in a transfer archive. The source fingerprint covers the test inputs, while the binary digest identifies the executable used. A modified checkout reports a null tree ID and `modified_inputs` set to true because its base commit alone cannot identify the changes.

The report includes a shared run ID once the first authorized connection succeeds, platform and build details, completed checks, elapsed times, and aggregate CPU seconds for completed child processes. Stage durations include operator input. Each `pairing_attempts` entry records the outcome, elapsed seconds, and local save. Compare `local_save` in both reports because `peer_save` records only what the protocol reported. A successful pairing remains in the history after the final unpair. Check `cleanup` for the result of disposing of the test stores. If cleanup also fails, the report retains the first failure, status, and applicable system error number. Once the role has stopped its own commands, the harness ignores hangup and termination signals so that the disposable store and directory can be removed. A first signal before that point can be reported as a cancellation even if the role had already failed. Ctrl-C remains available if cleanup stalls.

The `timing_s` entries separate local prompt time (`operator`), pauses between client checks and waits for target connections (`peer_wait`), timed network operations (`network`), local commands (`local`), and the remaining pairing command time (`pairing_exchange`). The harness samples terminal mode every 50 ms so that only the CLI reads private values. Note that short prompts can fall between samples. Pairing exchange time includes waiting for the other operator. Network time covers measured calls, including process startup for network commands. These samples do not account for every part of a stage.

On the retained listener, the retry can connect or reset during connection establishment. Both require the original CLI to report the interrupted forward, host refusal on that session, and access denial in order. No extra standard output is allowed after `Listening.` because it could hide unexpected CLI behavior. A partial ready line must complete within the same 25-second limit. A reset alone cannot establish denial.

The host measures revocation locally because subtracting timestamps on different computers would include clock error. The client reports whether the fresh marker was submitted or the local socket was already closed. The host checks for any unexpected byte in both cases.

| Status | Interpretation |
| --- | --- |
| `passed` (exit 0) | All selected checks passed. |
| `below_threshold` (exit 2) | The functional and integrity checks passed. At least one median transfer rate was below 50% of direct TCP. Keep the samples so the two directions can be analyzed independently. |
| `unverified` (exit 3) | Every check passed, but the client could not confirm the sleep, the move, or the change of network. Do not count the run toward the trial. |
| `failed` (exit 1) | Check the failing stage and failure category. A timeout or incorrect byte is a failure even when other transfers worked. |
| `interrupted` (exit 130) or `running` | The run is incomplete. A hard stop can leave the last checkpoint and prevent cleanup. |

If either command fails, press Ctrl-C on the other computer so it can clean up. Keep the partial reports. Retry from the beginning with new filenames because the harness refuses to overwrite a report. An early failure can precede the shared run ID. Include which computer ran each role and any firewall or connection interruption observations without private addresses. Note that the reports cannot establish whether two computers are physically distinct.

## Local Rehearsal

Run the following commands on a single computer to exercise the fixtures and two private test terminals without another operator. The [rehearsal](rehearse.py) types a wrong device name at the third grant, checks the successful retry and both reports, and verifies that private input did not appear in redirected output. The rehearsal records `loopback` so it cannot be counted as a physical run. Add `--reports DIRECTORY` to keep the JSON checkpoints after success or failure. Use a directory without `host.json` or `client.json` because the harness preserves existing reports.

```sh
python3 -B -m unittest discover -s lab/physical
python3 -B lab/physical/rehearse.py
```

Add `--relay URL` to rehearse the relay run. The rehearsal answers each pause immediately, so it does not cover sleep or a change of network. Note that a public relay is an outside service. Use one only for a deliberate manual check.

The [desktop verification procedure](../../ci/desktop.md) covers the separate deterministic held dial, storage failure, and stalled upload tests. No test-only admission or cancellation switch is present in the desktop executable.
