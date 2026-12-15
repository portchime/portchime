# Two-Computer Desktop Test

The two-computer test verifies that a paired device can use two local services over a private network and that revoking one service leaves the other connection intact.

The host and client each run one command in a private foreground terminal. The [test harness](run.py) uses the desktop executable, temporary profiles, and a separate macOS Keychain or Linux Secret Service on each computer. The operator compares both displays and approves the grants. The disposable Mac Keychain locks on sleep and after 15 idle minutes so that a five-minute pause at the prompts does not prevent the host from restarting. The harness runs the traffic checks, removes the test pairing, stops its processes, and deletes its disposable stores on exit.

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

   The host uses UDP port 43773 for service sessions and a temporary UDP port for the invitation. Use the same `--port` on both computers if 43773 is occupied. Both application targets and all client listeners stay on loopback. No SSH access, public discovery, or relay is needed. Use `--link wifi`, `--link ethernet`, or `--link mixed` to record the connection type. The examples assume Wi-Fi.

## Run the Test

1. Run the appropriate command below on each computer with `--preflight` appended first. Compare the mode and source fingerprint on both screens because a different build or a missing benchmark option can invalidate the comparison. This check does not start a host or create a profile. The harness also checks the complete source fingerprint over the first approved forward. Prepare the client command before starting the host because the invitation expires in two minutes. On an isolated test link use the following commands to run both the functional checks and the speed comparison. For the functional checks alone, remove `--benchmark --client "$CLIENT_IP"` on the host and `--benchmark` on the client.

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

2. Transfer the invitation directly from the trusted host display or over a private, independently authenticated channel because the invitation supplies the host key. Enter the invitation at the hidden client prompt. Compare all eight digits on both screens and enter the other screen's code on each device only if they match. Press Enter on a blank line to cancel. If the operating system prompts for network access, verify the executable before deciding. Record whether a prompt appeared and how you answered it separately.
3. Wait for the client to verify its empty list and display its full public key. At each host prompt, confirm the expected device (`phone`), service, and disposable loopback destination before entering that key. The three grants are `code`, `web`, and `code` again after restart. The test uses the local name `laptop` for the host. Keep the client terminal available for all three prompts. The test prints the expected destination on the host's private terminal before each prompt. Compare that address with the actual preview. A mistyped key allows up to two retries with fresh previews within the same three-minute window. A blank line cancels immediately. If the displays disagree, cancel the run.
4. Wait for both commands to finish because the host checks the actual targets and the client checks the application sockets. Share **only the JSON reports**. The client report is the most useful single file for performance analysis. The host report includes target counts, the local revoke time, and the client's benchmark medians. Both are useful if the commands disagree. Never send a terminal transcript, QR code, invitation, comparison code, key, profile directory, or database.

## Expected Evidence

| Check | Expected Result |
| --- | --- |
| Pairing and denial | The initial list is empty. Granting only `code` leaves `web` unavailable. The test fixture supplies the hidden service ID for a check with the wrong grant. The client rejects the pair of IDs against its current list before sending Open (`client_rejected_unlisted_web`). The host observes zero `web` accepts. An occupied local port is refused. |
| Active traffic | A masked WebSocket echo and persistent HTTP request succeed. The host reports a selected direct path with one active stream for each service. Applying an unchanged catalog removes no grants. |
| Revoke | The host observes TCP teardown when the local command returns, within two seconds including process startup. Only then does the client attempt a new masked frame. The target receives no further bytes. A new request through the original listener reaches the host, which refuses Open (`retained_session_denied`). A second HTTP exchange succeeds on the original socket at both ends. |
| Restart and replacement | The previous HTTP session ends. Only `web` remains authorized after restart. Regranting `code` changes its grant ID. The client refuses the old IDs locally (`client_rejected_stale_selector`), and the replacement opens on the original local port. The [Rust tests](../../crates/portchime/src/host/grant_tests.rs) separately send stale and unauthorized Open requests to the host. |
| Forwarding and unpair | Both half-closes, concurrent traffic during a paused download, and byte checks pass. Unpair closes both live services, denies the client another list, and leaves no peer or grant in the host database. A complete run expects three `code` accepts and ten `web` accepts (50 with the comparison). |

Schema 2 reports identify the base commit separately from the source tree in a transfer archive. The source fingerprint covers the test inputs, while the binary digest identifies the executable used. A modified checkout reports a null tree ID and `modified_inputs` set to true because its base commit alone cannot identify the changes.

The report includes a shared run ID once the first authorized connection succeeds, platform and build details, completed checks, elapsed times, and aggregate CPU seconds for completed child processes. Stage durations include operator input. The host measures revocation locally because subtracting timestamps on different computers would include clock error. The client reports whether the fresh marker was submitted or the local socket was already closed. The host checks for any unexpected byte in both cases.

| Status | Interpretation |
| --- | --- |
| `passed` (exit 0) | All selected checks passed. |
| `below_threshold` (exit 2) | The functional and integrity checks passed. At least one median transfer rate was below 50% of direct TCP. Keep the samples so the two directions can be analyzed independently. |
| `failed` (exit 1) | Check the failing stage and failure category. A timeout or incorrect byte is a failure even when other transfers worked. |
| `interrupted` (exit 130) or `running` | The run is incomplete. A hard stop can leave the last checkpoint and prevent cleanup. |

If either command fails, press Ctrl-C on the other computer so it can clean up. Keep the partial reports. Retry from the beginning with new filenames because the harness refuses to overwrite a report. An early failure can precede the shared run ID. Include which computer ran each role and any firewall or connection interruption observations without private addresses. Note that the reports cannot establish whether two computers are physically distinct.

## Local Rehearsal

Run the following commands on a single computer to exercise the fixtures and two private test terminals without another operator. The [rehearsal](rehearse.py) submits an incorrect key at the third grant, checks the successful retry and both reports, and verifies that private input did not appear in redirected output. The rehearsal records `loopback` so it cannot be counted as a physical run.

```sh
python3 -B -m unittest discover -s lab/physical
python3 -B lab/physical/rehearse.py
```

The [desktop verification procedure](../../ci/desktop.md) covers the separate deterministic held dial, storage failure, and stalled upload tests. No test-only admission or cancellation switch is present in the desktop executable.
