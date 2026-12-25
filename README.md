# Portchime

Portchime is a Rust command-line utility that lets one Mac open individual services on another Mac over an encrypted connection, whether both are on the same network or far apart.

The owner decides which paired device can open which service. For example, a laptop can use T3 Code running on a desktop Mac while T3 Code itself listens only on that Mac's loopback address.

Portchime controls who can reach a service through Portchime, and nothing else. Set each application to listen only on loopback (`127.0.0.1` or `::1`), because one that listens on every interface can still be reached from the network directly. Each application also needs its own login. Note that a grant covers an address and port, so whichever program is listening there is the one that gets shared.

**This is an alpha release, and its security has not been independently reviewed.** Do not rely on Portchime to protect sensitive services yet. See [Known Limits](#known-limits) before using it.

[Installation](#installation) | [Connecting Two Macs](#connecting-two-macs) | [Using a Relay](#using-a-relay) | [Removing Access](#removing-access) | [Known Limits](#known-limits) | [Service Configuration](#service-configuration)

## Installation

### Precompiled CLI

1. Open [GitHub Releases](https://github.com/portchime/portchime/releases) and download `SHA256SUMS` and the executable for the target platform into an empty directory. Select both files from the same release because each version uses the same filenames.

   | Platform | Executable | Includes |
   | --- | --- | --- |
   | macOS on Apple silicon | `portchime-macos-arm64` | Pairing, forwarding, and configuration |
   | Linux x86-64 | `portchime-linux-x86_64` | Configuration commands only, which work offline |

2. From the download directory, verify the checksum and use the [GitHub CLI](https://cli.github.com/) to confirm that the Portchime release workflow built the executable from `main`. On Linux, set `binary=portchime-linux-x86_64` in the first line. Stop if either check fails.

   ```sh
   binary=portchime-macos-arm64
   grep "  $binary$" SHA256SUMS | shasum -a 256 -c -
   gh attestation verify "$binary" --repo portchime/portchime \
     --signer-workflow portchime/portchime/.github/workflows/release.yml \
     --source-ref refs/heads/main
   ```

3. Install the verified executable as `portchime` for the current user. The `-m 755` option sets execute permission because the download may omit it. Add `$HOME/.local/bin` to `PATH` if needed.

   ```sh
   mkdir -p "$HOME/.local/bin"
   install -m 755 "$binary" "$HOME/.local/bin/portchime"
   "$HOME/.local/bin/portchime" --version
   ```

The release workflow signs the macOS CLI with a Developer ID Application certificate and submits the executable to Apple for notarization. Note that [0.1.0-alpha.3](https://github.com/portchime/portchime/blob/v0.1.0-alpha.3/README.md#precompiled-cli) and [0.1.0-alpha.4](https://github.com/portchime/portchime/blob/v0.1.0-alpha.4/README.md#precompiled-cli) use archives. Signing and notarization started with `0.1.0-alpha.4`. Versions through `0.1.0-alpha.2` require a source installation.

### From Source

Install [Rust](https://rustup.rs/) and run the following command from the root of the repository. The `--locked` option tells Cargo to use the dependency versions recorded in `Cargo.lock`. The `desktop` feature adds pairing and forwarding. Without it, Portchime only includes the offline configuration commands.

```sh
cargo install --path crates/portchime --locked --features desktop
```

Note that macOS can refuse to let a new unsigned build read a key that an earlier build saved. Use the signed download for profiles that need to last.

## Connecting Two Macs

The **host** is the Mac running the service, and the **client** is the Mac that will use it. Install Portchime on both. The examples call the host `studio` and the client `laptop`, and they share a T3 Code server on port 3773 under the name `code`.

Pairing needs both Macs on the same network, because the two Macs connect directly while pairing. Once they are paired, a [relay](#using-a-relay) lets the client connect from anywhere.

### 1. Start the Host

1. On the host, create a sample configuration.

   ```sh
   portchime init
   ```

2. Edit `portchime.yaml` so that it contains only the services to share (see [Service Configuration](#service-configuration)). The sample enables a service called `web` and leaves `code` commented out, so replace its contents with the following for this example, and then check the file.

   ```yaml
   services:
     code: "127.0.0.1:3773"
   ```

   ```sh
   portchime config check
   ```

3. Create the host profile, which stores the host's private key in the macOS Keychain. This is only needed once. Run the host commands from the same directory each time, because the profile is tied to this configuration file.

   ```sh
   portchime host setup
   ```

4. Find the host's IP address on the local network. `en0` is usually Wi-Fi.

   ```sh
   HOST_IP=$(ipconfig getifaddr en0)
   echo "Host IP: $HOST_IP"
   ```

   If `Host IP:` is empty (for example, on a Mac using Ethernet or a USB adapter), open **System Settings > Network**, select the active connection, click **Details...**, and set `HOST_IP` to the **IP address** shown there (such as `HOST_IP=192.168.1.10`). Note the address, because the client needs it in Step 3.

5. Start the host and leave it running in this terminal. If macOS asks whether Portchime can accept incoming connections, allow it so that the client can reach the host.

   ```sh
   portchime host run --session "$HOST_IP:43773"
   ```

### 2. Pair the Macs

Pairing tells each Mac which device to trust from then on. The host shows a ten-digit code, the client enters it, and then both Macs display three words. The code proves that both Macs mean the same attempt, and the three words confirm both devices.

**Compare all three words, in the same order, on both screens before typing `match`.** If any word differs, the order differs, or only one Mac shows the words, **press Enter on a blank line (or Control-C) on both Macs to cancel and do not continue**. Confirming a mismatched or missing screen can pair the wrong device.

1. **On the host**, open a second terminal in the same directory and start pairing with the name the host will use for the client (`laptop`). Leave this terminal open until pairing finishes.

   ```sh
   portchime pair invite laptop
   ```

   The host uses the network from `host run --session` automatically (pass `--bind <IP>` to choose another network). It prints a ten-digit code and a fallback address:

   ```text
   Code     074 538 0261
   Address  192.168.1.10:52811  (only if the other device asks for it)
   Expires in 5 minutes and works once. Press Control-C to cancel.
   ```

   Note that Apple's Terminal does not need separate permission for the local network, while macOS may ask for local network access when Portchime runs from another terminal app. Allow it so that the two Macs can find each other. If macOS blocks local network access, Portchime reports that it cannot use the local network - allow the terminal app in **System Settings > Privacy & Security > Local Network** and try again.

2. **On the client**, start joining with the name the client will use for the host (`studio`). `--create-profile` creates the client's profile and key in the macOS Keychain on first use. Leave out `--create-profile` if the client already created its profile on an earlier attempt.

   ```sh
   portchime pair join studio --create-profile
   ```

   If macOS asks whether the terminal app can find devices on local networks, allow it (or enable it in **System Settings > Privacy & Security > Local Network** if it was previously declined). If the client has more than one suitable network (such as Wi-Fi and Ethernet), Portchime lists them and asks for the number of the network shared with the host.

   Type the ten-digit code shown on the host screen at the prompt (spaces are optional). The digits stay visible while typing so that typos are easy to spot. If a typo fails the check digit, Portchime asks for the digits again without using up an attempt.

   ```text
   Enter the code shown on the other Mac: 074 538 0261
   Looking for the other Mac...
   ```

   **If the client cannot find the host** (for example, on a network that blocks local discovery), Portchime asks for the host's address:

   ```text
   Could not find the other Mac. Enter the address on its screen, or press Enter to cancel:
   ```

   Type the `Address` shown on the host screen (such as `192.168.1.10:52811`), or pass `--address 192.168.1.10:52811` to `pair join` to skip the search.

3. **On both Macs**, Portchime shows three words and prompts for confirmation:

   ```text
   Compare all three words, in this order, with the other screen.

       harbor   walnut   lantern

   Type "match" only if they are the same on both screens. Press Enter to cancel: match
   Approved here. Waiting for the other device...
   Paired with laptop. Nothing is shared yet.
   ```

   Check all three words in order on both displays. **Only if every word is the same and in the same order on both screens**, type `match` and press Enter on each Mac. Either Mac can go first, and the words stay visible while waiting for the other Mac. **If anything differs or one screen is missing the words, press Enter on a blank line on both Macs to cancel.** Nothing is saved when either side cancels.

Both terminals finish with `Paired with laptop. Nothing is shared yet.` on the host and `Paired with studio. Nothing is shared yet.` on the client. The client cannot open anything yet, because pairing and access are separate decisions.

**If one Mac says it saved the pairing and the other did not** (for example, one screen reports that the other device did not confirm, or that the connection was lost after approval), check the other Mac's screen. If it shows an error, run `portchime pair invite laptop` on the host and `portchime pair join studio` on the client again with the same names (leaving out `--create-profile` once the client profile exists). Pairing again with the same names finishes the missing side without changing an existing pairing or granting any services (the Mac that already saved prints `Paired with <name>. Existing access has not changed.`).

### 3. Grant and Open a Service

1. **On the host**, grant access to one service. Check the destination that Portchime shows, then type the device's name (`laptop`) to allow it. A blank line or any other name grants nothing.

   ```sh
   portchime grant laptop code
   ```

2. **On the client**, set `HOST_IP` to the address noted in Step 1 on the host (replace `192.168.1.10` with that IP), list the services the host has granted, and open one on a local port. If `ipconfig getifaddr en0` prints nothing for `CLIENT_IP`, look up the client's IP address in **System Settings > Network** and set `CLIENT_IP` manually (such as `CLIENT_IP=192.168.1.11`). The first word on each line of the list is the service name.

   ```sh
   HOST_IP=192.168.1.10
   CLIENT_IP=$(ipconfig getifaddr en0)
   portchime list studio --bind "$CLIENT_IP" --route "$HOST_IP:43773"
   portchime open studio code --bind "$CLIENT_IP" --route "$HOST_IP:43773" --listen 127.0.0.1:13773
   ```

3. **On the client**, once the command prints `Listening.`, open `http://127.0.0.1:13773`. Leave the command running for as long as the service is needed, and press Ctrl-C to stop it.

If the connection drops, `open` prints `Connection lost. Reconnecting.` and keeps the local port while it tries again. Connections that were open at that moment close, and Portchime never resends their data, so the application has to reconnect. T3 Code does this without help.

After a change of network, `open` keeps using the `--bind` address if the Mac still has it. Otherwise, it uses the address that macOS would choose for that route. **If `--bind` names a VPN address and the VPN drops, a direct forward can retry from another interface**, so stop the command first if the traffic has to stay on the VPN.

## Using a Relay

A relay is a server that both Macs connect to when neither can reach the other directly. Nothing contacts a relay unless one is given on the command line.

1. On the client, press Ctrl-C to stop any `open` command from the previous steps, because the new one uses the same local port.
2. On the host, choose a relay, stop the running host, and start it again with the relay. This example uses one of the [public relays](https://docs.iroh.computer/concepts/relays) run by the iroh project, which are free, shared, and limited in speed. The iroh project recommends them for development and testing only and does not guarantee that they stay up. A private iroh relay also works if it has a publicly trusted certificate and supports `X25519MLKEM768`.

   ```sh
   portchime host stop
   HOST_IP=${HOST_IP:-$(ipconfig getifaddr en0)}
   portchime host run --session "$HOST_IP:43773" --relay https://use1-1.relay.n0.iroh.link./
   ```

   In another terminal, `portchime status` should include `Relay connected.`

3. On the client, use the same relay as the route. Without `--bind`, everything stays on the relay, and the forward keeps working when the client moves to another network. Adding `--bind "$CLIENT_IP"` lets the session move to a faster direct path while both Macs are on the same network.

   ```sh
   RELAY=https://use1-1.relay.n0.iroh.link./
   portchime open studio code --route "$RELAY" --listen 127.0.0.1:13773
   ```

4. To use more than one service, add each one to `portchime.yaml` and grant it first. For example, after adding `web: "127.0.0.1:8080"` under `services`, run the following on the host. Existing grants stay in place because `code` did not change.

   ```sh
   portchime config apply
   portchime grant laptop web
   ```

5. On the client, stop the running `open` and start one command that carries both services. **Use a single `open` for each device with a relay**, because a relay only delivers to the newest connection from each device. A second `open` from the same profile refuses to start. The `--also` option adds a service on its own local port.

   ```sh
   portchime open studio code --route "$RELAY" --listen 127.0.0.1:13773 --also web=127.0.0.1:18080
   ```

A relay cannot read what passes through it. However, it can see both IP addresses, the device IDs, the protocol name, and the time and amount of traffic. Note that running `list` through a relay interrupts an open forward until the list finishes, so run it before opening a service.

## Removing Access

Run these commands on the host. Access ends right away, even for a connection that is in use.

| Command | Effect |
| --- | --- |
| `portchime revoke laptop code` | Stops one service and leaves the others running. It stays blocked after the host restarts. An `open` command that carries other services continues with those, and one that has none left exits with `access denied`. |
| `portchime unpair laptop` | Removes the device and all of its grants. Its `open` commands exit and say that the host no longer recognizes the device. Pair again to restore it. |
| `portchime status` | Shows each device, its path (direct or relayed), and its services |
| `portchime host stop` | Stops the host. Grants are kept for the next start. |

Note that Portchime cannot undo what an application already did or end a login that the application issued. If a device is lost, unpair it and also sign it out of each application.

## Known Limits

- **Security** - No one outside the project has reviewed the pairing, encryption, or revocation.
- **Pairing attempt limit** - Each profile can show at most three pairing codes and enter at most three pairing codes in 15 minutes, counted separately. Mistakes caught locally before sending (such as a mistyped check digit) do not count against the limit.
- **Single-use codes on shared networks** - Anyone on the same network can see the first three digits of an active code and connect first, using up that code without being able to pair. Guessing the six secret digits fails after one try, and the three words still have to match on both screens. Run `portchime pair invite` again for a new code if this happens.
- **One direction for each pairing** - The client can open the host's services, and not the other way around. For the reverse, pair again with the roles swapped and give the new profiles their own directory with `--profile` (e.g. `--profile "$HOME/.portchime-reverse"`).
- **Four forwards per device** - Without a relay, each device can run four `open` commands at once. A fifth prints `Listening.` but refuses traffic until one of the others ends. With a relay, use one `open` command and add services with `--also`.
- **Slow transfers on the public relays** - iroh limits their speed. A 2 MiB download took 17 seconds in one test, so the first load of a web application can take a while. Traffic between two different private networks normally stays on the relay, with or without `--bind`.
- **Paused downloads** - If an application stops reading for more than a minute, the transfer can end early with an error. Start it again to get the whole file.
- **Sleep** - The host has to stay awake. A client reconnects after it wakes.

## Service Configuration

Each entry in the YAML `services` mapping associates a service name with a loopback IP address and TCP port. For example, if the application associated with `code` starts listening on a different port, only the port number needs to be updated. The service name stays the same.

```yaml
services:
  code: "127.0.0.1:3773"
  web: "[::1]:8080"
```

The file must contain a single YAML document with only the `services` mapping and at least one service. Portchime limits the file to 1 MiB and rejects anchors, aliases, and merge keys to bound the work required to parse it. Service names and destinations must be readable strings. Portchime rejects binary tags and duplicate names so that an encoded key cannot silently replace another entry.

- **Service name** - A unique string starting with an ASCII letter or digit, followed by any combination of ASCII letters, digits, hyphens (`-`), and underscores (`_`). Quote names such as `"123"` and `"true"` so that YAML treats them as strings.
- **Destination** - A numeric IPv4 or IPv6 loopback address and a TCP port from 1 to 65535. Enclose IPv6 addresses in brackets and quote the full destination (e.g. `"[::1]:8080"`) because YAML uses brackets for sequences.

Portchime requires a numeric IP address so that the destination can be validated without a DNS lookup. Hostnames, URLs, and IPv6 zone identifiers are rejected.

## Configuration Commands

Portchime uses `portchime.yaml` in the current directory by default. Use `--config PATH` to select another file, including a file with a `.yml` extension (e.g. `portchime --config portchime.yml config check`).

1. Run `portchime init` to create a sample configuration, then edit the file to define the local services. To prevent accidental overwrites, `init` fails if the file already exists.
2. Run `portchime config check` to validate the file. A missing or invalid file results in a nonzero exit status. Note that Portchime does not connect to the services, so a successful check does not indicate whether the services are running.
3. Run `portchime config show` to review the configured services in name order. `config show` redacts the IP addresses and ports, but **service names remain visible**. Review the names before sharing the output.

   ```text
   code -> [redacted]
   web -> [redacted]
   ```

## Contributing

See the [contribution guide](https://github.com/portchime/portchime/blob/main/CONTRIBUTING.md) for development setup, testing, and Conventional Commit titles. The [release guide](https://github.com/portchime/portchime/blob/main/RELEASING.md) describes how release-plz manages versions and publishes Portchime.

## License

Portchime is licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0). Run `portchime --licenses` to read the license and third-party notices offline. The same text is available as `LICENSES.txt` on the release page.
