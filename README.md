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

Pairing needs both Macs on the same network, because an invitation can only be used over a direct connection. Once they are paired, a [relay](#using-a-relay) lets the client connect from anywhere.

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

4. Start the host and leave it running in this terminal. `en0` is usually the Wi-Fi interface. If macOS asks whether Portchime can accept incoming connections, allow it so that the client can reach the host.

   ```sh
   HOST_IP=$(ipconfig getifaddr en0)
   portchime host run --session "$HOST_IP:43773"
   ```

### 2. Pair the Macs

Pairing tells each Mac exactly which device to trust from then on. That trust rests on two checks, and **both are required**.

- **The invitation has to travel over a trusted channel.** It contains the host's public key, so anyone who can replace it can pose as the host, and anyone who can read it can use it first. For example, Universal Clipboard or AirDrop between two Macs signed in to the same Apple Account works well. Do not use a shared chat, or any channel where the sender could be someone else.
- **The codes have to match on both screens.** Compare them on the two displays themselves. Matching codes do not make up for an invitation that came over an untrusted channel.

1. On the host, open a second terminal in the same directory and create an invitation. Keep the screen private, because the QR code and the text below it are the same secret. The invitation lasts ten minutes and can be used once.

   ```sh
   HOST_IP=$(ipconfig getifaddr en0)
   portchime pair invite --bind "$HOST_IP"
   ```

2. On the client, start joining. Set `HOST_IP` to the address read from the host itself, so that an invitation cannot send the client somewhere else. Copy the text of the invitation from the host, and paste it at the prompt. The input stays hidden.

   ```sh
   HOST_IP=192.168.1.10
   CLIENT_IP=$(ipconfig getifaddr en0)
   portchime pair join --create-profile --bind "$CLIENT_IP" --host "$HOST_IP" --label studio
   ```

3. On the host, approve the device. The label is the host's own name for it.

   ```sh
   portchime pair approve --label laptop
   ```

4. Both terminals now show a code such as `01AB 2C3D`. If the codes match, type the code from the other Mac's screen into each terminal. **If they differ, press Enter on a blank line at both prompts and do not continue**, because the two Macs are not connected to each other. Do the same if only one Mac shows a code.

Both terminals end with `Paired. No services granted.` If one of them reports a problem instead, repeat these steps with a new invitation and the same labels. Leave out `--create-profile` if the client already created its profile. The client cannot open anything yet, because pairing and access are separate decisions.

### 3. Grant and Open a Service

1. On the host, grant access to one service. Check the destination that Portchime shows, then type the device's name (`laptop`) to allow it. A blank line or any other name grants nothing.

   ```sh
   portchime grant laptop code
   ```

2. On the client, list the services the host has granted, then open one on a local port. The first word on each line of the list is the service name.

   ```sh
   portchime list studio --bind "$CLIENT_IP" --route "$HOST_IP:43773"
   portchime open studio code --bind "$CLIENT_IP" --route "$HOST_IP:43773" --listen 127.0.0.1:13773
   ```

3. Once the command prints `Listening.`, open `http://127.0.0.1:13773` on the client. Leave the command running for as long as the service is needed, and press Ctrl-C to stop it.

If the connection drops, `open` prints `Connection lost. Reconnecting.` and keeps the local port while it tries again. Connections that were open at that moment close, and Portchime never resends their data, so the application has to reconnect. T3 Code does this without help.

After a change of network, `open` keeps using the `--bind` address if the Mac still has it. Otherwise, it uses the address that macOS would choose for that route. **If `--bind` names a VPN address and the VPN drops, a direct forward can retry from another interface**, so stop the command first if the traffic has to stay on the VPN.

## Using a Relay

A relay is a server that both Macs connect to when neither can reach the other directly. Nothing contacts a relay unless one is given on the command line.

1. On the client, press Ctrl-C to stop any `open` command from the previous steps, because the new one uses the same local port.
2. On the host, choose a relay, stop the running host, and start it again with the relay. This example uses one of the [public relays](https://docs.iroh.computer/concepts/relays) run by the iroh project, which are free, shared, and limited in speed. The iroh project recommends them for development and testing only and does not guarantee that they stay up. A private iroh relay also works if it has a publicly trusted certificate and supports `X25519MLKEM768`.

   ```sh
   portchime host stop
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
