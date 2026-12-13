# Portchime

Portchime is a Rust command-line utility for defining which local TCP services a host will make available to paired devices.

Note that this alpha release is limited to creating, validating, and displaying the service configuration. Portchime performs these operations offline. Device pairing, encrypted forwarding, and notifications are planned for future releases.

## Installation

Install Portchime from the root of the repository. The `--locked` option tells Cargo to use the dependency versions recorded in `Cargo.lock`.

```sh
cargo install --path crates/portchime --locked
```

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

## Setup & Validation

Portchime uses `portchime.yaml` in the current directory by default. Use `--config PATH` to select another file, including a file with a `.yml` extension (e.g. `portchime --config portchime.yml config check`).

1. Run `portchime init` to create a sample configuration, then edit the file to define the local services. To prevent accidental overwrites, `init` fails if the file already exists.
2. Run `portchime config check` to validate the file. A missing or invalid file results in a nonzero exit status. Note that Portchime does not connect to the services, so a successful check does not indicate whether the services are running.
3. Run `portchime config show` to review the configured services in name order. Portchime redacts the IP addresses and ports, but **service names remain visible**. Review the names before sharing the output.

   ```text
   code -> [redacted]
   web -> [redacted]
   ```

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
