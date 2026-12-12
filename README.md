# Portchime

Portchime is a Rust command-line utility for defining which local TCP services a host will make available to paired devices.

Note that this alpha release is limited to creating, validating, and displaying the service configuration. Portchime performs these operations offline. Device pairing, encrypted forwarding, and notifications are planned for future releases.

## Installation

To install the alpha release from crates.io, specify the version explicitly. The `--locked` option tells Cargo to use the dependency versions recorded in `Cargo.lock`.

```sh
cargo install portchime --version 0.1.0-alpha.1 --locked
```

When testing local changes, run `cargo install --path crates/portchime --locked` from the root of the repository so that Cargo builds Portchime from the local checkout.

## Service Configuration

Each entry in the `[services]` table associates a service name with a loopback IP address and TCP port. For example, if the application associated with `code` in the configuration below starts listening on a different port, only the port number needs to be updated. The service name stays the same.

```toml
[services]
code = "127.0.0.1:3773"
web = "[::1]:8080"
```

Portchime supports a single `[services]` table with at least one entry.

- **Service name** - A unique name starting with an ASCII letter or digit, followed by any combination of ASCII letters, digits, hyphens (`-`), and underscores (`_`)
- **Destination** - An IPv4 or IPv6 loopback address and a TCP port from 1 to 65535

Portchime requires a numeric IP address so that the destination can be validated without a DNS lookup. Hostnames and URLs are rejected. Note that IPv6 addresses must be enclosed in brackets (e.g. `[::1]:8080`) to distinguish the address from the port.

## Setup & Validation

Portchime uses `portchime.toml` in the current directory by default. To maintain multiple configurations (e.g. one per project), specify `--config PATH` with each command.

1. Run `portchime init` to create a sample configuration, then edit the file to define the local services. To prevent accidental overwrites, `init` fails if the file already exists.
2. Run `portchime config check` to validate the file. A missing or invalid file results in a nonzero exit status. Note that Portchime does not connect to the services, so a successful check does not indicate whether the services are running.
3. Run `portchime config show` to review the configured services in name order. Portchime redacts the IP addresses and ports, but **service names remain visible**. Review the names before sharing the output.

   ```text
   code -> [redacted]
   web -> [redacted]
   ```

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
