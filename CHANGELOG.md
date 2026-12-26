# Changelog

## [Unreleased]

## [0.1.0-alpha.7](https://github.com/portchime/portchime/compare/v0.1.0-alpha.6...v0.1.0-alpha.7) - 2026-12-26

### Added

- *(pairing)* [**breaking**] pair with a ten-digit code and three words ([#49](https://github.com/portchime/portchime/pull/49))

### Other

- *(relay)* keep a host's port free until it starts again ([#53](https://github.com/portchime/portchime/pull/53))
- *(deps)* bump base64 from 0.22.1 to 0.23.1 ([#40](https://github.com/portchime/portchime/pull/40))
- take the Rust version from the toolchain file ([#48](https://github.com/portchime/portchime/pull/48))

### Breaking Changes

- **Pairing now uses a ten-digit code and three words instead of an invitation.** Run `portchime pair invite <device>` on the host and `portchime pair join <host>` on the client, and approve on both screens. The commands `pair approve` and `pair cancel` and the `--host` and `--label` options are gone. Both devices need this version to pair with each other, including the Android app.
- **The first command that opens a profile upgrades it to schema version 5.** Paired devices and their grants stay as they are, so nothing has to be paired again. An older version cannot open an upgraded profile, so keep a copy of the profile directory if going back has to remain possible.
- Pairing is now part of the `desktop` and `client` features. A build with only `host` and `network` can no longer pair.

## [0.1.0-alpha.6](https://github.com/portchime/portchime/compare/v0.1.0-alpha.5...v0.1.0-alpha.6) - 2026-12-24

### Added

- *(android)* open a Mac's services from a phone ([#45](https://github.com/portchime/portchime/pull/45))
- *(desktop)* [**breaking**] open individual services on a paired Mac from any network ([#31](https://github.com/portchime/portchime/pull/31))
- *(forward)* forward one named TCP service in the internal lab ([#16](https://github.com/portchime/portchime/pull/16))
- *(pairing)* [**breaking**] pair devices without granting service access ([#11](https://github.com/portchime/portchime/pull/11))

### Other

- *(deps)* bump the routine group with 25 updates ([#44](https://github.com/portchime/portchime/pull/44))
- limit dependency checks to changes that need review ([#42](https://github.com/portchime/portchime/pull/42))
- group dependency updates and retry unassigned macOS jobs ([#34](https://github.com/portchime/portchime/pull/34))

### Breaking Changes

The downloads through 0.1.0-alpha.5 did not create profiles, so the following changes only affect profiles from source builds with the `host` feature.

- **The `desktop` build, which the macOS download now uses, upgrades both host and client profiles to schema version 4 on activation.** Earlier builds (including `host,network` without `desktop`) cannot reopen them. Use separate profiles and key stores to keep the older build usable. Existing peer keys, approval times, catalog revisions, and profile bindings are preserved. Repeat desktop enrollment on both devices from the trusted host display with the same profiles and labels because earlier records do not establish how the host key was received. The migration creates no grants. See [Desktop Verification](ci/desktop.md).
- Without `desktop`, the first successful profile activation after upgrading migrates the local database to schema version 3, including in a host-only build. A version 1 profile created by setup gains the service catalog and peer table. A version 2 profile retains its catalog and gains the peer table. Both retain the profile ID, protected identity, and configuration binding. Unchanged services keep their IDs and revisions. The peer table starts empty and pairing grants no service access.
- **Older builds supporting only versions 1 and 2 cannot reopen an upgraded profile.** Test with a separate disposable `--profile` directory and key store if an older build must remain usable. For recovery, keep the original profile and key together and use a compatible build. If trust is uncertain, create a separate identity and pair again because restoring an older database can restore stale trust. See [Profile Migration and Recovery](ci/pairing.md#profile-migration-and-recovery).

## [0.1.0-alpha.5](https://github.com/portchime/portchime/compare/v0.1.0-alpha.4...v0.1.0-alpha.5) - 2026-12-13

### Added

- *(release)* [**breaking**] distribute standalone Linux and macOS executables ([#15](https://github.com/portchime/portchime/pull/15))

### Breaking Changes

- GitHub Releases now provides standalone executables. Scripts that download and extract a versioned `.tar.gz` archive must download `portchime-macos-arm64` or `portchime-linux-x86_64`, verify the executable, and install it as `portchime` with execute permission. The license and third-party notices are available in `LICENSES.txt` and through `portchime --licenses`.

## [0.1.0-alpha.4](https://github.com/portchime/portchime/compare/v0.1.0-alpha.3...v0.1.0-alpha.4) - 2026-12-13

### Added

- *(host)* add secure local host profiles ([#9](https://github.com/portchime/portchime/pull/9))
- add configurable transport policy ([#8](https://github.com/portchime/portchime/pull/8))

### Other

- *(release)* sign and notarize the macOS CLI ([#12](https://github.com/portchime/portchime/pull/12))

## [0.1.0-alpha.3](https://github.com/portchime/portchime/compare/v0.1.0-alpha.2...v0.1.0-alpha.3) - 2026-12-13

### Other

- distribute verified CLI binaries and tighten release validation ([#4](https://github.com/portchime/portchime/pull/4))

## [0.1.0-alpha.2](https://github.com/portchime/portchime/compare/v0.1.0-alpha.1...v0.1.0-alpha.2) - 2026-12-13

### Other

- Switch service configuration from TOML to YAML and add CI ([#1](https://github.com/portchime/portchime/pull/1))

### Breaking Changes

- Portchime no longer reads `portchime.toml`. After upgrading, run `portchime init` to create `portchime.yaml`, then copy the service names and destinations into the YAML `services` mapping. Run `portchime config check` to validate the result.

## [0.1.0-alpha.1](https://github.com/portchime/portchime/tree/v0.1.0-alpha.1) - 2026-12-12

- Create, validate, and display local TCP service definitions offline.
