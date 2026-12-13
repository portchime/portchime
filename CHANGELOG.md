# Changelog

## [Unreleased]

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
