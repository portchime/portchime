# Changelog

## [Unreleased]

### Breaking Changes

- Portchime no longer reads `portchime.toml`. After upgrading, run `portchime init` to create `portchime.yaml`, then copy the service names and destinations into the YAML `services` mapping. Run `portchime config check` to validate the result.

## [0.1.0-alpha.1](https://github.com/portchime/portchime/tree/v0.1.0-alpha.1) - 2026-12-12

- Create, validate, and display local TCP service definitions offline.
