# Contributing to Portchime

Portchime uses pull requests (PRs) to review changes, test the packaged command-line interface (CLI) on Linux and macOS, and determine what to include in the next release.

## Development Setup

1. Install [rustup](https://rustup.rs/) so that the repository can select the Rust version, Clippy, and rustfmt specified in [rust-toolchain.toml](rust-toolchain.toml). The release policy tests also require Python 3.11 or later to read the Cargo manifests. The signing tests use Bash, OpenSSL, `jq`, `shasum`, `tar`, `zip`, and `unzip` to exercise the packaging process without Apple credentials.
2. Create a branch from the latest `main` so that the changes can be reviewed independently. Use a fork if you do not have write access to the repository.
3. From the repository root, run `cargo fetch --locked` to download the dependencies recorded in `Cargo.lock`. Note that Cargo applies a [three-day minimum age](.cargo/config.toml) when selecting new dependency versions.
4. Run `cargo run --locked -p portchime -- --help` to verify the build and review the available commands without installing the CLI.

## Testing

Add a regression test for a bug fix or a test that demonstrates the intended behavior of a feature. Use sample service names and loopback addresses in test data so that local configuration details stay out of the repository.

Run the following commands from the repository root to check formatting, lint the workspace, run the tests, and install the packaged crate in a temporary directory.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --frozen -- -D warnings
cargo test --workspace --frozen
python3 -B -m unittest discover -s ci
bash ci/package.sh
```

The [packaging check](ci/package.sh) compares the contents of the crate with the expected file list. If a file needs to ship with Portchime, include it in the expected list and verify that the [package manifest](crates/portchime/Cargo.toml) includes it. Explain why the file is needed in the PR.

## Pull Request Titles

GitHub uses the PR title as the squash commit subject on `main`. The **Release policy** check applies [Conventional Commits](https://www.conventionalcommits.org/) to that title so that individual commits on a branch can use any format.

Use `type(scope): description`. The scope is optional. Add `!` before the colon for a breaking change.

| Example | Purpose |
| --- | --- |
| `feat: add device pairing` | Introduce a feature |
| `fix(cli): reject empty service names` | Correct a defect |
| `perf: reduce configuration parsing time` | Improve performance |
| `security(deps): update the YAML parser` | Address a security issue |
| `refactor!: change the service configuration format` | Flag a breaking change |
| `docs: clarify installation instructions` | Update documentation |

Other accepted types are `build`, `chore`, `ci`, `revert`, `style`, and `test`. The [release schedule](RELEASING.md#release-schedule) explains which changes trigger a release.

## Submitting a Change

1. Describe the problem, the change, and how it was tested in the [PR template](.github/pull_request_template.md) so that reviewers can reproduce the result.
2. For a breaking change, document the migration under `[Unreleased]` in the [changelog](CHANGELOG.md) so that the instructions are included in the release notes.
3. Leave Portchime's version unchanged. [release-plz](https://release-plz.dev/) updates the package version and the corresponding lockfile entry in a single release PR so that concurrent PRs do not compete for a version number. Note that a dependency change can still require changes to `Cargo.lock`.
