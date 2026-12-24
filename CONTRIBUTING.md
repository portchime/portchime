# Contributing to Portchime

Portchime uses pull requests (PRs) to review changes, test the packaged command-line interface (CLI) on Linux and macOS, and determine what to include in the next release.

## Development Setup

1. Install [rustup](https://rustup.rs/) so that the repository can select the Rust version, Clippy, and rustfmt specified in [rust-toolchain.toml](rust-toolchain.toml). The policy tests require Python 3.11 or later to read the Cargo manifests and Ruby to read Dependabot's YAML configuration and commit metadata. The release tests use Bash, OpenSSL, `jq`, `shasum`, `sha256sum`, `zip`, and `unzip` to exercise signing and publication without Apple or GitHub credentials.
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

### Dependency Updates

[Dependabot](.github/dependabot.yml) groups weekly Cargo and GitHub Actions version updates so that related changes can be reviewed and tested in one PR. Rust toolchain checks run daily. Note that the three-day cooldown and weekly groups apply to version updates only.

- The [maintenance workflow](.github/workflows/maintenance.yml) enables squash auto-merge for the `routine-patches` group. The [policy](ci/maintenance.py) verifies Dependabot's signed commit and checks every package in `Cargo.lock` because one patch can also change transitive dependencies. Only patch increases and the corresponding checksums for the listed crates qualify.
- The maintenance workflow checks a Dependabot PR each time the [Pull request workflow](.github/workflows/pull-request.yml) passes, including after a title or label change. We use the `workflow_run` event rather than `pull_request_target` because GitHub blocks the latter in public repositories by default.
- To hold an update for review, add the `automerge-disabled` label. Note that disabling auto-merge without the label is temporary because the workflow can enable auto-merge again after the next change to the PR.
- Other updates require maintainer attention. The workflow requests review from `@OkJaybird` for these PRs and for failed Dependabot checks. For a security fix, follow the [release schedule](RELEASING.md#release-schedule) so that the squash title triggers a release.
- The required **Dependency policy** check combines the dependency audit and the full Linux and macOS build matrix. Two macOS runners each test two configurations to reduce the number of jobs waiting for a runner.
- When GitHub cannot assign a macOS runner, the workflow retries the failed jobs once on the current revision. Note that a test or policy failure in the same run requires investigation before a retry.

### Release Licenses

Both downloads embed the same notices so that `portchime --licenses` works offline. The [notice generator](ci/licenses.py) reads the locked dependencies for both release targets. The list excludes build tools, tests, and optional features because the release executables use the default features. The [build script](crates/portchime/build.rs) adds the version of each dependency from the lockfile, so a version update alone does not change the notices under review.

1. When a dependency is added or removed, or its license changes, run `python3 ci/licenses.py > crates/portchime/THIRD-PARTY.txt` and review the diff. Include any additional notices required by the dependency so that they accompany the executable.
2. When updating Rust, check the version of musl used by the [Rust toolchain](https://github.com/rust-lang/rust/blob/1.100.1/src/ci/docker/scripts/musl.sh). The Linux executable links musl statically, so [MUSL-COPYRIGHT](crates/portchime/MUSL-COPYRIGHT) contains the [upstream notices for musl 1.2.5](https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT?h=v1.2.5).
3. Run `bash ci/package.sh` to verify that the notices and the versions reported by the CLI match the dependencies in the packaged crate. Note that `LICENSES.txt` covers the precompiled downloads. Builds with additional features may require additional notices.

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
