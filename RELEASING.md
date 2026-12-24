# Releasing Portchime

Portchime uses [release-plz](https://release-plz.dev/) to prepare one release pull request (PR) for the crate and the Linux and macOS downloads.

## Release Schedule

The [Release workflow](.github/workflows/release.yml) checks for changes every Tuesday at 9:17 AM Central time. A merge to `main` refreshes an open release PR so that the release notes and required checks stay current. Ordinary merges do not publish a release.

Use a [Conventional Commit title](CONTRIBUTING.md#pull-request-titles) for each PR. Keep the title as the squash commit subject when merging because the workflow checks the subjects on `main` to determine release eligibility.

| Example PR Title | Starts a Scheduled Release |
| --- | --- |
| `feat: add device pairing` | Yes |
| `fix(cli): reject invalid service names` | Yes |
| `perf: reduce configuration parsing time` | Yes |
| `security(deps): update the YAML parser` | Yes |
| `refactor!: change the service configuration format` | Yes |
| `chore(deps): update test dependencies` | No |
| `docs: clarify installation instructions` | No |

The schedule considers changes to the crate source, Cargo manifests, and lockfile since the last version tag. A `!` before the colon flags a breaking change. Other accepted types include `build`, `ci`, `revert`, `style`, and `test`. Note that **all merged changes** ship together once a qualifying change triggers a release.

Dependabot uses `chore(deps)` for routine updates. For a security fix, change the squash title to `security(deps): ...` before merging so that the fix qualifies for the next release. For an urgent fix, run the workflow manually after merging and review all pending changes.

## One-Time Setup

### GitHub

1. [Register a GitHub App](https://github.com/organizations/portchime/settings/apps/new) under the Portchime organization (e.g. `Portchime Releases`). Set the homepage to `https://github.com/portchime/portchime`, disable webhooks, and select **Only on this account**. The workflow requests installation tokens directly, so the app does not need a callback URL or an event subscription.
2. Grant **Read and write** for **Contents** and **Pull requests** so the app can maintain the release branch and PR. Leave the other permissions at their defaults. Install the app on **Only select repositories** and select `portchime/portchime`. The app token allows the [required checks to run automatically](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow). Leave the ruleset bypass list empty.
3. Add two [Actions repository variables](https://github.com/portchime/portchime/settings/variables/actions). Set `RELEASE_APP_CLIENT_ID` to the app's **Client ID** and `RELEASE_APP_SLUG` to the last part of its public URL (e.g. `portchime-releases` in `https://github.com/apps/portchime-releases`). Omit the `[bot]` suffix.
4. Create the [GitHub environments](https://github.com/portchime/portchime/settings/environments) `release-pr`, `macos-signing`, and `crates-io`. For each environment, choose **Selected branches and tags** and add only the **Branch** rule `main`. This limits access to the protected branch. Leave required reviewers unset so that merging the release PR is the only approval.
5. Generate a private key in the app settings. Store the entire PEM file (including both delimiter lines) as the `RELEASE_APP_PRIVATE_KEY` environment secret in **`release-pr` only**. Keep the key out of the repository. The `crates-io` environment needs no secrets.
6. Create an active [tag ruleset](https://github.com/portchime/portchime/settings/rules) targeting `v*`. Enable **Restrict updates** and **Restrict deletions** to preserve published versions. Leave **Restrict creations** off so that the workflow can create tags.
7. Once the **CI** and **Release policy** checks have passed on a PR, add both to the required GitHub Actions checks in `default-branch-protection`. Require branches to be up to date before merging because CI does not run again on `main`. Keep squash merging and the PR title as the default squash commit title.

### macOS Signing & Notarization

The `macos-signing` environment holds the Developer ID Application identity used to sign the CLI and the App Store Connect team key used to submit the signed executable to Apple.

1. On a Mac with Xcode installed, export the [Developer ID Application identity](https://developer.apple.com/documentation/xcode/sharing-your-teams-signing-certificates) from Keychain Access as a password-protected `.p12` file. The certificate alone does not include the private key needed to sign the CLI.
2. In [App Store Connect](https://appstoreconnect.apple.com/), open **Users and Access > Integrations > App Store Connect API > Team Keys**. Use a dedicated key with the **Developer** role and record the Key ID and Issuer ID. Note that Apple allows [one download of the private key](https://developer.apple.com/documentation/appstoreconnectapi/creating-api-keys-for-app-store-connect-api). Keep the `.p8` file, the `.p12` file, and the export password in secure storage outside the repository.
3. Sign in to the GitHub CLI with an account that can manage the repository's environment secrets. From the repository root, run `bash ci/setup-macos-signing.sh`, select both files, and enter the export password and Issuer ID. The [setup script](ci/setup-macos-signing.sh) checks the branch restriction, inspects the backup, and authenticates with Apple before prompting for confirmation. Note that the Issuer ID is the UUID on the Team Keys page. The Team ID on the signing certificate serves a different purpose.
4. Confirm that the script lists all five secrets below. Run the same command when replacing either credential so that the files and their associated values stay in sync.

| Environment Secret | Value |
| --- | --- |
| `MACOS_P12_BASE64` | Base64-encoded Developer ID Application identity |
| `MACOS_P12_PASSWORD` | Password used to export the identity |
| `NOTARY_KEY_BASE64` | Base64-encoded App Store Connect private key |
| `NOTARY_KEY_ID` | Key ID from the `AuthKey_<ID>.p8` filename or the Team Keys page |
| `NOTARY_ISSUER_ID` | Issuer ID from the Team Keys page |

### crates.io

After `release.yml` is on `main`, [add a Trusted Publisher](https://crates.io/crates/portchime/settings/new-trusted-publisher) as a crate owner. The filename and environment bind the short-lived publishing credential to the publishing job.

| Field | Value |
| --- | --- |
| Publisher | GitHub |
| Repository owner | `portchime` |
| Repository name | `portchime` |
| Workflow filename | `release.yml` |
| Environment name | `crates-io` |

[Trusted Publishing](https://crates.io/docs/trusted-publishing) uses OpenID Connect (OIDC), so leave `CARGO_REGISTRY_TOKEN` unset. After the first successful publication, consider requiring Trusted Publishing in the crate settings to disable API token publishing.

## Signed macOS Trial

The [local trial script](ci/trial-macos.sh) signs the macOS executable and checks profile access across two builds without publishing a release. The Release workflow only signs a build when publishing from `main`.

1. On each Mac, run `mkdir -m 700 "$HOME/pc-trial"` in Terminal to give the trial its own configuration and profile. If the directory exists, choose an unused name and substitute it throughout. Use SSH only for the transfer because a remote shell may have a locked login Keychain.
2. On the build Mac, start from a clean checkout of the **integrated remote alpha**. The packaging branch alone lacks the [two-Mac guide](README.md#connecting-two-macs) and the `open --also` option needed to revoke one service while the other stays open through a relay. From the repository root, run `rustup run 1.100.1 cargo fetch --locked` so that packaging can run offline. To check the builds without accessing the Keychain, run `bash ci/trial-macos.sh`. This is optional because signing repeats the build.
3. **Only the owner should run** `bash ci/trial-macos.sh --sign`. The script uses the local Seeded Solutions LLC Developer ID Application identity, the release identifier (`com.portchime.cli`), the hardened runtime, and Apple's timestamp service. Note that macOS may ask for permission to sign each build. The script does not export the key, submit the executable for notarization, or publish anything.
4. Wait for the second build to open the first build's identity without a prompt. The first build uses a different optimization level so that the two executables have distinct code hashes. The script removes the disposable profile, Keychain, and signed copy of the first build. Note that the check covers profile access with the same signing identity. Pairing and forwarding are tested on the two Macs.
5. Record the commit, Git tree ID, and executable SHA-256 digest printed together on success. Signing the Git commits can change their IDs. Compare `git rev-parse 'HEAD^{tree}'` on the final commit with the trial tree ID to verify that the tracked files still match. Stop if the script fails. It moves an earlier signed trial out of the way before rebuilding so that a failed run cannot leave an old file at the transfer path.
6. On the build Mac, replace `other-mac` with the trusted SSH destination and copy the same signed file to both trial directories.

   ```sh
   install -m 700 target/dist/portchime-trial "$HOME/pc-trial/portchime"
   scp "$HOME/pc-trial/portchime" other-mac:pc-trial/portchime
   ```

7. In Terminal on each Mac, compare the digest with step 5 and verify the signature. Stop if either check fails.

   ```sh
   cd "$HOME/pc-trial"
   shasum -a 256 ./portchime
   codesign --verify --strict ./portchime
   ```

8. Start at [Connecting Two Macs](README.md#connecting-two-macs). In **every terminal**, run `cd "$HOME/pc-trial"` and replace `portchime` at the start of each command with `./portchime --profile "$HOME/pc-trial/profile"` (e.g. `./portchime --profile "$HOME/pc-trial/profile" host setup`). This selects the verified executable even if another version is installed and avoids reusing an unsigned build's Keychain identity.

### Optional Trial Notarization

If [Gatekeeper](https://support.apple.com/en-us/102445) requires notarization, leave the Mac's security settings in place. The owner can submit just the signed trial to Apple without publishing a release. If the `portchime-notarization` Keychain profile does not exist, the owner can run `xcrun notarytool store-credentials portchime-notarization` and follow the prompts to save the credentials locally.

From the repository root on the build Mac, submit a fresh ZIP so that only this executable goes to Apple. Check for `Accepted` and a successful ticket check before repeating step 6. The signed file stays unchanged because Apple publishes the ticket online.

```sh
(
    set -e
    cd target/dist
    archive=$(mktemp -d)/portchime-trial.zip
    zip -j -X "$archive" portchime-trial
    xcrun notarytool submit "$archive" --keychain-profile portchime-notarization --wait
    codesign --verify --strict --check-notarization portchime-trial
)
```

## Publishing a Release

1. Review the scheduled release PR. To prepare a release outside the schedule, select [Actions > Release > Run workflow](https://github.com/portchime/portchime/actions/workflows/release.yml) on `main` and leave `retry_tag` blank. This skips the schedule and title filter. If the crate has no unpublished changes, release-plz may have no PR to open.
2. Review the [changelog](CHANGELOG.md) and the version increment. The release PR must update the changelog, the Portchime version in `crates/portchime/Cargo.toml`, and the matching entry in `Cargo.lock`. The PR and publishing checks reject other changes to either Cargo file so that dependency updates receive a separate review.
3. Once the required checks pass, squash and merge the app's release PR. The workflow checks the app identity and merge commit again before starting the release builds.

Each subsequent alpha release increments the numeric suffix once. To promote a release deliberately, check out the app's release branch and run `release-plz set-version portchime@0.1.0-beta.1` (for example). Commit the resulting changes to that branch, update the PR title and description, and let the checks run again before merging.

### Binary Distribution

The [packaging script](ci/package.sh) checks the contents of the crate, installs the CLI from the extracted crate offline, and tests the executable under its download name. The filenames stay the same across releases so that installation scripts only need to specify the version in the release URL.

| Runner | Rust Target | Executable |
| --- | --- | --- |
| Linux x86-64 | `x86_64-unknown-linux-musl` | `portchime-linux-x86_64` |
| macOS ARM64 | `aarch64-apple-darwin` | `portchime-macos-arm64` |

The macOS download enables `desktop` for pairing and forwarding. Packaging checks the commands and rejects dynamic libraries outside `/System/Library/` and `/usr/lib/` so that the signed executable can run with library validation enabled. The Linux download and the default crate stay offline because a Linux desktop build also requires D-Bus and OpenSSL. Linux uses musl to avoid a dependency on the runner's version of glibc.

Both downloads embed the same `LICENSES.txt` so that the single published file can be checked against either executable. Separate lists would require two release assets and duplicate the notices for shared crates. The [notice generator](ci/licenses.py) resolves each target with its own features and labels each dependency by platform. The [contributing guide](CONTRIBUTING.md#release-licenses) explains when to update the notices. Note that packaging compares the output of `--licenses`, including the dependency versions, with the lockfile in the extracted crate.

To reproduce a build on the corresponding platform, run `rustup target add <target>`, `cargo fetch --locked`, and `bash ci/package.sh <target>` from the repository root. The script writes the executable and the output of `--licenses` to `target/dist`. Note that local packaging does not require Apple credentials.

Both builds run from the same merge commit with read-only repository access. A separate macOS job runs the [signing script](ci/sign-macos.sh) so that the build and test processes have no access to the Apple credentials. The script signs the tested executable as `com.portchime.cli` with the hardened runtime and a secure timestamp. Apple accepts ZIP files for [notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow/), so the script submits a temporary ZIP containing only the signed executable.

The script checks Apple's acceptance, the ZIP digest, and the executable's code directory hash before passing the signed executable to the publishing job. Note that Apple publishes the ticket online because the ticket cannot be stapled to a standalone executable. After removing the credentials, the job checks the ticket online and verifies the CLI version and embedded license text.

The publishing job generates `SHA256SUMS` for the Linux executable, the signed macOS executable, and `LICENSES.txt`. The workflow creates [GitHub attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) for all four files and uses the `crates-io` environment for Trusted Publishing. The [release notes template](release-plz.toml) links to the README at the release tag so that the instructions match the downloads.

Release-plz publishes the crate, creates the version tag, and opens a draft GitHub release. The [upload script](ci/publish.sh) verifies the tag, uploads the files, and compares the names and SHA-256 digests GitHub reports with the local files before publishing the draft. This order allows [immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) to be enabled. GitHub marks versions with a prerelease suffix as prereleases.

## Recovery

If notarization fails, use the submission ID in the signing job log to check Apple's response. On a Mac with the `portchime-notarization` Keychain profile configured, run `xcrun notarytool info <id> --keychain-profile portchime-notarization`. Once processing finishes, use `log` in place of `info` to review any issues. Note that the job stops waiting after 45 minutes, but Apple continues processing. Rerunning the signing job creates a new timestamped signature and submission.

1. Check [crates.io](https://crates.io/crates/portchime), the tag, and [GitHub Releases](https://github.com/portchime/portchime/releases) before retrying. For a transient failure, rerun the failed jobs on the original merge commit so that successful builds can be reused.
2. If the crate and tag exist and the release is still a draft, rerun the failed publishing job. The original build artifacts are retained for seven days. After that, rerun all jobs for the original commit to rebuild the downloads. The upload script can replace partial uploads on the draft and refuses to overwrite a published release.
3. If the tag or draft is missing after publication, verify the commit in the crate's `.cargo_vcs_info.json` before restoring the missing tag or draft from that exact commit. If the tag exists but the crate is missing, investigate before proceeding because release-plz skips existing tags. A published crate version cannot be overwritten.

### Retrying After a Workflow Fix

Rerunning a failed job uses the workflow from the original commit. If the fix requires a change to the release automation, use the following procedure **only before the crate or tag has been published**.

1. Merge the workflow fix into `main` so that the next run uses the corrected automation. The retry checks that only release automation, its tests, or its documentation changed since the release PR merged.
2. Run **Release** on `main` with the exact intended tag in `retry_tag` (e.g. `v0.1.0-alpha.4`). This publishes the previously approved version. The workflow rejects an existing tag, a different version, or a manifest change that did not come from a verified release PR.
3. Compare the **Release source** in the eligibility log with the release PR merge commit. Both builds, the published crate, and the tag use that commit. Note that the GitHub attestations identify the workflow commit on `main` that ran the retry.
