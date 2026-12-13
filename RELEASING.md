# Releasing Portchime

Portchime uses [release-plz](https://release-plz.dev/) to prepare one release pull request (PR) and publish the crate when a maintainer merges that PR.

## Release Schedule

The [Release workflow](.github/workflows/release.yml) checks for changes every Tuesday at 9:17 AM Central time. A merge to `main` refreshes an open release PR so that the release notes and required checks stay current. Ordinary merges do not publish a release.

Use a [Conventional Commits](https://www.conventionalcommits.org/) title for each PR. GitHub uses the PR title as the squash commit subject, so individual commits on a branch can use any format. Leave the Portchime version unchanged so that concurrent PRs do not compete for the next version.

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
4. Create the [GitHub environments](https://github.com/portchime/portchime/settings/environments) `release-pr` and `crates-io`. For each environment, choose **Selected branches and tags** and add only the **Branch** rule `main`. This limits access to the protected branch. Leave required reviewers unset so that merging the release PR is the only approval.
5. Generate a private key in the app settings. Store the entire PEM file (including both delimiter lines) as the `RELEASE_APP_PRIVATE_KEY` environment secret in **`release-pr` only**. Keep the key out of the repository. The `crates-io` environment needs no secrets.
6. Create an active [tag ruleset](https://github.com/portchime/portchime/settings/rules) targeting `v*`. Enable **Restrict updates** and **Restrict deletions** to preserve published versions. Leave **Restrict creations** off so that the workflow can create tags.
7. Once the **Release policy** check has passed on a PR, add it to the required GitHub Actions checks in `default-branch-protection`. Keep the three existing checks, squash merging, and the PR title as the default squash commit title.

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

## Publishing a Release

1. For the first release or an urgent fix, select [Actions > Release > Run workflow](https://github.com/portchime/portchime/actions/workflows/release.yml) on `main`. This skips the schedule and title filter. Note that the YAML migration predates the title convention, and `main` already declares `0.1.0-alpha.2`. The first release PR should update only the changelog.
2. Review the version, lockfile, and [changelog](CHANGELOG.md). Add migration instructions under `[Unreleased]` in the original feature PR so they survive automated refreshes. Note that release-plz can replace a release PR that contains manual edits.
3. Once the required checks pass, squash and merge the app's release PR. The workflow publishes the merged commit to [crates.io](https://crates.io/crates/portchime), tags it, and creates a [GitHub release](https://github.com/portchime/portchime/releases). Versions with a prerelease suffix are marked as prereleases on GitHub.

Each subsequent alpha release increments the numeric suffix once. To promote a release deliberately, check out the app's release branch and run `release-plz set-version portchime@0.1.0-beta.1` (for example). Commit the resulting changes to that branch, update the PR title and description, and let the checks run again before merging.

## Recovery

If publication fails, check crates.io and the GitHub tag before retrying. If neither exists, correct the setup and rerun the failed job on the original merge commit. Running the workflow manually prepares a PR.

If the crate is already published, verify the packaged commit in `.cargo_vcs_info.json` and complete any missing tag or GitHub release from that exact commit. A published crate version cannot be overwritten. If the tag already exists but the crate is missing, investigate the mismatch before proceeding because release-plz skips existing tags.
