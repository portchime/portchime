"""Check pull requests and decide when to prepare or publish a Portchime release."""

import json
import os
import re
import subprocess
import tomllib
from itertools import zip_longest
from pathlib import Path

MANIFEST = "crates/portchime/Cargo.toml"
RELEASE_FILES = {MANIFEST, "Cargo.lock", "CHANGELOG.md"}
RECOVERY_FILES = {
    ".github/workflows/release.yml",
    "RELEASING.md",
    "ci/publish.sh",
    "ci/release.py",
    "ci/sign-macos.sh",
    "ci/test_publish.py",
    "ci/test_release.py",
    "ci/test_sign_macos.py",
}
RELEASE_TYPES = {"feat", "fix", "perf", "security"}
OTHER_TYPES = {"build", "chore", "ci", "docs", "refactor", "revert", "style", "test"}
TITLE = re.compile(r"([a-z]+)(?:\([^)]+\))?(!)?: \S.*")


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def version(ref):
    return tomllib.loads(git("show", f"{ref}:{MANIFEST}"))["package"]["version"]


def version_key(value):
    # SemVer orders numeric identifiers numerically and a final release after
    # all prereleases of the same version. Build metadata has no precedence.
    match = re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
        r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
        value,
    )
    if not match:
        raise SystemExit("Expected a semantic version in the Portchime manifest.")
    pre = match[4].split(".") if match[4] else []
    if any(part.isdigit() and part != str(int(part)) for part in pre):
        raise SystemExit("Numeric prerelease identifiers cannot have leading zeros.")
    return (
        tuple(map(int, match.groups()[:3])),
        not pre,
        [(0, int(part)) if part.isdigit() else (1, part) for part in pre],
    )


def check_version_edit(path, old, new, ref):
    before, after = [
        subprocess.check_output(["git", "show", f"{rev}:{path}"]) for rev in (f"{ref}^1", ref)
    ]
    # Check the actual bytes as well as the parsed values. This rules out
    # additional edits, even in comments or a second package at the same version.
    old_line = f'version = "{old}"\n'.encode()
    new_line = f'version = "{new}"\n'.encode()
    changes = [
        (a, b)
        for a, b in zip_longest(before.splitlines(keepends=True), after.splitlines(keepends=True))
        if a != b
    ]
    if changes != [(old_line, new_line)]:
        raise SystemExit(f"Only the Portchime version may change in {path}.")
    if path == "Cargo.lock":
        for data, expected in ((before, old), (after, new)):
            entries = [
                p["version"]
                for p in tomllib.loads(data.decode())["package"]
                if p["name"] == "portchime" and "source" not in p
            ]
            if entries != [expected]:
                raise SystemExit("Cargo.lock must match the Portchime manifest version.")


def is_release_pr(pr, repo, app):
    return (
        bool(app)
        and pr["user"]["login"] == f"{app}[bot]"
        and pr["base"]["ref"] == "main"
        and (pr["head"]["repo"] or {}).get("full_name") == repo
        and pr["head"]["ref"].startswith("release-plz-")
    )


def check_release_diff(ref="HEAD"):
    parent = f"{ref}^1"
    changed = set(git("diff", "--no-renames", "--name-only", parent, ref).splitlines())
    if changed != RELEASE_FILES or git("diff", "--summary", parent, ref):
        raise SystemExit(
            "Release PRs must modify only the three release files without mode changes."
        )
    old, new = version(parent), version(ref)
    if version_key(new) <= version_key(old):
        raise SystemExit("The Portchime version must increase.")
    for path in (MANIFEST, "Cargo.lock"):
        check_version_edit(path, old, new, ref)
    latest = re.search(r"^## \[([0-9][^\]]*)\]", git("show", f"{ref}:CHANGELOG.md"), re.MULTILINE)
    if not latest or latest[1] != new:
        raise SystemExit("The first release in the changelog must match the package version.")


def check_pr(pr, repo, app):
    title = TITLE.fullmatch(pr["title"])
    if not title or title[1] not in RELEASE_TYPES | OTHER_TYPES:
        raise SystemExit(
            "Use a Conventional Commit title (e.g. fix: reject invalid service names). "
            "See Pull Request Titles in CONTRIBUTING.md."
        )
    if is_release_pr(pr, repo, app):
        check_release_diff()
    elif pr["head"]["ref"].startswith("release-plz-"):
        raise SystemExit("The release-plz- branch prefix is reserved for the release app.")
    elif version("HEAD^1") != version("HEAD"):
        raise SystemExit("Leave the Portchime version unchanged. The release PR sets it.")


def eligible(subject):
    title = TITLE.fullmatch(subject)
    return bool(title and (title[1] in RELEASE_TYPES or (title[1] in OTHER_TYPES and title[2])))


def scheduled_changes():
    # Cargo.lock is outside the crate directory. release-plz represents a lockfile-only
    # update as a generic chore, so use the original squash titles for eligibility.
    tag = git("describe", "--first-parent", "--tags", "--abbrev=0", "--match", "v[0-9]*")
    subjects = git(
        "log",
        "--first-parent",
        "--format=%s",
        f"{tag}..HEAD",
        "--",
        "Cargo.toml",
        "Cargo.lock",
        MANIFEST,
        "crates/portchime/src",
    )
    return any(eligible(subject) for subject in subjects.splitlines())


def pulls(repo, endpoint):
    pages = subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/{endpoint}"], text=True
    )
    return [pr for page in json.loads(pages) for pr in page]


def release_merge(repo, app, sha):
    for pr in pulls(repo, f"commits/{sha}/pulls"):
        if pr["merged_at"] and pr["merge_commit_sha"] == sha and is_release_pr(pr, repo, app):
            check_release_diff(sha)
            return True
    return False


def retry_source(repo, app, tag):
    # The input confirms the version. Only main's own history can select a commit.
    if tag != f"v{version('HEAD')}" or git("tag", "--list", tag):
        raise SystemExit("Retry requires the current version and no existing tag.")
    source = git("log", "-1", "--first-parent", "--format=%H", "--", MANIFEST)
    changed = git("diff", "--no-renames", "--name-only", source, "HEAD").splitlines()
    if set(changed) - RECOVERY_FILES:
        raise SystemExit("Only release automation and its documentation can change before a retry.")
    if not release_merge(repo, app, source):
        raise SystemExit("The last manifest change must be a merged release app PR.")
    return source


def plan(event, repo, app, sha):
    if event == "push" and release_merge(repo, app, sha):
        return "publish"

    # release-plz selects existing PRs by branch prefix alone. Only allow it to
    # refresh a branch owned by this repository's release app.
    pending = [
        pr
        for pr in pulls(repo, "pulls?state=open&per_page=100")
        if pr["head"]["ref"].startswith("release-plz-")
    ]
    if any(not is_release_pr(pr, repo, app) for pr in pending):
        raise SystemExit("Check the author, source, and target of the open release PRs.")
    if pending or event == "workflow_dispatch" or (event == "schedule" and scheduled_changes()):
        if not app:
            raise SystemExit(
                "Set the RELEASE_APP_SLUG repository variable before preparing a release."
            )
        return "prepare"
    return "skip"


if __name__ == "__main__":
    event = os.environ["GITHUB_EVENT_NAME"]
    repo = os.environ["GITHUB_REPOSITORY"]
    app = os.environ.get("RELEASE_APP_SLUG")
    if event == "pull_request":
        pr = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["pull_request"]
        check_pr(pr, repo, app)
    else:
        source = os.environ["GITHUB_SHA"]
        retry_tag = os.environ.get("RETRY_TAG")
        if event == "workflow_dispatch" and retry_tag:
            source = retry_source(repo, app, retry_tag)
            action = "publish"
        else:
            action = plan(event, repo, app, source)
        print(f"Release decision = {action}")
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"action={action}", file=output)
            if action == "publish":
                print(f"Release source = {source}")
                print(f"source={source}", file=output)
                print(f"tag=v{version(source)}", file=output)
