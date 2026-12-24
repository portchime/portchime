"""Route Dependabot updates and retry confirmed GitHub runner assignment failures."""

import base64
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path
from urllib.parse import urlencode

REPO = "portchime/portchime"
REVIEWER = "OkJaybird"
BOT = "dependabot[bot]"
GROUP = "routine-patches"
HOLD = "automerge-disabled"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CI = ".github/workflows/ci.yml"
PULL_REQUEST = ".github/workflows/pull-request.yml"
NOT_ACQUIRED = "The job was not acquired by Runner of type hosted even after multiple attempts"


def gh(*args):
    return subprocess.check_output(["gh", *args])


def api(path, *args):
    data = gh("api", f"repos/{REPO}/{path}", *args)
    return json.loads(data) if data.strip() else None


def is_bot(user):
    return user and user["login"] == BOT and user["id"] == 49699333


def dependabot(pr):
    return (
        is_bot(pr["user"])
        and pr["base"]["ref"] == "main"
        and (pr["head"]["repo"] or {}).get("full_name") == REPO
        and pr["head"]["ref"].startswith("dependabot/")
    )


def load_yaml(data):
    # Ruby ships a YAML reader on the runner. This privileged job should
    # never install packages from the pull request.
    return json.loads(
        subprocess.check_output(
            [
                "ruby",
                "--disable-gems",
                "-ryaml",
                "-rjson",
                "-e",
                "puts JSON.generate(YAML.safe_load(STDIN.read))",
            ],
            input=data,
            text=True,
        )
    )


def approved_crates():
    config = load_yaml(Path(".github/dependabot.yml").read_text())
    cargo = next(u for u in config["updates"] if u["package-ecosystem"] == "cargo")
    group = cargo["groups"][GROUP]
    if group["applies-to"] != "version-updates" or group["update-types"] != ["patch"]:
        return set()
    return set(group["patterns"])


def routine_group(message, approved):
    metadata = re.search(r"^---\n(.+?)^\.\.\.$", message, re.MULTILINE | re.DOTALL)
    if not metadata:
        return False
    updates = load_yaml(metadata[1])["updated-dependencies"]
    return bool(updates) and all(
        update.get("dependency-group") == GROUP
        and update.get("update-type") == "version-update:semver-patch"
        and update["dependency-name"] in approved
        for update in updates
    )


def patch_only(before, after, approved):
    old = tomllib.loads(before)
    new = tomllib.loads(after)
    old_packages = old.pop("package")
    new_packages = new.pop("package")
    if old != new or len(old_packages) != len(new_packages):
        return False

    # Cargo sorts the package list. Any change in dependencies, source,
    # or package ordering needs review, including changes outside the group.
    changed = False
    for a, b in zip(old_packages, new_packages):
        if a == b:
            continue
        if a["name"] not in approved or a.get("source") != REGISTRY:
            return False
        versions = [p.pop("version") for p in (a, b)]
        if not all(
            re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", v) for v in versions
        ):
            return False
        start, end = [tuple(map(int, v.split("."))) for v in versions]
        if start[:2] != end[:2] or start[:2] == (0, 0) or end <= start:
            return False
        checksums = [p.pop("checksum", "") for p in (a, b)]
        if (
            a != b
            or checksums[0] == checksums[1]
            or not all(re.fullmatch("[0-9a-f]{64}", value) for value in checksums)
        ):
            return False
        changed = True
    return changed


def routine(pr):
    if (
        not dependabot(pr)
        or not pr["head"]["ref"].startswith("dependabot/cargo/")
        or pr["commits"] != 1
        or pr["changed_files"] != 1
        or not pr["title"].startswith("chore(deps): ")
        or any(label["name"] == HOLD for label in pr["labels"])
    ):
        return False
    sha = pr["head"]["sha"]
    commit = api(f"commits/{sha}")
    message = commit["commit"]["message"]
    # Only a version update gets this group. A security PR can have the
    # same SemVer classification and change exactly the same file.
    # Dependabot cuts the versions and group from a subject over 72 characters
    # but keeps them in the PR title. See commit_subject in dependabot-core:
    # common/lib/dependabot/pull_request_creator/message_builder.rb
    if (
        not is_bot(commit["author"])
        or not commit["commit"]["verification"]["verified"]
        or [p["sha"] for p in commit["parents"]] != [pr["base"]["sha"]]
        or not pr["title"].startswith(message.partition("\n")[0])
        or "security fix" in message.lower()
        or [(f["filename"], f["status"]) for f in commit["files"]] != [("Cargo.lock", "modified")]
    ):
        return False
    try:
        approved = approved_crates()
        if not routine_group(message, approved):
            return False
        proposed = api(f"contents/Cargo.lock?ref={sha}")
        if proposed["type"] != "file" or proposed["encoding"] != "base64":
            return False
        return patch_only(
            Path("Cargo.lock").read_text(),
            base64.b64decode(proposed["content"]).decode(),
            approved,
        )
    except (AttributeError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        print("Dependency metadata could not be verified.")
        return False


def request_review(pr):
    if any(user["login"] == REVIEWER for user in pr["requested_reviewers"]):
        return
    number = pr["number"]
    reviews = api(f"pulls/{number}/reviews?per_page=100")
    if any(
        (r["user"] or {}).get("login") == REVIEWER and r["commit_id"] == pr["head"]["sha"]
        for r in reviews
    ):
        return
    print(f"Requesting review of PR #{number} from {REVIEWER}.")
    api(f"pulls/{number}/requested_reviewers", "-f", f"reviewers[]={REVIEWER}")


def route(checked):
    # A listed PR omits the commit and file counts.
    pr = api(f"pulls/{checked['number']}")
    if (
        pr["state"] != "open"
        or pr["draft"]
        or not dependabot(pr)
        or pr["head"]["sha"] != checked["head"]["sha"]
        or pr["base"]["sha"] != os.environ["GITHUB_SHA"]
    ):
        return
    command = ["pr", "merge", str(pr["number"]), "--repo", REPO]
    auto = pr["auto_merge"]
    try:
        eligible = routine(pr)
    except subprocess.CalledProcessError:
        print("Could not verify the proposed commit. Requesting review.")
        eligible = False
    if eligible:
        if not auto:
            try:
                gh(*command, "--auto", "--squash", "--match-head-commit", pr["head"]["sha"])
            except subprocess.CalledProcessError:
                latest = api(f"pulls/{pr['number']}")
                if latest["state"] == "open" and latest["head"]["sha"] == pr["head"]["sha"]:
                    request_review(latest)
                raise
    else:
        # Preserve a maintainer's explicit merge decision.
        if auto and auto["enabled_by"]["login"] == "github-actions[bot]":
            gh(*command, "--disable-auto")
        request_review(pr)


def unassigned_only(run_id):
    result = api(f"actions/runs/{run_id}/jobs?per_page=100")
    if len(result["jobs"]) != result["total_count"]:
        return False
    missing = False
    for job in result["jobs"]:
        if job["conclusion"] == "success":
            continue
        # The summary reports the upstream failure and reruns with its parents.
        if job["name"] == "Dependency policy" and job["conclusion"] == "failure":
            continue
        if (
            job["conclusion"] != "cancelled"
            or job["runner_name"]
            or job["steps"]
            or job["labels"] != ["macos-latest"]
        ):
            return False
        annotations = api(f"check-runs/{job['id']}/annotations")
        if not any(NOT_ACQUIRED in a["message"] for a in annotations):
            return False
        missing = True
    return missing


def current_pr(run):
    # GitHub omits pull_requests on some fork runs. Resolve the branch in
    # its original repository and require the exact tested commit.
    repo = run["head_repository"]
    if not repo:
        return None
    query = urlencode(
        {
            "state": "open",
            "base": "main",
            "head": f"{repo['owner']['login']}:{run['head_branch']}",
        }
    )
    for pr in api(f"pulls?{query}"):
        if (
            pr["head"]["sha"] == run["head_sha"]
            and pr["head"]["ref"] == run["head_branch"]
            and (pr["head"]["repo"] or {}).get("id") == repo["id"]
        ):
            return pr
    return None


def recover(run):
    if run["conclusion"] != "failure" or run["path"] not in {CI, PULL_REQUEST}:
        return
    pr = None
    if run["event"] == "pull_request":
        pr = current_pr(run)
        if not pr:
            return
    elif run["event"] == "push" and run["head_branch"] == "main":
        if api("commits/main")["sha"] != run["head_sha"]:
            return
    else:
        return

    run_id = run["id"]
    latest = api(f"actions/runs/{run_id}")
    if latest["run_attempt"] != run["run_attempt"] or latest["conclusion"] != "failure":
        return
    if run["path"] == CI and run["run_attempt"] == 1 and unassigned_only(run_id):
        print(f"Retrying unassigned macOS jobs for run {run_id}.")
        api(f"actions/runs/{run_id}/rerun-failed-jobs", "--method", "POST")
    elif pr and dependabot(pr) and not pr["draft"]:
        request_review(pr)


def handle(run):
    if run["conclusion"] != "success":
        recover(run)
    # This workflow also runs when a title or label changes. The result only
    # signals that the PR needs a decision. route() verifies the PR itself.
    elif run["path"] == PULL_REQUEST and run["event"] == "pull_request":
        pr = current_pr(run)
        if pr:
            route(pr)


if __name__ == "__main__":
    if os.environ["GITHUB_REPOSITORY"] != REPO:
        raise SystemExit("PR maintenance is limited to Portchime.")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    handle(event["workflow_run"])
