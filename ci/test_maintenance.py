"""Exercise dependency routing and CI recovery without writing to GitHub."""

import base64
import json
import os
import subprocess
import unittest
from copy import deepcopy
from unittest.mock import patch

import maintenance as m

BOT = {"login": "dependabot[bot]", "id": 49699333}
REPO = {"id": 42, "full_name": m.REPO, "owner": {"login": "portchime"}}
TITLE = "chore(deps): bump the routine-patches group with 1 update"
MESSAGE = f"""{TITLE}

---
updated-dependencies:
- dependency-name: bytes
  dependency-version: 1.2.4
  dependency-type: indirect
  update-type: version-update:semver-patch
  dependency-group: routine-patches
...
"""


def package(name, version, checksum):
    return f"""
[[package]]
name = "{name}"
version = "{version}"
source = "{m.REGISTRY}"
checksum = "{checksum * 64}"
"""


OLD = package("bytes", "1.2.3", "a")
NEW = package("bytes", "1.2.4", "b")


class LockfilePolicy(unittest.TestCase):
    def test_group_must_contain_only_approved_version_patches(self):
        approved = m.approved_crates()
        self.assertTrue(m.routine_group(MESSAGE, approved))
        for change in (
            MESSAGE.replace("routine-patches", "other-patches"),
            MESSAGE.replace("  dependency-group: routine-patches\n", ""),
            MESSAGE.replace("semver-patch", "semver-minor"),
            MESSAGE.replace("...", "- dependency-name: ml-kem\n..."),
            MESSAGE.replace("bytes", "dbus-secret-service"),
            "chore(deps): routine-patches",
        ):
            self.assertFalse(m.routine_group(change, approved))

    def test_all_changes_in_a_batch_must_be_patches(self):
        before = OLD + package("log", "0.4.1", "c")
        after = NEW + package("log", "0.4.2", "d")
        self.assertTrue(m.patch_only(before, after, {"bytes", "log"}))
        self.assertFalse(m.patch_only(before, after, {"bytes"}))
        self.assertFalse(m.patch_only(before, after.replace("0.4.2", "0.5.0"), {"bytes", "log"}))

    def test_rejects_additions_removals_and_resolution_changes(self):
        for value in (
            OLD,
            NEW + package("log", "1.0.0", "c"),
            NEW.replace("bytes", "log"),
            NEW.replace(m.REGISTRY, "another source"),
            NEW.replace("b" * 64, "a" * 64),
            NEW + 'dependencies = ["foreign"]\n',
            "version = 4\n" + NEW,
        ):
            with self.subTest(value=value):
                self.assertFalse(m.patch_only(OLD, value, {"bytes", "log"}))
        self.assertFalse(m.patch_only(OLD + package("log", "1.0.0", "c"), NEW, {"bytes"}))

    def test_rejects_non_patch_versions(self):
        for version in ("1.2.2", "1.2.3", "1.2.4-rc.1", "1.3.0", "2.0.0", "1.2"):
            self.assertFalse(m.patch_only(OLD, package("bytes", version, "b"), {"bytes"}))
        self.assertFalse(
            m.patch_only(package("bytes", "0.0.1", "a"), package("bytes", "0.0.2", "b"), {"bytes"})
        )


class Triggers(unittest.TestCase):
    def test_pull_request_checks_and_labels_start_dependency_routing(self):
        pull_request, maintenance = [
            m.load_yaml(m.Path(path).read_text())
            for path in (m.PULL_REQUEST, ".github/workflows/maintenance.yml")
        ]
        # Ruby reads the unquoted YAML key "on" as a boolean.
        self.assertEqual(list(maintenance["true"]), ["workflow_run"])
        self.assertIn(pull_request["name"], maintenance["true"]["workflow_run"]["workflows"])
        self.assertIn("labeled", pull_request["true"]["pull_request"]["types"])


class Maintenance(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("builtins.print"))
        self.enterContext(patch.dict(os.environ, GITHUB_SHA="base"))
        self.pr = {
            "number": 7,
            "user": BOT,
            "title": TITLE,
            "head": {
                "repo": REPO,
                "ref": "dependabot/cargo/routine-patches-123",
                "sha": "head",
            },
            "base": {"ref": "main", "sha": "base"},
            "labels": [{"name": "dependencies"}, {"name": "rust"}],
            "state": "open",
            "draft": False,
            "commits": 1,
            "changed_files": 1,
            "requested_reviewers": [],
            "auto_merge": None,
        }
        self.commit = {
            "author": BOT,
            "commit": {"verification": {"verified": True}, "message": MESSAGE},
            "parents": [{"sha": "base"}],
            "files": [{"filename": "Cargo.lock", "status": "modified"}],
        }
        self.run = {
            "id": 8,
            "event": "pull_request",
            "path": ".github/workflows/ci.yml",
            "head_repository": REPO,
            "head_branch": self.pr["head"]["ref"],
            "head_sha": "head",
            "run_attempt": 1,
            "conclusion": "failure",
        }
        self.mac = {
            "name": "Check (macos-latest)",
            "id": 99,
            "conclusion": "cancelled",
            "runner_name": "",
            "steps": [],
            "labels": ["macos-latest"],
        }
        self.jobs = [
            {"name": "Audit dependencies", "conclusion": "success"},
            self.mac,
            {"name": "Dependency policy", "conclusion": "failure"},
        ]
        self.responses = {
            "pulls/7": self.pr,
            "commits/head": self.commit,
            "pulls/7/reviews?per_page=100": [],
            "contents/Cargo.lock?ref=head": {
                "encoding": "base64",
                "type": "file",
                "content": base64.b64encode(NEW.encode()).decode(),
            },
            "actions/runs/8": self.run,
            "actions/runs/8/jobs?per_page=100": {"jobs": self.jobs, "total_count": 3},
            "check-runs/99/annotations": [{"message": m.NOT_ACQUIRED}],
        }
        self.writes = []
        self.enterContext(patch.object(m, "gh", self.github))
        self.enterContext(patch.object(m, "approved_crates", return_value={"bytes"}))
        self.enterContext(patch.object(m.Path, "read_text", return_value=OLD))

    def github(self, *args):
        if args[0] == "pr":
            self.writes.append(args)
            return b""
        endpoint = args[1].removeprefix(f"repos/{m.REPO}/")
        if len(args) > 2:
            self.writes.append((endpoint, *args[2:]))
            return b""
        if endpoint.startswith("pulls?"):
            return json.dumps([self.pr])
        return json.dumps(self.responses[endpoint])

    def assert_review(self):
        self.assertEqual(
            self.writes, [("pulls/7/requested_reviewers", "-f", "reviewers[]=OkJaybird")]
        )

    def test_merge_waits_for_checks_and_is_bound_to_the_verified_head(self):
        m.route(self.pr)
        expected = (
            "pr",
            "merge",
            "7",
            "--repo",
            m.REPO,
            "--auto",
            "--squash",
            "--match-head-commit",
            "head",
        )
        self.assertEqual(self.writes, [expected])

    def test_single_update_merges_when_dependabot_shortens_the_subject(self):
        self.pr["title"] = (
            "chore(deps): bump bytes from 1.12.2 to 1.12.3 in the routine-patches group"
        )
        self.commit["commit"]["message"] = MESSAGE.replace(TITLE, "chore(deps): bump bytes")
        m.route(self.pr)
        self.assertEqual([write[:3] for write in self.writes], [("pr", "merge", "7")])

    def test_auto_merge_error_requests_help_and_remains_visible(self):
        def fail_merge(*args):
            if args[0] == "pr":
                raise subprocess.CalledProcessError(1, args)
            return self.github(*args)

        with patch.object(m, "gh", fail_merge), self.assertRaises(subprocess.CalledProcessError):
            m.route(self.pr)
        self.assert_review()

    def test_no_writes_for_other_authors_forks_or_stale_events(self):
        event = deepcopy(self.pr)
        for change in (
            {"user": {"login": "someone"}},
            {"user": {"login": m.BOT, "id": 0}},
            {"head": dict(self.pr["head"], repo={"full_name": "elsewhere/portchime"})},
            {"head": dict(self.pr["head"], sha="next")},
            {"base": {"ref": "main", "sha": "next"}},
            {"draft": True},
            {"state": "closed"},
        ):
            with patch.dict(self.pr, change):
                m.route(event)
        self.assertEqual(self.writes, [])

    def test_manual_review_even_when_the_title_says_patch(self):
        for target, change in (
            (self.pr, {"labels": [{"name": "rust"}, {"name": "automerge-disabled"}]}),
            (self.pr, {"title": "security(deps): fix issue"}),
            (self.pr, {"title": "chore(deps): bump another crate"}),
            (self.pr, {"commits": 2}),
            (self.pr, {"changed_files": 2}),
            (self.pr["head"], {"ref": "dependabot/github_actions/checkout"}),
            (self.commit, {"files": [{"filename": "Cargo.toml", "status": "modified"}]}),
            (self.commit, {"author": {"login": "someone"}}),
            (self.commit["commit"], {"verification": {"verified": False}}),
            (self.commit["commit"], {"message": MESSAGE.replace("bytes", "keccak")}),
            (self.commit["commit"], {"message": MESSAGE + "This update includes a security fix."}),
            (self.responses["contents/Cargo.lock?ref=head"], {"content": "bm90LXRvbWw="}),
        ):
            with self.subTest(change=change), patch.dict(target, change):
                self.writes.clear()
                m.route(self.pr)
                self.assert_review()

    def test_do_not_repeat_requests_or_cancel_a_maintainers_merge(self):
        self.pr.update(
            changed_files=2,
            requested_reviewers=[{"login": m.REVIEWER}],
            auto_merge={"enabled_by": {"login": m.REVIEWER}},
        )
        m.route(self.pr)
        self.pr["requested_reviewers"] = []
        self.responses["pulls/7/reviews?per_page=100"] = [
            {"user": {"login": m.REVIEWER}, "commit_id": "head"}
        ]
        m.route(self.pr)
        self.assertEqual(self.writes, [])
        self.pr["auto_merge"]["enabled_by"]["login"] = "github-actions[bot]"
        m.route(self.pr)
        self.assertEqual(self.writes[0][-1], "--disable-auto")

    def test_passing_pull_request_checks_route_the_update(self):
        passed = dict(self.run, path=m.PULL_REQUEST, conclusion="success")
        m.handle(passed)
        self.assertEqual([write[:3] for write in self.writes], [("pr", "merge", "7")])

        # The workflow runs again after a label is added to the same commit.
        self.writes.clear()
        self.pr["auto_merge"] = {"enabled_by": {"login": "github-actions[bot]"}}
        self.pr["labels"].append({"name": "automerge-disabled"})
        m.handle(passed)
        self.assertEqual(self.writes.pop(0)[-1], "--disable-auto")
        self.assert_review()

    def test_other_successful_or_stale_runs_do_not_route(self):
        passed = dict(self.run, path=m.PULL_REQUEST, conclusion="success")
        for change in (
            {"path": m.CI},
            {"event": "push"},
            {"head_sha": "previous"},
            {"head_repository": None},
            {"conclusion": "cancelled"},
        ):
            m.handle(dict(passed, **change))
        self.assertEqual(self.writes, [])

    def test_failed_pull_request_checks_need_review(self):
        self.run["path"] = m.PULL_REQUEST
        m.handle(self.run)
        self.assert_review()

    def test_retry_only_failed_jobs_once_then_request_review(self):
        m.recover(self.run)
        self.assertEqual(self.writes, [("actions/runs/8/rerun-failed-jobs", "--method", "POST")])
        self.writes.clear()
        self.run["run_attempt"] = 2
        m.recover(self.run)
        self.assert_review()

    def test_do_not_retry_real_failures_or_unrelated_cancellations(self):
        for target, change in (
            (self.mac, {"steps": [{"name": "Test"}]}),
            (self.mac, {"runner_name": "hosted"}),
            (self.mac, {"labels": ["ubuntu-latest"]}),
            (self.mac, {"conclusion": "failure"}),
            (self.jobs[0], {"conclusion": "failure"}),
            (self.run, {"path": ".github/workflows/pull-request.yml"}),
            (self.responses, {"check-runs/99/annotations": [{"message": "cancelled"}]}),
        ):
            with self.subTest(change=change), patch.dict(target, change):
                self.writes.clear()
                m.recover(self.run)
                self.assert_review()

    def test_stale_replaced_and_cancelled_runs_are_ignored(self):
        for change in (
            {"head_sha": "previous"},
            {"conclusion": "cancelled"},
            {"run_attempt": 2},
            {"event": "schedule"},
            {"path": ".github/workflows/release.yml"},
        ):
            m.recover(dict(self.run, **change))
        self.assertEqual(self.writes, [])

    def test_main_and_contributors_can_retry_without_requesting_a_reviewer(self):
        self.pr["user"] = {"login": "contributor"}
        m.recover(self.run)
        self.responses["commits/main"] = {"sha": "head"}
        m.recover(dict(self.run, event="push", head_branch="main"))
        self.mac["conclusion"] = "failure"
        m.recover(self.run)
        self.assertEqual(
            self.writes, [("actions/runs/8/rerun-failed-jobs", "--method", "POST")] * 2
        )
