"""Exercise release decisions on local Git history without publishing anything."""

import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

import release

REPO = "portchime/portchime"
APP = "release-test"


def pull_request(author=f"{APP}[bot]", repo=REPO, branch="release-plz-test"):
    return {
        "title": "chore(release): publish Portchime 0.1.0-alpha.2",
        "user": {"login": author},
        "base": {"ref": "main"},
        "head": {"repo": {"full_name": repo}, "ref": branch},
        "merged_at": None,
        "merge_commit_sha": None,
    }


class ReleasePolicy(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(directory))
        release.git("init", "-q", "-b", "main")
        release.git("config", "user.name", "Release test")
        release.git("config", "user.email", "release@example.invalid")
        release.git("config", "commit.gpgsign", "false")
        release.git("config", "tag.gpgsign", "false")
        self.manifest = Path(release.MANIFEST)
        self.manifest.parent.mkdir(parents=True)
        self.manifest.write_text('[package]\nversion = "0.1.0-alpha.2"\n')
        self.commit("Initial release")
        release.git("tag", "v0.1.0-alpha.2")

    def commit(self, title):
        release.git("add", ".")
        release.git("commit", "-qm", title)

    def plan(self, event, merged=(), pending=()):
        responses = [merged, pending] if event == "push" else [pending]
        with patch.object(release, "pulls", side_effect=responses):
            return release.plan(event, REPO, APP, release.git("rev-parse", "HEAD"))

    def test_quiet_week_and_manual_release(self):
        self.assertEqual(self.plan("schedule"), "skip")
        Path("README.md").write_text("Installation")
        self.commit("docs: describe installation")
        Path("Cargo.lock").write_text("routine dependency update")
        self.commit("chore(deps): update test dependencies")
        self.assertEqual(self.plan("schedule"), "skip")
        self.assertEqual(self.plan("workflow_dispatch"), "prepare")

    def test_lockfile_fix_waits_for_schedule_unless_a_release_is_open(self):
        Path("Cargo.lock").write_text("patched dependency")
        self.commit("security(deps): patch a dependency (#12)")
        self.assertEqual(self.plan("push"), "skip")
        self.assertEqual(self.plan("push", pending=[pull_request()]), "prepare")
        self.assertEqual(self.plan("schedule"), "prepare")

    def test_title_and_version_belong_to_different_prs(self):
        pr = pull_request(author="contributor", branch="patch")
        Path("README.md").write_text("Configuration")
        self.commit("Document configuration")
        pr["title"] = "Document configuration"
        with self.assertRaisesRegex(SystemExit, "Conventional"):
            release.check_pr(pr, REPO, APP)
        pr["title"] = "docs: document configuration"
        release.check_pr(pr, REPO, APP)
        self.manifest.write_text('[package]\nversion = "0.1.0-alpha.3"\n')
        self.commit("feat!: change the configuration format")
        self.assertEqual(self.plan("schedule"), "prepare")
        with self.assertRaisesRegex(SystemExit, "version unchanged"):
            release.check_pr(pr, REPO, APP)

    def test_only_the_exact_app_merge_can_publish(self):
        Path("CHANGELOG.md").write_text("## [Unreleased]\n\n## [0.1.0-alpha.2]\n")
        self.commit("chore(release): publish Portchime 0.1.0-alpha.2")
        sha = release.git("rev-parse", "HEAD")
        trusted = pull_request()
        trusted.update(merged_at="2026-12-12", merge_commit_sha=sha)
        self.assertEqual(self.plan("push", merged=[trusted]), "publish")
        for pr in (
            pull_request(author="other[bot]"),
            pull_request(repo="fork/portchime"),
            pull_request(branch="feature"),
        ):
            pr.update(merged_at="2026-12-12", merge_commit_sha=sha)
            self.assertEqual(self.plan("push", merged=[pr]), "skip")
        trusted["merge_commit_sha"] = "another-commit"
        self.assertEqual(self.plan("push", merged=[trusted]), "skip")

    def test_refuses_to_refresh_an_unrelated_branch(self):
        with self.assertRaisesRegex(SystemExit, "author"):
            self.plan("workflow_dispatch", pending=[pull_request(author="contributor")])

    def test_release_cannot_include_unreviewed_source_changes(self):
        Path("CHANGELOG.md").write_text("## [0.1.0-alpha.3]\n")
        self.commit("chore(release): prepare a different version")
        with self.assertRaisesRegex(SystemExit, "match the package version"):
            release.check_pr(pull_request(), REPO, APP)
        Path("CHANGELOG.md").write_text("## [0.1.0-alpha.2]\n")
        Path("main.rs").write_text("fn main() {}")
        self.commit("chore(release): include a source file")
        with self.assertRaisesRegex(SystemExit, "release files"):
            release.check_pr(pull_request(), REPO, APP)
