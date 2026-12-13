"""Exercise release decisions on local Git history without publishing anything."""

import tempfile
import unittest
from contextlib import chdir
from itertools import pairwise
from pathlib import Path
from unittest.mock import patch

import release

REPO = "portchime/portchime"
APP = "release-test"


def pull_request(author=f"{APP}[bot]", repo=REPO, branch="release-plz-test"):
    return {
        "title": "chore(release): publish Portchime 0.1.0-alpha.3",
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
        self.manifest.write_text('[package]\nname = "portchime"\nversion = "0.1.0-alpha.2"\n')
        self.lock = Path("Cargo.lock")
        self.lock.write_text(
            'version = 4\n\n[[package]]\nname = "portchime"\nversion = "0.1.0-alpha.2"\n'
            'dependencies = ["example"]\n\n[[package]]\nname = "example"\nversion = "0.1.0-alpha.2"\n'
        )
        Path("CHANGELOG.md").write_text("## [Unreleased]\n\n## [0.1.0-alpha.2]\n")
        self.commit("Initial release")
        release.git("tag", "v0.1.0-alpha.2")

    def commit(self, title):
        release.git("add", ".")
        release.git("commit", "-qm", title)

    def prepare(self, version="0.1.0-alpha.3"):
        for path in (self.manifest, self.lock):
            path.write_text(path.read_text().replace("0.1.0-alpha.2", version, 1))
        Path("CHANGELOG.md").write_text(
            f"## [Unreleased]\n\n## [{version}](url)\n\n## [0.1.0-alpha.2]\n"
        )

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
        self.prepare()
        self.commit(pull_request()["title"])
        release.check_pr(pull_request(), REPO, APP)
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

    def test_retry_uses_the_original_release_merge_after_a_signing_fix(self):
        self.prepare()
        self.commit(pull_request()["title"])
        source = release.git("rev-parse", "HEAD")
        trusted = pull_request()
        trusted.update(merged_at="2026-12-13", merge_commit_sha=source)
        Path("ci").mkdir()
        Path("ci/sign-macos.sh").write_text("sign")
        self.commit("ci: correct keychain lookup")
        with patch.object(release, "pulls", return_value=[trusted]) as pulls:
            self.assertEqual(release.retry_source(REPO, APP, "v0.1.0-alpha.3"), source)
            pulls.assert_called_once_with(REPO, f"commits/{source}/pulls")
            with self.assertRaisesRegex(SystemExit, "current version"):
                release.retry_source(REPO, APP, "v0.1.0-alpha.4")
            release.git("tag", "v0.1.0-alpha.3", source)
            with self.assertRaisesRegex(SystemExit, "existing tag"):
                release.retry_source(REPO, APP, "v0.1.0-alpha.3")

    def test_retry_rejects_an_unverified_merge_or_later_source_changes(self):
        self.prepare()
        self.commit(pull_request()["title"])
        with patch.object(release, "pulls", return_value=[]):
            with self.assertRaisesRegex(SystemExit, "merged release app PR"):
                release.retry_source(REPO, APP, "v0.1.0-alpha.3")
        Path("main.rs").write_text("fn main() {}")
        self.commit("feat: another feature")
        with self.assertRaisesRegex(SystemExit, "Only release automation"):
            release.retry_source(REPO, APP, "v0.1.0-alpha.3")

    def test_refuses_to_refresh_an_unrelated_branch(self):
        with self.assertRaisesRegex(SystemExit, "author"):
            self.plan("workflow_dispatch", pending=[pull_request(author="contributor")])

    def test_rejects_mismatched_changelog(self):
        self.prepare()
        Path("CHANGELOG.md").write_text("## [0.1.0-alpha.4]\n")
        self.commit("chore(release): prepare a different version")
        with self.assertRaisesRegex(SystemExit, "match the package version"):
            release.check_pr(pull_request(), REPO, APP)

    def test_release_cannot_include_source_changes(self):
        self.prepare()
        Path("main.rs").write_text("fn main() {}")
        self.commit("chore(release): include a source file")
        with self.assertRaisesRegex(SystemExit, "release files"):
            release.check_pr(pull_request(), REPO, APP)

    def test_rejects_other_manifest_changes(self):
        self.prepare()
        self.manifest.write_text(self.manifest.read_text() + '\n[dependencies]\nextra = "1"\n')
        self.commit(pull_request()["title"])
        with self.assertRaisesRegex(SystemExit, "Cargo.toml"):
            release.check_release_diff()

    def test_rejects_extra_lockfile_changes_at_publish_time(self):
        self.prepare()
        self.lock.write_text(self.lock.read_text().replace("0.1.0-alpha.2", "0.1.0-alpha.3"))
        self.commit(pull_request()["title"])
        pr = pull_request()
        pr.update(merged_at="2026-12-13", merge_commit_sha=release.git("rev-parse", "HEAD"))
        with self.assertRaisesRegex(SystemExit, "Cargo.lock"):
            self.plan("push", merged=[pr])

    def test_rejects_bump_of_another_package_at_the_same_version(self):
        self.prepare()
        self.lock.write_text(
            self.lock.read_text().replace("alpha.2", "alpha.3").replace("alpha.3", "alpha.2", 1)
        )
        self.commit(pull_request()["title"])
        with self.assertRaisesRegex(SystemExit, "match the Portchime manifest"):
            release.check_release_diff()

    def test_rejects_missing_lockfile_update(self):
        self.prepare()
        release.git("restore", "Cargo.lock")
        self.commit(pull_request()["title"])
        with self.assertRaisesRegex(SystemExit, "release files"):
            release.check_release_diff()

    def test_rejects_release_file_mode_changes(self):
        self.prepare()
        release.git("add", ".")
        release.git("update-index", "--chmod=+x", "CHANGELOG.md")
        release.git("commit", "-qm", pull_request()["title"])
        with self.assertRaisesRegex(SystemExit, "mode changes"):
            release.check_release_diff()

    def test_rejects_version_rollback(self):
        self.prepare("0.1.0-alpha.1")
        self.commit(pull_request()["title"])
        with self.assertRaisesRegex(SystemExit, "must increase"):
            release.check_release_diff()

    def test_semver_precedence(self):
        ordered = [
            "0.1.0-alpha.9",
            "0.1.0-alpha.10",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.2.0",
        ]
        for old, new in pairwise(ordered):
            self.assertLess(release.version_key(old), release.version_key(new))
        self.assertEqual(release.version_key("0.1.0"), release.version_key("0.1.0+build"))
