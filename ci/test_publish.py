"""Exercise draft publication using local files and a stand-in for the GitHub CLI."""

import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("publish.sh")
DOWNLOADS = ("portchime-linux-x86_64", "portchime-macos-arm64", "LICENSES.txt")


class Publish(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        checksums = []
        for name in DOWNLOADS:
            data = name.encode()
            (self.root / name).write_bytes(data)
            checksums.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        (self.root / "SHA256SUMS").write_text("".join(checksums))
        gh = self.root / "gh"
        gh.write_text("""#!/bin/bash
set -eu
case "$1 $2" in
    "api repos/test/cli/commits/v1.2.3") echo "$RELEASE_SHA" ;;
    "release view") echo 42 ;;
    "release upload")
        shift 4
        mkdir uploaded-files
        cp "$@" uploaded-files/
        ;;
    "api repos/test/cli/releases/42/assets")
        cd uploaded-files
        if [[ $RESULT == extra ]]; then touch README.md; fi
        if [[ $RESULT == changed ]]; then echo invalid > portchime-macos-arm64; fi
        sha256sum *
        ;;
    "api repos/test/cli/releases/42")
        test "$3 $4 $5 $6" = "--method PATCH -F draft=false"
        touch published
        ;;
    *) exit 1 ;;
esac
""")
        gh.chmod(0o700)

    def publish(self, result="ok"):
        return subprocess.run(
            ["bash", SCRIPT, self.root],
            env=dict(PATH=f"{self.root}:{os.environ['PATH']}", GITHUB_REPOSITORY="test/cli",
                     TAG="v1.2.3", RELEASE_SHA="test-commit", RESULT=result),
            capture_output=True, text=True,
        )

    def test_uploads_only_binaries_licenses_and_checksums(self):
        (self.root / "README.md").touch()
        (self.root / "old.tar.gz").touch()
        process = self.publish()
        self.assertEqual(process.returncode, 0, process.stderr)
        uploaded = {f.name for f in (self.root / "uploaded-files").iterdir()}
        self.assertEqual(uploaded, {*DOWNLOADS, "SHA256SUMS"})
        self.assertTrue((self.root / "published").exists())

    def test_changed_local_binary_blocks_upload(self):
        (self.root / "portchime-macos-arm64").write_bytes(b"changed")
        self.assertNotEqual(self.publish().returncode, 0)
        self.assertFalse((self.root / "uploaded-files").exists())

    def test_unexpected_asset_keeps_draft_private(self):
        self.assertNotEqual(self.publish("extra").returncode, 0)
        self.assertFalse((self.root / "published").exists())

    def test_changed_remote_digest_keeps_draft_private(self):
        self.assertNotEqual(self.publish("changed").returncode, 0)
        self.assertFalse((self.root / "published").exists())
