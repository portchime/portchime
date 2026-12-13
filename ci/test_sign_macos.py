"""Exercise the release archive and Apple approval checks without signing credentials."""

import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("sign-macos.sh")
BUNDLE = "portchime-1.2.3-aarch64-apple-darwin"


class MacSigning(unittest.TestCase):
    def command(self, name, body):
        path = self.root / name
        path.write_text("#!/bin/bash\nset -eu\n" + body)
        path.chmod(0o700)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        unsigned = self.root / "unsigned"
        unsigned.mkdir()
        self.archive = unsigned / f"{BUNDLE}.tar.gz"
        with tarfile.open(self.archive, "w:gz") as archive:
            for name in ("README.md", "LICENSE", "portchime"):
                path = unsigned / name
                path.write_text(name)
                archive.add(path, arcname=f"{BUNDLE}/{name}")
        self.command("security", """
case $1 in
    list-keychains)
        if [[ $# == 3 ]]; then
            echo '    "/test/Original Keychain"'
        else
            test "${!#}" = "/test/Original Keychain"
            echo "$5" > "$RUNNER_TEMP/search-list"
        fi
        ;;
    create-keychain) touch "${!#}" ;;
    delete-keychain) rm "${!#}" ;;
    find-identity) echo '1) 0123456789abcdef0123456789abcdef01234567 "Developer ID Application: Seeded Solutions LLC (TESTTEAM01)"' ;;
esac
""")
        self.command("codesign", """
case $1 in
    --force)
        test "$(cat "$RUNNER_TEMP/search-list")" = "$PWD/signing.keychain-db"
        test "$RESULT" != signing
        printf '%s' '-signed' >> "${!#}"
        ;;
    -d) echo 'CDHash=1234567890123456789012345678901234567890' >&2 ;;
esac
""")
        self.command("xcrun", """
case $2 in
    submit)
        test "$(unzip -p "$3" portchime)" = portchime-signed
        echo '{"id":"submission"}'
        ;;
    wait) test "$RESULT" != timeout ;;
    log)
        digest=$(shasum -a 256 *.zip | cut -d ' ' -f 1)
        jq -n --arg sha "$digest" '
            {jobId: "submission", status: "Accepted", sha256: $sha,
             ticketContents: [{arch: "arm64", cdhash: "1234567890123456789012345678901234567890"}]}
            | if env.RESULT == "reject" then .status = "Invalid"
              elif env.RESULT == "archive" then .sha256 = "wrong"
              elif env.RESULT == "ticket" then .ticketContents[0].cdhash = "wrong"
              else . end'
        ;;
esac
""")

    def sign(self, result):
        env = dict(
            PATH=f"{self.root}:{os.environ['PATH']}", RUNNER_TEMP=str(self.root),
            TAG="v1.2.3", RESULT=result, MACOS_P12_BASE64="dGVzdA==",
            MACOS_P12_PASSWORD="test", NOTARY_KEY_BASE64="dGVzdA==",
            NOTARY_KEY_ID="test", NOTARY_ISSUER_ID="test",
        )
        if result == "missing":
            del env["NOTARY_KEY_BASE64"]
        process = subprocess.run(["bash", SCRIPT], env=env, text=True, capture_output=True)
        self.assertEqual(list(self.root.glob("sign.*")), [])
        if result != "missing":
            self.assertEqual((self.root / "search-list").read_text().strip(), "/test/Original Keychain")
        return process

    def test_only_signed_cli_and_original_documents_are_packaged(self):
        process = self.sign("accept")
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        with tarfile.open(self.root / "signed" / self.archive.name) as archive:
            files = {
                item.name: archive.extractfile(item).read()
                for item in archive if item.isfile()
            }
            self.assertEqual(files, {
                f"{BUNDLE}/portchime": b"portchime-signed",
                f"{BUNDLE}/LICENSE": b"LICENSE",
                f"{BUNDLE}/README.md": b"README.md",
            })
            self.assertTrue(archive.getmember(f"{BUNDLE}/portchime").mode & 0o111)

    def test_no_archive_without_matching_approval(self):
        for failure in ("missing", "signing", "timeout", "reject", "archive", "ticket"):
            with self.subTest(failure=failure):
                self.assertNotEqual(self.sign(failure).returncode, 0)
                self.assertFalse((self.root / "signed").exists())
