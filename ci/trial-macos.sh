#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -gt 1 || ( $# -eq 1 && ${1:-} != --sign ) ]]; then
    echo "Usage: bash ci/trial-macos.sh [--sign]" >&2
    exit 2
fi
if [[ $(uname -sm) != "Darwin arm64" || -n ${CI:-} ]]; then
    echo "Run the trial locally on an Apple silicon Mac." >&2
    exit 1
fi

# Check the test harness before asking the owner to authorize either signature.
python3 -B -c 'from lab.desktop.cli import profiles; from ci.pairing import host'
export PORTCHIME_KEYCHAIN=/dev/null DBUS_SESSION_BUS_ADDRESS=unix:path=/dev/null
rustup run 1.100.1 bash ci/package.sh aarch64-apple-darwin --trial
asset=portchime-macos-arm64
creator=portchime-profile-creator
for binary in "$creator" "$asset"; do
    "target/dist/$binary" --licenses | cmp - target/dist/LICENSES.txt
    "target/dist/$binary" host setup --help > /dev/null
done
if [[ ${1:-} != --sign ]]; then
    echo "Both builds passed. Stopped before Developer ID signing and the Keychain check."
    exit 0
fi

# Keep the local identity in place. The release job imports its own copy.
identity=$(security find-identity -v -p codesigning |
    awk '/"Developer ID Application: Seeded Solutions LLC \(/ {print $2}')
if [[ ! $identity =~ ^[[:xdigit:]]{40}$ ]]; then
    echo "Expected one valid Seeded Solutions LLC Developer ID Application identity." >&2
    exit 1
fi
work=$(mktemp -d "$PWD/target/trial.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
for binary in "$creator" "$asset"; do
    install -m 700 "target/dist/$binary" "$work/$binary"
    codesign --force --sign "$identity" --identifier com.portchime.cli \
        --options runtime --timestamp "$work/$binary"
    codesign --verify --strict "$work/$binary"
    codesign -dv --verbose=4 "$work/$binary" 2> "$work/$binary.signature"
    grep -Fxq 'Identifier=com.portchime.cli' "$work/$binary.signature"
    grep -Fq 'Authority=Developer ID Application: Seeded Solutions LLC (' "$work/$binary.signature"
    grep -Fq '(runtime)' "$work/$binary.signature"
    grep '^CDHash=' "$work/$binary.signature" > "$work/$binary.hash"
    "$work/$binary" --licenses | cmp - target/dist/LICENSES.txt
done
if cmp -s "$work/$creator.hash" "$work/$asset.hash"; then
    echo "The signed builds have the same code directory hash" >&2
    exit 1
fi

# Host startup checks the protected identity against the profile's public key.
# No sessions are enabled, and the reader must succeed without a permission prompt.
python3 -B - "$work/$creator" "$work/$asset" <<'PY'
import ctypes
import os
import subprocess
import sys
from pathlib import Path

from ci.pairing import host, require
from lab.desktop.cli import profiles

security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
security.SecKeychainSetUserInteractionAllowed.argtypes = [ctypes.c_bool]
require(security.SecKeychainSetUserInteractionAllowed(False) == 0, "Cannot disable Keychain prompts")
creator, reader = sys.argv[1:]
with profiles():
    require(Path(os.environ["PORTCHIME_KEYCHAIN"]).parent == Path.cwd(), "Expected a private Keychain")
    subprocess.run([creator, "init"], check=True, timeout=10)
    subprocess.run([creator, "--profile", "server", "host", "setup"], check=True, timeout=10)
    with host(reader):
        subprocess.run([reader, "--profile", "server", "status"], check=True, timeout=10)
PY

signed="$PWD/target/dist/portchime-trial"
mv "$work/$asset" "$signed"
echo "The second build opened the first build's protected identity. Use this file on both Macs."
shasum -a 256 "$signed"
