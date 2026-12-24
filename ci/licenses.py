"""Collect notices for the default CLI builds from Cargo's locked dependency graph."""

import json
import subprocess
import sys
from pathlib import Path

TARGETS = ("aarch64-apple-darwin", "x86_64-unknown-linux-musl")
# One copy of Apache-2.0 covers crates that offer it as a licensing option.
APACHE = {"Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT/Apache-2.0"}
EXTRA = {
    "encoding_rs": ("(Apache-2.0 OR MIT) AND BSD-3-Clause", ["COPYRIGHT", "LICENSE-WHATWG"]),
    "granit-parser": (
        "MIT OR Apache-2.0",
        ["LICENSE", ".licenses/ChenYuheng-MIT", ".licenses/Ethiraric-MIT"],
    ),
    "arraydeque": ("MIT/Apache-2.0", ["LICENSE"]),
}


def notices(versions):
    metadata = json.loads(
        subprocess.check_output(["cargo", "metadata", "--frozen", "--format-version=1"])
    )
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    # Build scripts, proc macros, tests, and the optional host and network features
    # aren't linked into either download. Both downloads carry the same notices.
    rows = subprocess.check_output([
        "cargo", "tree", "--frozen", "-p", "portchime", "--prefix", "none", "--no-dedupe",
        "--edges", "normal,no-proc-macro", "--format", "{p}",
        *[arg for target in TARGETS for arg in ("--target", target)],
    ], text=True)
    lines = [
        "Portchime Release Licenses", "",
        "Portchime and the Rust standard library are distributed under Apache-2.0.",
        "The following list covers the Rust dependencies of both release executables.",
        "Additional notices and the Apache license follow.", "",
    ]
    sections = []
    for row in sorted(set(rows.splitlines()) - {""}):
        name, version, *_ = row.split()
        if name == "portchime":
            continue
        package = packages[name, version.removeprefix("v")]
        license_id = package["license"]
        label = f"{name} {version}" if versions else name
        root = Path(package["manifest_path"]).parent
        if name in EXTRA:
            expected, files = EXTRA[name]
            if license_id != expected:
                raise SystemExit(f"Review the license change for {row}: {license_id}")
        elif license_id in APACHE:
            files = []
        else:
            raise SystemExit(f"Review the license for {row}: {license_id}")
        lines.append(f"{label} - {license_id}")
        notices = sorted(path.name for path in root.glob("NOTICE*") if path.is_file())
        for file in [*files, *notices]:
            text = (root / file).read_text(encoding="utf-8").rstrip()
            sections.append(f"{label} - {file}\n\n{text}")
    return "\n".join(lines) + "\n\n" + "\n\n".join(sections) + "\n"


if __name__ == "__main__":
    # The committed notices omit versions so that they change only when a
    # dependency or its license does. The build script adds the locked versions.
    sys.stdout.write(notices(versions=sys.argv[1:] == ["--versions"]))
