"""Collect one set of notices for the two release executables, using Cargo's lockfile."""

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

# Each invocation needs its own features. A single tree with two targets would
# include the Linux desktop dependencies in the offline Linux download.
TARGETS = {
    "Linux": ("x86_64-unknown-linux-musl", []),
    "macOS": ("aarch64-apple-darwin", ["--features", "desktop"]),
}

# The CLI appends the Apache license once for all crates that offer this option.
APACHE = {
    "Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT/Apache-2.0",
    "Apache-2.0 / MIT", "Apache-2.0 OR BSL-1.0", "Apache-2.0 OR ISC OR MIT",
    "BSD-3-Clause OR MIT OR Apache-2.0", "CC0-1.0 OR MIT-0 OR Apache-2.0",
    "CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception",
    "MIT OR Apache-2.0 OR Zlib", "Zlib OR Apache-2.0 OR MIT",
}
LICENSE_FILE = {"MIT", "BSD-3-Clause", "ISC", "Unicode-3.0", "Zlib", "CDLA-Permissive-2.0"}
EXTRA = {
    "aws-lc-rs": ("ISC AND (Apache-2.0 OR ISC)", ["LICENSE"]),
    "aws-lc-sys": (
        "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause "
        "AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)",
        ["LICENSE", "aws-lc/third_party/fiat/LICENSE"],
    ),
    "encoding_rs": ("(Apache-2.0 OR MIT) AND BSD-3-Clause", ["LICENSE-WHATWG"]),
    "granit-parser": (
        "MIT OR Apache-2.0",
        ["LICENSE", ".licenses/ChenYuheng-MIT", ".licenses/Ethiraric-MIT"],
    ),
    "memchr": ("Unlicense OR MIT", ["LICENSE-MIT"]),
    "papaya": ("MIT", ["LICENSE.md"]),
    "plist": ("MIT", ["LICENCE"]),
    "quick-xml": ("MIT", ["LICENSE-MIT.md"]),
    "tracing-core": ("MIT", ["LICENSE", "src/spin/LICENSE"]),
    "untrusted": ("ISC", ["LICENSE.txt"]),
}

# These archives omit the MIT text. Recheck the upstream notice on each upgrade.
# https://github.com/madsmtm/objc2/blob/2f906ee24ffbaead6e18e1d573e2de5865e19b8f/LICENSE.txt
OBJC2 = {"block2": "0.6.2", "objc2": "0.6.5", "objc2-encode": "4.1.0"}


def dependencies(target, features):
    rows = subprocess.check_output([
        "cargo", "tree", "--frozen", "-p", "portchime", "--prefix", "none",
        "--target", target, *features, "--edges", "normal,no-proc-macro", "--format", "{p}",
    ], text=True)
    result = set()
    for row in rows.splitlines():
        name, version, *_ = row.split()
        if name != "portchime":
            result.add((name, version.removeprefix("v")))
    return result


def license_files(name, version, license_id, root):
    if name in OBJC2:
        if version != OBJC2[name] or license_id != "MIT":
            raise SystemExit(f"Review the objc2 notice for {name} v{version}: {license_id}")
        return [Path(__file__).with_name("objc2-MIT.txt")]
    if name in EXTRA:
        expected, files = EXTRA[name]
        if license_id != expected:
            raise SystemExit(f"Review the license change for {name} v{version}: {license_id}")
    elif license_id in APACHE:
        files = []
    elif license_id in LICENSE_FILE:
        files = ["LICENSE"]
    else:
        raise SystemExit(f"Review the license for {name} v{version}: {license_id}")
    return [root / file for file in files]


def notices(versions):
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--frozen", "--format-version=1", "--features", "desktop",
    ]))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    graphs = {label: dependencies(*args) for label, args in TARGETS.items()}
    lock = Path("Cargo.lock").read_text(encoding="utf-8")
    locked = Counter(re.findall(r'^name = "(.+)"$', lock, re.MULTILINE))
    lines = [
        "Portchime Release Licenses", "",
        "Portchime and the Rust standard library are distributed under Apache-2.0.",
        "Each dependency lists the downloads that include it.",
        "Additional notices and the Apache license follow.", "",
    ]
    # Several crates ship identical text (e.g. the Unicode data crates).
    sections = {}
    for key in sorted(set.union(*graphs.values())):
        name, version = key
        package = packages[key]
        license_id = package["license"]
        root = Path(package["manifest_path"]).parent
        if versions:
            crate = f"{name} v{version}"
        elif locked[name] > 1:
            # Cargo locks only one version in each compatible range (e.g. 0.22),
            # so the build script can find the complete version.
            crate = f"{name} v" + re.match(r"(0\.)*\d+", version)[0]
        else:
            crate = name
        platforms = ", ".join(label for label, graph in graphs.items() if key in graph)
        lines.append(f"[{platforms}] {crate} - {license_id}")
        files = license_files(name, version, license_id, root)
        files += sorted(p for p in root.iterdir() if p.is_file() and p.name.startswith(
            ("NOTICE", "COPYRIGHT", "LICENSE-THIRD-PARTY")
        ))
        for file in files:
            text = file.read_text(encoding="utf-8").rstrip()
            label = file.relative_to(root) if root in file.parents else file.name
            sections.setdefault(text, []).append(f"{crate} - {label}")
    lines.extend([
        "", "Pairing Words", "",
        "Portchime uses a filtered and reordered selection of 2,048 words from",
        "the Electronic Frontier Foundation's long word list (CC BY 4.0).",
        "https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt",
        "https://creativecommons.org/licenses/by/4.0/",
    ])
    for text, sources in sections.items():
        lines.extend(["", *sources, "", text])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    # The committed notices omit versions so that they change only when a
    # dependency or its license does. The build script adds the locked versions.
    text = notices(versions=sys.argv[1:] == ["--versions"])
    sys.stdout.buffer.write(text.encode("utf-8"))
