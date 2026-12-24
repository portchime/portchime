//! Adds the locked version of each dependency to the reviewed license notices.

use std::path::Path;
use std::{env, fs};

fn main() {
    println!("cargo::rerun-if-changed=THIRD-PARTY.txt");
    // A published crate has its own lockfile. A checkout has one for the workspace.
    let path = ["Cargo.lock", "../../Cargo.lock"]
        .into_iter()
        .find(|path| Path::new(path).is_file());
    // A source archive can omit the lockfile. The licenses are complete without it.
    let lock = path.map_or_else(String::new, |path| {
        println!("cargo::rerun-if-changed={path}");
        fs::read_to_string(path).unwrap()
    });

    let mut notices = String::new();
    for line in fs::read_to_string("THIRD-PARTY.txt")
        .unwrap()
        .split_inclusive('\n')
    {
        let versioned = line.split_once(" - ").and_then(|(label, rest)| {
            // The list names the downloads first, e.g. "[Linux, macOS] clap".
            let (downloads, name) = label.split_at(label.find("] ").map_or(0, |end| end + 2));
            let (name, range) = name.split_once(" v").unwrap_or((name, ""));
            let version = version(&lock, name, range)?;
            Some(format!("{downloads}{name} v{version} - {rest}"))
        });
        notices += versioned.as_deref().unwrap_or(line);
    }
    let out = env::var_os("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("notices.txt"), notices).unwrap();
}

fn version<'a>(lock: &'a str, name: &str, range: &str) -> Option<&'a str> {
    let entry = format!("name = \"{name}\"\nversion = \"");
    let mut versions = lock
        .split(&entry)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .filter(|version| {
            let rest = version.strip_prefix(range);
            range.is_empty() || rest.is_some_and(|rest| rest.starts_with('.'))
        });
    let version = versions.next();
    // The lockfile does not show which of several versions the CLI uses, so
    // the notices must include a range such as 0.22 for those crates.
    // ci/package.sh reports a missing version so that it can be resolved.
    version.filter(|_| versions.next().is_none())
}
