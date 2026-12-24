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
        let versioned = line
            .split_once(" - ")
            .and_then(|(name, rest)| Some(format!("{name} v{} - {rest}", version(&lock, name)?)));
        notices += versioned.as_deref().unwrap_or(line);
    }
    let out = env::var_os("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("notices.txt"), notices).unwrap();
}

fn version<'a>(lock: &'a str, name: &str) -> Option<&'a str> {
    let entry = format!("name = \"{name}\"\nversion = \"");
    let mut entries = lock.split(&entry).skip(1);
    let version = entries.next()?.split('"').next();
    // The lockfile does not show which of several versions the CLI uses.
    // ci/package.sh reports the missing version so that it can be resolved.
    version.filter(|_| entries.next().is_none())
}
