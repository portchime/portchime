use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::Path;

use crate::{MAX_CONFIG_BYTES, parse_services};

/// Reads a bounded YAML file and validates the complete service catalog.
pub fn read_services(path: &Path) -> Result<BTreeMap<String, SocketAddr>, String> {
    read_file(path, File::open(path))
}

pub(crate) fn read_file(
    path: &Path,
    file: io::Result<File>,
) -> Result<BTreeMap<String, SocketAddr>, String> {
    let mut bytes = Vec::new();
    let path = path.display();
    // The extra byte distinguishes an oversized file from a valid prefix.
    file.and_then(|file| {
        file.take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
    })
    .map_err(|err| format!("could not read {path}: {err}"))?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(format!("{path}: configuration exceeds 1 MiB"));
    }
    let source =
        std::str::from_utf8(&bytes).map_err(|_| format!("{path}: configuration must be UTF-8"))?;
    parse_services(source).map_err(|err| format!("{path}: {err}"))
}
