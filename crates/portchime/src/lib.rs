//! Portchime parses and validates the configuration for local TCP services.

#[cfg(all(feature = "host", not(any(target_os = "linux", target_os = "macos"))))]
compile_error!("The host feature requires macOS or Linux.");

#[cfg(any(feature = "desktop", feature = "client"))]
pub mod client;
mod config;
#[cfg(feature = "pairing")]
mod enrollment;
#[cfg(feature = "desktop")]
mod policy;
#[cfg(feature = "network")]
mod protocol;
pub use config::read_services;

#[cfg(all(feature = "client", not(feature = "host")))]
#[path = "host/code.rs"]
mod code;
#[cfg(all(feature = "host", any(target_os = "linux", target_os = "macos")))]
pub mod host;
#[cfg(all(feature = "host", any(target_os = "linux", target_os = "macos")))]
mod state;
#[cfg(all(feature = "client", not(feature = "host")))]
#[path = "state/shared.rs"]
mod state;

use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde_core::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde_saphyr::{MergeKeyPolicy, Tagged, budget, options};

#[cfg(feature = "network")]
#[doc(hidden)]
pub mod forward;
#[cfg(all(any(feature = "host", feature = "client"), feature = "network"))]
pub mod pairing;
#[cfg(feature = "network")]
pub mod transport;

/// Maximum size of a service configuration, in bytes.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

// YAML keys with different tags can decode to the same string. Both mappings
// must reject collisions before a later entry can replace an earlier one.
struct UniqueMap<V>(BTreeMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for UniqueMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Self(BTreeMap::new()))
    }
}

impl<'de, V: Deserialize<'de>> Visitor<'de> for UniqueMap<V> {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a mapping with unique string keys")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut entries: A) -> Result<Self, A::Error> {
        while let Some(key) = entries.next_key::<Tagged<String>>()? {
            let name = yaml_string(key).map_err(A::Error::custom)?;
            if self.0.insert(name, entries.next_value()?).is_some() {
                return Err(A::Error::custom("duplicate key"));
            }
        }
        Ok(self)
    }
}

fn yaml_string(Tagged(value, tag): Tagged<String>) -> Result<String, &'static str> {
    match tag.as_deref() {
        None | Some("tag:yaml.org,2002:str") => Ok(value),
        _ => Err("expected a YAML string"),
    }
}

pub(crate) fn valid_service_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Parses the YAML `services` mapping and returns each service's loopback address
/// and TCP port, ordered by service name.
///
/// Validation does not require a DNS lookup or a connection to the service.
/// As such, the configuration can be checked before the services are started.
///
/// # Errors
///
/// The configuration must be a single YAML document of at most 1 MiB without
/// anchors, aliases, or merge keys. It must contain only a nonempty
/// `services` mapping. Each entry must have a valid service name, a numeric loopback
/// address, and a TCP port from 1 to 65535. If any entry is invalid, the
/// entire configuration is rejected so that no services are silently omitted.
///
/// # Examples
///
/// ```
/// let services = portchime::parse_services("services:\n  web: 127.0.0.1:8080\n")?;
/// assert_eq!(services["web"].port(), 8080);
/// # Ok::<(), String>(())
/// ```
pub fn parse_services(source: &str) -> Result<BTreeMap<String, SocketAddr>, String> {
    if source.len() > MAX_CONFIG_BYTES {
        return Err("configuration exceeds 1 MiB".into());
    }

    // A service catalog needs only two mappings and scalar keys and values.
    let options = options! {
        budget: budget! {max_anchors: 0, max_aliases: 0, max_depth: 2},
        reject_unsupported_tags: true,
        ignore_binary_tag_for_string: true,
        merge_keys: MergeKeyPolicy::Error,
        strict_booleans: true,
        // Numeric and boolean service names must be quoted.
        no_schema: true,
        with_snippet: false,
    };
    let UniqueMap(mut config): UniqueMap<UniqueMap<Tagged<String>>> =
        serde_saphyr::from_str_with_options(source, options).map_err(|err| {
            match err.location() {
                Some(at) => format!("invalid YAML at line {}", at.line()),
                None => "invalid YAML".to_owned(),
            }
        })?;
    let Some(UniqueMap(services)) = config.remove("services") else {
        return Err("expected a services mapping".into());
    };
    if !config.is_empty() {
        return Err("only the services mapping is supported".into());
    }
    if services.is_empty() {
        return Err("define at least one service under services".into());
    }

    let mut endpoints = BTreeMap::new();
    for (name, destination) in services {
        if !valid_service_name(&name) {
            return Err("use ASCII letters, digits, '-' or '_' in service names, starting with a letter or digit".into());
        }
        let destination = yaml_string(destination)?;
        let address = destination
            .parse::<SocketAddr>()
            .ok()
            .filter(|addr| {
                addr.ip().is_loopback() && addr.port() != 0 && !destination.contains('%')
            })
            .ok_or_else(|| {
                format!("service '{name}' requires a loopback IP address and TCP port 1-65535")
            })?;
        endpoints.insert(name, address);
    }
    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_numeric_loopback_addresses() {
        let services =
            parse_services("services:\n  web-1: 127.0.0.1:1\n  web_2: \"[::1]:65535\"").unwrap();
        assert_eq!(services["web-1"].port(), 1);
        assert_eq!(services["web_2"].to_string(), "[::1]:65535");
    }

    #[test]
    fn rejects_invalid_or_nonlocal_destinations() {
        for target in [
            "0.0.0.0:80",
            "192.168.1.1:80",
            "[::]:80",
            "[::1%2]:80",
            "[2001:db8::1]:80",
            "localhost:80",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "http://127.0.0.1:80",
        ] {
            let config = format!("services:\n  web: \"{target}\"");
            assert!(parse_services(&config).is_err(), "{target}");
        }
    }

    #[test]
    fn rejects_empty_or_ambiguous_configuration() {
        for source in [
            "",
            "services:",
            "services: {}",
            "services: [127.0.0.1:80]",
            "services:\n  web: &host 127.0.0.1:80",
            "services:\n  web: &host 127.0.0.1:80\n  other: *host",
            "services:\n  web: 127.0.0.1:80\n  !!str web: 127.0.0.1:81",
            "services:\n  1: 127.0.0.1:80",
            "services:\n  true: 127.0.0.1:80",
            "services:\n  web: 8080",
            "services:\n  bad name: 127.0.0.1:80",
            "services:\n  web: 127.0.0.1:80\n  'web': 127.0.0.1:81",
            "services:\n  web: 127.0.0.1:80\nunknown: {}",
            "services: {web: 127.0.0.1:80}\nservices: {other: 127.0.0.1:81}",
            "services: {web: 127.0.0.1:80}\n---\nservices: {other: 127.0.0.1:81}",
            "!custom\nservices:\n  web: 127.0.0.1:80",
            "services: !custom\n  web: 127.0.0.1:80",
            "services:\n  web: !custom 127.0.0.1:80",
            "services:\n  <<: {web: 127.0.0.1:80}",
        ] {
            assert!(parse_services(source).is_err(), "{source}");
        }
    }

    #[test]
    fn rejects_encoded_keys_and_destinations() {
        for source in [
            "services:\n  web: 127.0.0.1:80\n  !!binary d2Vi: 127.0.0.1:81",
            "services:\n  code: 127.0.0.1:3773\n  !!binary Y29kZQ==: 127.0.0.1:9999",
            "services:\n  !!binary d2U=: 127.0.0.1:80\n  !!binary 'd2 U=': 127.0.0.1:81",
            "services: {web: 127.0.0.1:80}\n!!binary c2VydmljZXM=: {other: 127.0.0.1:81}",
            "services:\n  !!binary d2Vi: 127.0.0.1:80",
            "services:\n  d2Vi: 127.0.0.1:80\n  !!binary d2Vi: 127.0.0.1:81",
            "services:\n  web: !!binary MTI3LjAuMC4xOjgw",
        ] {
            assert!(parse_services(source).is_err(), "{source}");
        }
    }

    #[test]
    fn service_names_must_be_strings_without_type_coercion() {
        let services =
            parse_services("services:\n  '1': 127.0.0.1:80\n  'true': 127.0.0.1:81").unwrap();
        assert_eq!(services["1"].port(), 80);
        assert_eq!(services["true"].port(), 81);
        for key in ["1", "true", "null"] {
            let source = format!("services:\n  {key}: 127.0.0.1:80\n  '{key}': 127.0.0.1:81");
            assert!(parse_services(&source).is_err());
        }
    }
}
