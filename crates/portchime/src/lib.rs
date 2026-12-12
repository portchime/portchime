//! Portchime parses and validates the configuration for local TCP services.

use std::collections::BTreeMap;
use std::net::SocketAddr;

/// Parses the `[services]` table and returns each service's loopback address
/// and TCP port, ordered by service name.
///
/// Validation does not require a DNS lookup or a connection to the service.
/// As such, the configuration can be checked before the services are started.
///
/// # Errors
///
/// The configuration must be valid TOML and contain only a nonempty `[services]`
/// table. Each entry must have a valid service name, a numeric loopback
/// address, and a TCP port from 1 to 65535. If any entry is invalid, the
/// entire configuration is rejected so that no services are silently omitted.
///
/// # Examples
///
/// ```
/// let services = portchime::parse_services("[services]\nweb = \"127.0.0.1:8080\"")?;
/// assert_eq!(services["web"].port(), 8080);
/// # Ok::<(), String>(())
/// ```
pub fn parse_services(source: &str) -> Result<BTreeMap<String, SocketAddr>, String> {
    let config = source.parse::<toml::Table>().map_err(|err| {
        // The TOML parser includes the offending line in its error message.
        // Report only the line number so that sensitive values are kept out of the output.
        match err.span().and_then(|span| source.get(..span.start)) {
            Some(before) => format!("invalid TOML at line {}", before.matches('\n').count() + 1),
            None => "invalid TOML".to_owned(),
        }
    })?;
    if config.keys().any(|key| key != "services") {
        return Err("only the [services] table is supported".into());
    }
    let services = config
        .get("services")
        .and_then(toml::Value::as_table)
        .filter(|table| !table.is_empty())
        .ok_or("define at least one service under [services]")?;

    let mut endpoints = BTreeMap::new();
    for (name, value) in services {
        if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("use ASCII letters, digits, '-' or '_' in service names, starting with a letter or digit".into());
        }
        let address = value
            .as_str()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
            .ok_or_else(|| {
                format!("service '{name}' requires a loopback IP address and TCP port 1-65535")
            })?;
        endpoints.insert(name.clone(), address);
    }
    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_numeric_loopback_addresses() {
        let services =
            parse_services("[services]\nweb-1 = \"127.0.0.1:1\"\nweb_2 = \"[::1]:65535\"").unwrap();
        assert_eq!(services["web-1"].port(), 1);
        assert_eq!(services["web_2"].to_string(), "[::1]:65535");
    }

    #[test]
    fn rejects_invalid_or_nonlocal_destinations() {
        for target in [
            "0.0.0.0:80",
            "192.168.1.1:80",
            "[::]:80",
            "localhost:80",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "http://127.0.0.1:80",
        ] {
            let config = format!("[services]\nweb = \"{target}\"");
            assert!(parse_services(&config).is_err(), "{target}");
        }
    }

    #[test]
    fn rejects_empty_or_ambiguous_configuration() {
        for source in [
            "",
            "[services]",
            "[services]\nweb = 8080",
            "[services]\n\"bad name\" = \"127.0.0.1:80\"",
            "[services]\nweb = \"127.0.0.1:80\"\nweb = \"127.0.0.1:81\"",
            "[services]\nweb = \"127.0.0.1:80\"\n[unknown]",
        ] {
            assert!(parse_services(source).is_err(), "{source}");
        }
    }
}
