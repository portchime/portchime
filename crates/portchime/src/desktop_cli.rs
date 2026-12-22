use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::pair_cli::{cancellation, prompt, terminal};
use clap::{Args, Subcommand};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use portchime::{client, host::desktop};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Args)]
pub(super) struct Route {
    /// Local label of the paired host
    host: String,
    /// Direct UDP address of the host, or an https:// relay that it uses
    #[arg(long, value_parser = reach)]
    route: client::Reach,
    /// Local IP address for this session
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Display this client's full public key on its private terminal
    Identity,
    /// List authorized service names, service IDs, and grant IDs
    List(Route),
    /// Forward a service by its name from list
    Open {
        #[command(flatten)]
        session: Route,
        service: String,
        /// Fixed numeric loopback TCP address
        #[arg(long, value_parser = address)]
        listen: SocketAddr,
        /// Another service to forward over the same session (repeatable)
        #[arg(long, value_name = "SERVICE=ADDRESS", value_parser = also)]
        also: Vec<(String, SocketAddr)>,
    },
    /// Let a paired device open a service at its current destination
    Grant { device: String, service: String },
    /// Remove access and wait for the affected forwards to stop
    Revoke { device: String, service: String },
    /// Remove the device, its grants, and its sessions from this host
    Unpair { device: String },
}

fn reach(text: &str) -> Result<client::Reach> {
    if text.starts_with("https://") {
        return text
            .parse()
            .map(client::Reach::Relay)
            .map_err(|_| "invalid relay URL");
    }
    address(text).map(client::Reach::Direct)
}

pub(super) fn address(text: &str) -> Result<SocketAddr> {
    if !text.contains('%')
        && let Ok(addr) = text.parse::<SocketAddr>()
        && addr.port() != 0
    {
        return Ok(addr);
    }
    Err("use a numeric address and a nonzero port")
}

fn also(text: &str) -> Result<(String, SocketAddr)> {
    let (service, listen) = text
        .split_once('=')
        .ok_or("use SERVICE=ADDRESS, such as web=127.0.0.1:8080")?;
    Ok((service.to_owned(), address(listen)?))
}

async fn grant(dir: &Path, label: &str, name: &str) -> Result<()> {
    let mut tty = terminal()?;
    let (token, target, revision) = desktop::preview(dir, label, name)?;
    let cancelled = cancellation()?;
    fcntl(&tty, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(|_| "terminal unavailable")?;
    writeln!(tty, "Grant {label} access to {name} at {target} (revision {revision})? This replaces any existing grant.").map_err(|_| "terminal unavailable")?;
    let answer = tokio::select! {
        biased;
        _ = cancelled => return Err("grant cancelled"),
        input = prompt(&tty, "Type the device name to allow it, or press Enter to cancel (input hidden) ") => input.map_err(|_| "grant cancelled")?,
    };
    if answer.is_empty() {
        return Err("grant cancelled");
    }
    if *answer != label {
        return Err("device name did not match. Nothing was granted");
    }
    desktop::allow(dir, label, name, token)?;
    println!("Granted.");
    Ok(())
}

pub(super) fn run(command: Command, dir: &Path) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not start desktop runtime")?
        .block_on(async {
            match command {
                Command::Identity => {
                    let mut tty = terminal()?;
                    let key = desktop::identity(dir)?;
                    let encoded: String = key.iter().map(|b| format!("{b:02x}")).collect();
                    writeln!(tty, "Client key  {encoded}").map_err(|_| "terminal unavailable")?;
                }
                Command::List(session) => {
                    for (id, name) in
                        client::list(dir, &session.host, session.bind, session.route).await?
                    {
                        println!(
                            "{name} {:032x} {:032x}",
                            u128::from_be_bytes(id.service),
                            u128::from_be_bytes(id.grant)
                        );
                    }
                }
                Command::Open {
                    session,
                    service,
                    listen,
                    mut also,
                } => {
                    also.insert(0, (service, listen));
                    client::open(dir, &session.host, session.bind, session.route, &also).await?;
                }
                Command::Grant { device, service } => grant(dir, &device, &service).await?,
                Command::Revoke { device, service } => {
                    if desktop::revoke(dir, &device, &service)? {
                        println!("Revoked. Matching forwards stopped.");
                    } else {
                        println!("No current grant for that device and service.");
                    }
                }
                Command::Unpair { device } => {
                    if desktop::unpair(dir, &device)? {
                        println!("Unpaired. Device sessions stopped.");
                    } else {
                        println!("Device not paired.");
                    }
                }
            }
            Ok(())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn also_takes_a_service_and_its_own_address() {
        let listen = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(also("web=127.0.0.1:8080"), Ok(("web".into(), listen)));
        for text in ["web", "127.0.0.1:8080", "web=8080", "web=127.0.0.1:0"] {
            assert!(also(text).is_err());
        }
    }
}
