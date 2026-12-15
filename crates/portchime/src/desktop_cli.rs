use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::pair_cli::{cancellation, prompt, terminal};
use clap::{Args, Subcommand};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use portchime::{client, forward::Open, host::desktop};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Args)]
pub(super) struct Route {
    /// Local label of the paired host
    host: String,
    /// Approved direct UDP address of the host
    #[arg(long, value_parser = address)]
    route: SocketAddr,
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
    /// Forward a service using both IDs from list
    Open {
        #[command(flatten)]
        session: Route,
        service_id: String,
        grant_id: String,
        /// Fixed numeric loopback TCP address
        #[arg(long, value_parser = address)]
        listen: SocketAddr,
    },
    /// Verify a client key and approve the current destination
    Grant { device: String, service: String },
    /// Remove access and wait for the affected forwards to stop
    Revoke { device: String, service: String },
    /// Remove the device, its grants, and its sessions from this host
    Unpair { device: String },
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

fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    if text.len() != N * 2 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid hexadecimal value");
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16).map_err(|_| "invalid ID")?;
    }
    Ok(bytes)
}

async fn grant(dir: &Path, label: &str, name: &str) -> Result<()> {
    let mut tty = terminal()?;
    let (token, target, revision) = desktop::preview(dir, label, name)?;
    let cancelled = cancellation()?;
    fcntl(&tty, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(|_| "terminal unavailable")?;
    writeln!(tty, "Grant {label} access to {name} at {target} (revision {revision})? This replaces any existing grant. Read the full key from 'identity' on the intended client. Press Enter to cancel.").map_err(|_| "terminal unavailable")?;
    let key = tokio::select! {
        biased;
        _ = cancelled => return Err("grant cancelled"),
        input = prompt(&tty,"Enter the client key to grant access (input hidden) ") => input.map_err(|_| "grant cancelled")?,
    };
    if key.is_empty() {
        return Err("grant cancelled");
    }
    desktop::grant(dir, label, name, token, decode(&key)?)?;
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
                    service_id,
                    grant_id,
                    listen,
                } => {
                    let selector = Open {
                        service: decode(&service_id)?,
                        grant: decode(&grant_id)?,
                    };
                    client::open(
                        dir,
                        &session.host,
                        session.bind,
                        session.route,
                        selector,
                        listen,
                    )
                    .await?;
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
