use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[cfg(feature = "desktop")]
mod desktop_cli;
#[cfg(feature = "desktop")]
mod pair_cli;

const STARTER: &str = r#"# Use a numeric loopback address so that Portchime can validate each service offline.
services:
  web: "127.0.0.1:8080"
  # code: "127.0.0.1:3773"
"#;

#[derive(Parser)]
#[command(bin_name = "portchime", version, about)]
struct Cli {
    /// Path to the YAML service configuration file
    #[arg(
        short,
        long,
        global = true,
        value_name = "PATH",
        default_value = "portchime.yaml"
    )]
    config: PathBuf,

    #[cfg(feature = "host")]
    /// Private profile directory (defaults to $HOME/.portchime)
    #[arg(long, global = true, value_name = "DIR")]
    profile: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the licenses and notices for the precompiled CLI
    #[command(long_flag = "licenses")]
    Licenses,
    /// Create a sample configuration if the file does not already exist
    Init,
    /// Validate or display the local service configuration
    #[command(subcommand)]
    Config(ConfigCommand),
    #[cfg(feature = "host")]
    /// Manage a local host profile
    #[command(subcommand)]
    Host(HostCommand),
    #[cfg(feature = "host")]
    /// Check the running local host and report unapplied changes
    Status,
    #[cfg(feature = "desktop")]
    /// Pair two devices without granting access to any service
    #[command(subcommand)]
    Pair(pair_cli::PairCommand),
    #[cfg(feature = "desktop")]
    #[command(flatten)]
    Desktop(desktop_cli::Command),
}

#[cfg(feature = "host")]
#[derive(Subcommand)]
enum HostCommand {
    /// Create a profile and its protected identity for the selected configuration
    Setup,
    /// Verify the identity and start the host in the foreground
    Run {
        #[cfg(feature = "desktop")]
        /// Accept direct sessions on this fixed UDP address (disabled if omitted)
        #[arg(long, value_parser = desktop_cli::address)]
        session: Option<std::net::SocketAddr>,
        #[cfg(feature = "desktop")]
        /// Connect to this HTTPS relay in the background (see status for availability)
        #[arg(long, requires = "session")]
        relay: Option<iroh::RelayUrl>,
        #[cfg(target_os = "macos")]
        /// Allow macOS to ask for access to the existing key in an unlocked Keychain
        #[arg(long)]
        allow_keychain_prompt: bool,
    },
    /// Stop the local host
    Stop,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Validate the configuration without connecting to the services
    Check,
    /// List service names with IP addresses and TCP ports redacted
    Show,
    #[cfg(feature = "desktop")]
    /// Apply the running host's bound file and revoke changed destinations
    Apply,
}

fn init(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(STARTER.as_bytes())
}

#[cfg(feature = "host")]
fn profile(directory: Option<PathBuf>) -> Result<PathBuf, String> {
    directory
        .or_else(|| std::env::home_dir().map(|p| p.join(".portchime")))
        .ok_or_else(|| "specify a profile directory with --profile".into())
}

#[cfg(feature = "host")]
fn report_host(state: &str, services: usize) {
    let suffix = if services == 1 { "" } else { "s" };
    println!("Host {state} ({services} active service{suffix}). Remote access disabled.");
}

fn run(cli: Cli) -> Result<(), String> {
    let path = cli.config.display();
    match cli.command {
        Command::Licenses => {
            let notices = concat!(
                include_str!(concat!(env!("OUT_DIR"), "/notices.txt")),
                "\nmusl (Linux only)\n\n",
                include_str!("../MUSL-COPYRIGHT"),
                "\n",
                include_str!("../LICENSE"),
            );
            if let Err(err) = io::stdout().lock().write_all(notices.as_bytes())
                && err.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(format!("could not write licenses: {err}"));
            }
        }
        #[cfg(feature = "desktop")]
        Command::Pair(command) => pair_cli::run(command, &profile(cli.profile)?)?,
        #[cfg(feature = "desktop")]
        Command::Desktop(command) => desktop_cli::run(command, &profile(cli.profile)?)?,
        #[cfg(feature = "host")]
        Command::Host(command) => {
            use portchime::host;
            let directory = profile(cli.profile)?;
            match command {
                HostCommand::Setup => {
                    host::setup(&directory, &cli.config)?;
                    println!("Created local host profile. Remote access disabled.");
                }
                HostCommand::Run {
                    #[cfg(feature = "desktop")]
                    session,
                    #[cfg(feature = "desktop")]
                    relay,
                    #[cfg(target_os = "macos")]
                    allow_keychain_prompt,
                } => {
                    // Unix sockets inherit the process mask at bind time.
                    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o177));
                    let start = host::Host::start;
                    #[cfg(target_os = "macos")]
                    let start = if allow_keychain_prompt {
                        host::Host::start_with_keychain_prompt
                    } else {
                        start
                    };
                    let host = start(&directory, &cli.config)?;
                    #[cfg(feature = "desktop")]
                    if host.removed_on_start() > 0 {
                        eprintln!(
                            "Grants removed during startup reconciliation: {}",
                            host.removed_on_start()
                        );
                    }
                    #[cfg(feature = "desktop")]
                    let host = if let Some(address) = session {
                        let mut host = host;
                        match relay {
                            Some(relay) => host.enable_sessions_via(address, relay)?,
                            None => host.enable_sessions(address)?,
                        }
                        let count = host.service_count();
                        let suffix = if count == 1 { "" } else { "s" };
                        println!(
                            "Host ready ({count} active service{suffix}). Direct sessions enabled."
                        );
                        host
                    } else {
                        report_host("ready", host.service_count());
                        host
                    };
                    #[cfg(not(feature = "desktop"))]
                    report_host("ready", host.service_count());
                    host.serve()?;
                }
                HostCommand::Stop => {
                    host::stop(&directory)?;
                    println!("Host stopped.");
                }
            }
        }
        #[cfg(feature = "desktop")]
        Command::Status => print!(
            "{}",
            portchime::host::desktop::report(&profile(cli.profile)?)?
        ),
        #[cfg(all(feature = "host", not(feature = "desktop")))]
        Command::Status => {
            let status = portchime::host::status(&profile(cli.profile)?)?;
            report_host("running", status.services as usize);
            if status.unapplied {
                println!(
                    "Configuration changed or invalid. The previous catalog remains active. Use host stop before restarting."
                );
            }
        }
        Command::Init => {
            init(&cli.config).map_err(|err| match err.kind() {
                io::ErrorKind::AlreadyExists => {
                    format!("{path} already exists, refusing to overwrite it")
                }
                _ => format!("could not create {path}: {err}"),
            })?;
            println!("Created {path}");
        }
        Command::Config(command) => match command {
            #[cfg(feature = "desktop")]
            ConfigCommand::Apply => println!(
                "{}",
                portchime::host::desktop::apply(&profile(cli.profile)?)?
            ),
            ConfigCommand::Check => {
                let count = portchime::read_services(&cli.config)?.len();
                let suffix = if count == 1 { "" } else { "s" };
                println!("Valid configuration ({count} service{suffix})");
            }
            ConfigCommand::Show => {
                for name in portchime::read_services(&cli.config)?.keys() {
                    println!("{name} -> [redacted]");
                }
            }
        },
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        // Clap repeats what it does not understand, which can be a code or an address.
        #[cfg(feature = "desktop")]
        if error.use_stderr() && std::env::args_os().skip(1).any(|arg| arg == "pair") {
            eprintln!(
                "error: invalid pairing arguments. See 'portchime pair --help'. Enter a code only when Portchime asks for it."
            );
            std::process::exit(2);
        }
        #[cfg(feature = "desktop")]
        if error.use_stderr() && std::env::args_os().skip(1).any(|arg| {
            let name = arg.to_str().and_then(|s| s.split('=').next());
            matches!(
                name,
                Some("grant" | "identity" | "open" | "list" | "--route" | "--session" | "--relay" | "--listen")
            ) || arg.to_str().is_some_and(|text| {
                text.split('=').any(|part| {
                    part.trim_start_matches(['-', ' '])
                        .starts_with(|c: char| c.is_ascii_digit())
                })
            })
        }) {
            eprintln!("error: invalid desktop arguments. See 'portchime --help'.");
            std::process::exit(2);
        }
        error.exit()
    });
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
