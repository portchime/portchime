use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[cfg(all(feature = "host", feature = "network"))]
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
    /// Manage a local host profile with remote access disabled
    #[command(subcommand)]
    Host(HostCommand),
    #[cfg(feature = "host")]
    /// Check the running local host and report unapplied changes
    Status,
    #[cfg(all(feature = "host", feature = "network"))]
    /// Pair two devices without granting access to any service
    #[command(subcommand)]
    Pair(pair_cli::PairCommand),
}

#[cfg(feature = "host")]
#[derive(Subcommand)]
enum HostCommand {
    /// Create a profile and its protected identity for the selected configuration
    Setup,
    /// Verify the identity and start the host in the foreground
    Run {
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
        #[cfg(all(feature = "host", feature = "network"))]
        Command::Pair(command) => pair_cli::run(command, &profile(cli.profile)?)?,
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
                    report_host("ready", host.service_count());
                    host.serve()?;
                }
                HostCommand::Stop => {
                    host::stop(&directory)?;
                    println!("Host stopped.");
                }
            }
        }
        #[cfg(feature = "host")]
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
        Command::Config(command) => {
            let services = portchime::read_services(&cli.config)?;
            match command {
                ConfigCommand::Check => {
                    let count = services.len();
                    let suffix = if count == 1 { "" } else { "s" };
                    println!("Valid configuration ({count} service{suffix})");
                }
                ConfigCommand::Show => {
                    for name in services.keys() {
                        println!("{name} -> [redacted]");
                    }
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        // Clap can include an invitation pasted in the wrong place in its diagnostic.
        #[cfg(all(feature = "host", feature = "network"))]
        if error.use_stderr() && std::env::args_os().skip(1).any(|arg| arg == "pair") {
            eprintln!(
                "error: invalid pairing arguments. See 'portchime pair --help'. Enter invitations only at the private prompt."
            );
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
