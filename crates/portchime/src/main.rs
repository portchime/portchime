use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

const STARTER: &str = r#"# Use a numeric loopback address so that Portchime can validate each service offline.
[services]
web = "127.0.0.1:8080"
# code = "127.0.0.1:3773"
"#;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Path to the service configuration file
    #[arg(
        short,
        long,
        global = true,
        value_name = "PATH",
        default_value = "portchime.toml"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a sample configuration if the file does not already exist
    Init,
    /// Validate or display the local service configuration
    #[command(subcommand)]
    Config(ConfigCommand),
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

fn run(cli: Cli) -> Result<(), String> {
    let path = cli.config.display();
    match cli.command {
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
            let source = fs::read_to_string(&cli.config)
                .map_err(|err| format!("could not read {path}: {err}"))?;
            let services =
                portchime::parse_services(&source).map_err(|err| format!("{path}: {err}"))?;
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
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
