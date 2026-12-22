use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use clap::Subcommand;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::termios::{FlushArg, LocalFlags, SetArg, Termios, tcflush, tcgetattr, tcsetattr};
use nix::unistd::{getpgrp, tcgetpgrp};
use portchime::host::InvitationCode;
use portchime::pairing;
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const TERMINAL: &str = "this command requires a private foreground terminal";
const INTERRUPTED: &str = "pairing interrupted. Check both devices before trying again";

#[derive(Subcommand)]
pub(super) enum PairCommand {
    /// Display a one-use invitation on the host terminal
    Invite {
        /// Local IP address reachable from the joining device
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
    },
    /// Enter an invitation privately and compare codes on both devices
    ///
    /// Use --create-profile on first use. The client needs no service configuration
    /// or running host on this device. Reuse the same profile on later attempts.
    Join {
        /// Create a protected client profile on first use
        #[arg(long)]
        create_profile: bool,
        #[cfg(target_os = "macos")]
        /// Allow macOS to prompt for the existing client key in an unlocked Keychain
        #[arg(long, conflicts_with = "create_profile")]
        allow_keychain_prompt: bool,
        /// Local IP address to use for this connection
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
        /// Expected host IP address, checked against the invitation
        #[arg(long, default_value = "127.0.0.1")]
        host: IpAddr,
        /// Local name for the host
        #[arg(long, default_value = "laptop")]
        label: String,
    },
    /// Compare codes and approve the joining device on the host
    Approve {
        /// Local name for the joining device
        #[arg(long, default_value = "phone")]
        label: String,
    },
    /// Cancel the host's outstanding invitation
    Cancel,
}

pub(super) fn run(command: PairCommand, directory: &Path) -> Result<()> {
    if matches!(command, PairCommand::Cancel) {
        pairing::cancel(directory)?;
        println!("Invitation cancelled.");
        return Ok(());
    }
    let mut tty = terminal()?;

    if let PairCommand::Invite { bind } = command {
        let text = pairing::invite(directory, bind)?;
        let image = InvitationCode::decode(&text)
            .and_then(|code| code.qr())
            .ok_or("could not encode invitation")?;
        // Force black modules on a white background for dark terminal themes.
        return writeln!(
            tty,
            "Private invitation. Expires in ten minutes. Transfer only from this trusted display or over a private, authenticated channel.\n\x1b[30;107m{}\x1b[0m\n{}\nEnter the invitation in 'pair join' on the other device. Then run 'pair approve' here, or 'pair cancel' to stop.",
            image.as_str(),
            text.as_str()
        )
        .map_err(|_| "could not display invitation. Run 'pair cancel' before trying again");
    }

    fcntl(&tty, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(|_| TERMINAL)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not start pairing")?
        .block_on(async {
            let cancelled = cancellation()?;
            tokio::pin!(cancelled);
            let mut pending = tokio::select! {
                biased;
                _ = &mut cancelled => return Err(INTERRUPTED),
                result = begin(command, directory, &mut tty) => result?,
            };
            writeln!(tty, "Comparison code  {}", pending.code()).map_err(|_| TERMINAL)?;
            let question =
                "Compare the codes on both screens. Only if they match, type the code shown on the other device into this terminal. Press Enter on a blank line to cancel. ";
            let answer = tokio::select! {
                biased;
                reason = pending.interrupted() => return Err(reason),
                _ = &mut cancelled => return pending.cancel().await,
                answer = prompt(&tty, question) => answer,
            };
            let input = match answer {
                Ok(input) if !input.is_empty() => input,
                _ => return pending.cancel().await,
            };
            let matches = confirms(&input, pending.code());
            if matches {
                writeln!(tty, "Waiting for confirmation on both devices...")
                    .map_err(|_| TERMINAL)?;
            }
            pending.confirm_until(matches, cancelled).await?;
            writeln!(tty, "Paired. No services granted.").map_err(|_| TERMINAL)?;
            #[cfg(feature = "desktop")]
            writeln!(tty, "Existing grants are unchanged on retry. Check host status.").map_err(|_| TERMINAL)?;
            Ok(())
        })
}

pub(super) fn terminal() -> Result<File> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| TERMINAL)?;
    if tcgetpgrp(&tty).map_err(|_| TERMINAL)? != getpgrp() {
        return Err(TERMINAL);
    }

    Ok(tty)
}

pub(super) fn cancellation() -> Result<impl Future<Output = ()>> {
    // Handle termination while echo is disabled so the prompt guard can restore it.
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| TERMINAL)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| TERMINAL)?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|_| TERMINAL)?;
    let mut quit = signal(SignalKind::quit()).map_err(|_| TERMINAL)?;
    let mut suspend = signal(SignalKind::from_raw(nix::libc::SIGTSTP)).map_err(|_| TERMINAL)?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => (),
            _ = terminate.recv() => (),
            _ = hangup.recv() => (),
            _ = quit.recv() => (),
            _ = suspend.recv() => (),
        }
    })
}

fn confirms(input: &str, code: &str) -> bool {
    input.eq_ignore_ascii_case(code) || input.eq_ignore_ascii_case(&code.replace(' ', ""))
}

async fn begin(
    command: PairCommand,
    directory: &Path,
    tty: &mut File,
) -> Result<pairing::Confirmation> {
    match command {
        PairCommand::Join {
            create_profile,
            #[cfg(target_os = "macos")]
            allow_keychain_prompt,
            bind,
            host,
            label,
        } => {
            writeln!(tty, "Use only an invitation received directly from the trusted host or over a private, authenticated channel.").map_err(|_| TERMINAL)?;
            let text = prompt(tty, "Enter the invitation (input hidden) ").await?;
            writeln!(tty, "Verifying the invited host...").map_err(|_| TERMINAL)?;
            #[cfg(target_os = "macos")]
            if allow_keychain_prompt {
                return pairing::join_with_keychain_prompt(directory, bind, host, &label, &text)
                    .await;
            }
            pairing::join(directory, create_profile, bind, host, &label, &text).await
        }
        PairCommand::Approve { label } => {
            writeln!(tty, "Waiting for the joining device...").map_err(|_| TERMINAL)?;
            pairing::approve(directory, &label).await
        }
        _ => unreachable!(),
    }
}

struct RestoreTerminal<'a> {
    tty: &'a File,
    original: Termios,
}

impl Drop for RestoreTerminal<'_> {
    fn drop(&mut self) {
        // TCSAFLUSH can block until a terminal consumes its pending output.
        let _ = tcflush(self.tty, FlushArg::TCIFLUSH);
        while tcsetattr(self.tty, SetArg::TCSANOW, &self.original) == Err(nix::errno::Errno::EINTR)
        {
        }
        let _ = writeln!(self.tty);
    }
}

pub(super) async fn prompt(mut tty: &File, message: &str) -> Result<Zeroizing<String>> {
    let original = tcgetattr(tty).map_err(|_| TERMINAL)?;
    let mut hidden = original.clone();
    let echo = LocalFlags::ECHO | LocalFlags::ECHONL;
    hidden.local_flags.insert(LocalFlags::ICANON);
    hidden.local_flags.remove(echo);
    tcsetattr(tty, SetArg::TCSANOW, &hidden).map_err(|_| TERMINAL)?;
    let _restore = RestoreTerminal { tty, original };
    // A terminal can accept only a subset of the requested changes.
    let active = tcgetattr(tty).map_err(|_| TERMINAL)?.local_flags;
    if active.intersects(echo) || !active.contains(LocalFlags::ICANON) {
        return Err(TERMINAL);
    }
    // Discard typeahead so pasting an invitation and "yes" together cannot confirm a code.
    tcflush(tty, FlushArg::TCIFLUSH).map_err(|_| TERMINAL)?;
    tty.write_all(message.as_bytes()).map_err(|_| TERMINAL)?;

    // A canonical read returns one complete line or a prefix if the limit is exceeded.
    // Nonblocking reads let a disconnect or deadline end the prompt without a keystroke.
    let mut input = Zeroizing::new([0u8; 257]);
    loop {
        match tty.read(&mut *input) {
            Ok(0) => return Err(INTERRUPTED),
            Ok(n) => {
                let line = input[..n]
                    .strip_suffix(b"\n")
                    .ok_or("incomplete or oversized input")?;
                let line = std::str::from_utf8(line).map_err(|_| "invalid pairing input")?;
                return Ok(Zeroizing::new(line.to_owned()));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(_) => return Err(INTERRUPTED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_requires_the_entire_other_code() {
        for valid in ["01AB 2C3D", "01ab2c3d"] {
            assert!(confirms(valid, "01AB 2C3D"));
        }
        for invalid in ["yes", "", "01AB 2C3E", "01AB", "01AB 2C3D "] {
            assert!(!confirms(invalid, "01AB 2C3D"));
        }
    }

    #[tokio::test]
    async fn private_prompt_hides_input_discards_typeahead_and_restores_on_cancellation() {
        let pty = nix::pty::openpty(None, None).unwrap();
        let tty = File::from(pty.slave);
        let mut screen = File::from(pty.master);
        for file in [&tty, &screen] {
            fcntl(file, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        }
        let original = tcgetattr(&tty).unwrap().local_flags;
        let (answer, ()) = tokio::join! {
            biased;
            tokio::time::timeout(Duration::from_secs(2), prompt(&tty, "Invitation ")),
            async {
                assert!(!tcgetattr(&tty).unwrap().local_flags.contains(LocalFlags::ECHO));
                screen.write_all(b"private-marker\nyes\n").unwrap();
            },
        };
        assert_eq!(answer.unwrap().unwrap().as_str(), "private-marker");
        assert_eq!(tcgetattr(&tty).unwrap().local_flags, original);

        let mut output = [0u8; 256];
        let size = screen.read(&mut output).unwrap();
        assert!(output[..size].starts_with(b"Invitation "));
        assert!(!String::from_utf8_lossy(&output[..size]).contains("private-marker"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), prompt(&tty, "Confirm "))
                .await
                .is_err()
        );
        assert_eq!(tcgetattr(&tty).unwrap().local_flags, original);
    }
}
