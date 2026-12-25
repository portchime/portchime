use std::fs::{File, OpenOptions};
use std::future::poll_fn;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::task::Poll;
use std::time::Duration;

use clap::Subcommand;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::termios::{FlushArg, LocalFlags, SetArg, Termios, tcflush, tcgetattr, tcsetattr};
use nix::unistd::{getpgrp, tcgetpgrp};
use portchime::pairing::{self, Join, Terminal};
use tokio::signal::unix::{Signal, SignalKind, signal};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const TERMINAL: &str = "this command requires a private foreground terminal";

#[derive(Subcommand)]
pub(super) enum PairCommand {
    /// Show a code on this device and pair with the one that enters it
    ///
    /// The host has to be running. This command stays in the foreground until
    /// both devices are done, and Control-C cancels it.
    Invite {
        /// Name to save the other device under
        device: String,
        /// Address of this device on the network to pair over
        #[arg(long, value_name = "IP")]
        bind: Option<IpAddr>,
        /// Also show a QR code for the phone
        #[arg(long)]
        qr: bool,
    },
    /// Enter the code that another device shows and pair with that device
    ///
    /// Use --create-profile on first use. It keeps a profile that already exists.
    /// This needs no service configuration or running host on this device.
    Join {
        /// Name to save the host under
        host: String,
        /// Create a protected client profile if there is none yet
        #[arg(long)]
        create_profile: bool,
        #[cfg(target_os = "macos")]
        /// Allow macOS to prompt for the existing client key in an unlocked Keychain
        #[arg(long, conflicts_with = "create_profile")]
        allow_keychain_prompt: bool,
        /// Address of this device on the network to pair over
        #[arg(long, value_name = "IP")]
        bind: Option<IpAddr>,
        /// Address shown next to the code, to skip the search
        #[arg(long, value_name = "IP:PORT", value_parser = super::desktop_cli::address)]
        address: Option<SocketAddr>,
    },
}

pub(super) fn run(command: PairCommand, directory: &Path) -> std::result::Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not start pairing")?;
    runtime.block_on(async {
        let mut tty = Tty {
            file: terminal()?,
            signals: Signals::new()?,
        };
        let paired = match command {
            PairCommand::Invite { device, bind, qr } => {
                pairing::invite(directory, &device, bind, qr, &mut tty).await
            }
            PairCommand::Join {
                host,
                create_profile,
                #[cfg(target_os = "macos")]
                allow_keychain_prompt,
                bind,
                address,
            } => {
                let options = Join {
                    create_profile,
                    #[cfg(target_os = "macos")]
                    allow_keychain_prompt,
                    bind,
                    address,
                };
                pairing::join(directory, &host, options, &mut tty).await
            }
        }?;
        tty.say(&paired);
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

/// Every signal that would end or suspend a command. Handling them lets a prompt
/// restore the terminal and an attempt tell the other device.
pub(super) struct Signals([Signal; 5]);

impl Signals {
    pub fn new() -> Result<Self> {
        let listen = |kind| signal(kind).map_err(|_| TERMINAL);
        Ok(Self([
            listen(SignalKind::interrupt())?,
            listen(SignalKind::terminate())?,
            listen(SignalKind::hangup())?,
            listen(SignalKind::quit())?,
            listen(SignalKind::from_raw(nix::libc::SIGTSTP))?,
        ]))
    }

    pub async fn any(&mut self) {
        poll_fn(|context| {
            if self.0.iter_mut().any(|s| s.poll_recv(context).is_ready()) {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
    }
}

struct Tty {
    file: File,
    signals: Signals,
}

impl Terminal for Tty {
    fn say(&mut self, text: &str) {
        // If the terminal is gone, the next question fails or a signal arrives.
        let _ = writeln!(self.file, "{text}");
    }

    async fn ask(&mut self, question: &str) -> Option<Zeroizing<String>> {
        tokio::select! {
            biased;
            () = self.signals.any() => None,
            answer = prompt(&self.file, question, false) => answer.ok(),
        }
    }

    async fn interrupted(&mut self) {
        self.signals.any().await;
    }
}

/// Puts the terminal back as it was when a prompt ends, however it ends.
struct Restore<'a> {
    tty: &'a File,
    termios: Termios,
    flags: OFlag,
    /// Whether the cursor is still on the line of the question.
    open: bool,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        // TCSAFLUSH can block until a terminal consumes its pending output.
        let _ = tcflush(self.tty, FlushArg::TCIFLUSH);
        while tcsetattr(self.tty, SetArg::TCSANOW, &self.termios) == Err(nix::errno::Errno::EINTR) {
        }
        if self.open {
            let _ = writeln!(self.tty);
        }
        let _ = fcntl(self.tty, FcntlArg::F_SETFL(self.flags));
    }
}

/// Asks for one line. Anything other than a complete line of text comes back as a
/// character that is never a valid answer, so that the operator is asked again.
pub(super) async fn prompt(
    mut tty: &File,
    question: &str,
    hidden: bool,
) -> Result<Zeroizing<String>> {
    let termios = tcgetattr(tty).map_err(|_| TERMINAL)?;
    let flags = fcntl(tty, FcntlArg::F_GETFL).map_err(|_| TERMINAL)?;
    let mut wanted = termios.clone();
    let echo = LocalFlags::ECHO | LocalFlags::ECHONL;
    wanted.local_flags.insert(LocalFlags::ICANON);
    wanted.local_flags.remove(echo);
    wanted.local_flags.set(LocalFlags::ECHO, !hidden);
    let mut restore = Restore {
        tty,
        termios,
        flags: OFlag::from_bits_retain(flags),
        open: true,
    };
    tcsetattr(tty, SetArg::TCSANOW, &wanted).map_err(|_| TERMINAL)?;
    // Nonblocking reads let a disconnect or a deadline end the prompt without a
    // keystroke.
    fcntl(tty, FcntlArg::F_SETFL(restore.flags | OFlag::O_NONBLOCK)).map_err(|_| TERMINAL)?;
    // A terminal can accept only a subset of the requested changes.
    let active = tcgetattr(tty).map_err(|_| TERMINAL)?.local_flags;
    if (hidden && active.intersects(echo)) || !active.contains(LocalFlags::ICANON) {
        return Err(TERMINAL);
    }
    // Discard typeahead so that a code and "match" pasted together cannot also
    // approve the words.
    tcflush(tty, FlushArg::TCIFLUSH).map_err(|_| TERMINAL)?;
    tty.write_all(question.as_bytes()).map_err(|_| TERMINAL)?;

    // A canonical read returns one complete line or a prefix if the limit is exceeded.
    let mut input = Zeroizing::new([0u8; 257]);
    loop {
        match tty.read(&mut *input) {
            Ok(0) => return Err(TERMINAL),
            Ok(length) => {
                let line = input[..length].strip_suffix(b"\n");
                restore.open = hidden || line.is_none();
                let line = line.and_then(|line| str::from_utf8(line).ok());
                return Ok(Zeroizing::new(line.unwrap_or("\u{fffd}").to_owned()));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(_) => return Err(TERMINAL),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pty {
        tty: File,
        screen: File,
    }

    impl Pty {
        fn new() -> Self {
            let pty = nix::pty::openpty(None, None).unwrap();
            let screen = File::from(pty.master);
            fcntl(&screen, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
            Self {
                tty: File::from(pty.slave),
                screen,
            }
        }

        fn state(&self) -> (LocalFlags, bool) {
            let flags = fcntl(&self.tty, FcntlArg::F_GETFL).unwrap();
            let nonblocking = OFlag::from_bits_retain(flags).contains(OFlag::O_NONBLOCK);
            (tcgetattr(&self.tty).unwrap().local_flags, nonblocking)
        }

        /// Everything on the screen. Linux passes it on in pieces and only after
        /// a moment.
        fn output(&mut self) -> String {
            let mut output = Vec::new();
            let mut quiet = 0;
            while quiet < 5 {
                let mut piece = [0; 1024];
                if let Ok(size) = self.screen.read(&mut piece) {
                    output.extend(&piece[..size]);
                    quiet = 0;
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                    quiet += 1;
                }
            }
            String::from_utf8_lossy(&output).into_owned()
        }

        /// Types this once the question is on the screen.
        async fn answer(
            &mut self,
            question: &str,
            hidden: bool,
            typed: &[u8],
        ) -> Zeroizing<String> {
            let Self { tty, screen } = self;
            let (answer, ()) = tokio::join! {
                biased;
                tokio::time::timeout(Duration::from_secs(2), prompt(tty, question, hidden)),
                async {
                    let echo = tcgetattr(&*tty).unwrap().local_flags.contains(LocalFlags::ECHO);
                    assert_eq!(echo, !hidden);
                    screen.write_all(typed).unwrap();
                },
            };
            answer.unwrap().unwrap()
        }
    }

    #[tokio::test]
    async fn a_hidden_prompt_discards_typeahead_and_restores_on_cancellation() {
        let mut pty = Pty::new();
        let original = pty.state();
        let answer = pty.answer("Name ", true, b"private-marker\nyes\n").await;
        assert_eq!(answer.as_str(), "private-marker");
        assert_eq!(pty.state(), original);
        let output = pty.output();
        assert!(output.starts_with("Name "));
        assert!(!output.contains("private-marker"));
        let next = prompt(&pty.tty, "Confirm ", true);
        let next = tokio::time::timeout(Duration::from_millis(50), next);
        assert!(next.await.is_err());
        assert_eq!(pty.state(), original);
    }

    #[tokio::test]
    async fn a_visible_prompt_shows_the_code_and_never_answers_the_next_question_with_it() {
        let mut pty = Pty::new();
        let original = pty.state();
        pty.screen.write_all(b"match\n").unwrap();
        let answer = pty.answer("Code: ", false, b"0745380261\nmatch\n").await;
        assert_eq!(answer.as_str(), "0745380261");
        assert_eq!(pty.state(), original);
        assert!(pty.output().contains("Code: 0745380261"));
        let next = prompt(&pty.tty, "Words: ", false);
        let next = tokio::time::timeout(Duration::from_millis(50), next);
        assert!(next.await.is_err());
        // An interrupted question leaves the cursor on a new line.
        assert!(pty.output().ends_with("Words: \r\n"));

        // The last one ends with Control-D instead of Enter.
        for typed in [
            &[&[b'7'; 600][..], b"\n"].concat()[..],
            b"\xff\n",
            b"match\x04",
        ] {
            let answer = pty.answer("Words: ", false, typed).await;
            assert_eq!(answer.as_str(), "\u{fffd}");
            assert_eq!(pty.state(), original);
            pty.output();
        }
    }
}
