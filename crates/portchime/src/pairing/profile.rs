//! The two pairing commands of a computer, with everything that they say and ask.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qrcode::{QrCode, render::unicode::Dense1x2};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::Instant;

use super::server::conflict;
use super::*;
use crate::enrollment::discovery::Network;
use crate::host::{ClientProfile, admin, desktop::INVITE};
use crate::state::Attempt;

// What the host sends to `pair invite`. Each message has a tag, a length, and text.
pub(super) const CHOOSE: u8 = 1;
pub(super) const CODE: u8 = 2;
pub(super) const WORDS: u8 = 3;
pub(super) const PAIRED: u8 = 4;
pub(super) const ENDED: u8 = 5;
/// The only answer. Closing the request cancels the attempt instead.
pub(super) const APPROVE: u8 = 1;

pub(super) const BUSY: &str =
    "another pairing is in progress on this device. Finish or cancel it first";
const UNAVAILABLE: &str =
    "pairing unavailable. Restart the host with this version of Portchime and try again";
const STOPPED: &str =
    "the host stopped before it reported the result. Start it again and check portchime status";

/// How long to wait for the host's answer after the operator has cancelled.
const CLOSING: Duration = Duration::from_secs(3);
/// macOS asks about the local network only if the program that used it is still
/// running (Apple's technical note TN3179).
const LINGER: Duration = Duration::from_secs(6);

/// The terminal of a pairing command.
pub trait Terminal: Send {
    fn say(&mut self, text: &str);

    /// Asks for one line. This discards everything that was typed before the
    /// question appeared, and returns `None` if the operator gives up.
    fn ask(&mut self, question: &str) -> impl Future<Output = Option<Zeroizing<String>>> + Send;

    /// Returns once the operator gives up without having been asked.
    fn interrupted(&mut self) -> impl Future<Output = ()> + Send;
}

impl<T: Terminal> Operator for T {
    async fn compare(&mut self, [a, b, c]: [&str; 3]) -> bool {
        self.say(&format!(
            "\nCompare all three words, in this order, with the other screen.\n\n    {a}   {b}   {c}\n"
        ));
        let mut question =
            "Type \"match\" only if they are the same on both screens. Press Enter to cancel: ";
        loop {
            match self
                .ask(question)
                .await
                .as_ref()
                .map(|answer| answer.trim())
            {
                Some("match") => break,
                None | Some("") => return false,
                // A typo should not use up an attempt.
                Some(_) => question = "Type \"match\", or press Enter to cancel: ",
            }
        }
        self.say("Approved here. Waiting for the other device...");
        true
    }

    async fn cancelled(&mut self) {
        self.interrupted().await;
    }
}

/// The time of day in seconds.
pub(super) fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |time| time.as_secs() as i64)
}

/// The last line of a successful attempt.
pub(super) fn paired(name: &str, known: bool) -> String {
    let access = if known {
        "Existing access has not changed."
    } else {
        "Nothing is shared yet."
    };
    format!("Paired with {name}. {access}")
}

/// Returns the network to pair over, or `None` if the operator has to choose.
pub(super) fn choose(bind: Option<IpAddr>) -> Result<Option<Network>> {
    if let Some(address) = bind {
        return Ok(Some(Network::with_address(address)?));
    }
    let mut networks = Network::available()?;
    match networks.len() {
        0 => Err("no network found. Connect both devices to the same one and try again".into()),
        1 => Ok(networks.pop()),
        _ => Ok(None),
    }
}

async fn ask_network(terminal: &mut impl Terminal) -> Result<Network> {
    let mut networks = Network::available()?;
    let mut list = String::from("This device is on more than one network.\n");
    for (index, network) in networks.iter().enumerate() {
        let _ = write!(
            list,
            "\n    {}   {}   {}",
            index + 1,
            network.name,
            network.address
        );
    }
    list.push('\n');
    terminal.say(&list);
    let mut question = String::from(
        "Enter the number of the one that the other device uses, or press Enter to cancel: ",
    );
    loop {
        let answer = terminal.ask(&question).await.ok_or(Ending::Cancelled)?;
        let answer = answer.trim();
        if answer.is_empty() {
            return Err(Ending::Cancelled);
        }
        if let Some(index) = answer.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
            && index < networks.len()
        {
            return Ok(networks.swap_remove(index));
        }
        question = format!(
            "Enter a number from 1 to {}, or press Enter to cancel: ",
            networks.len()
        );
    }
}

/// The local request of `pair invite`.
struct Request {
    stream: UnixStream,
    received: Zeroizing<Vec<u8>>,
}

impl Request {
    fn open(directory: &Path, name: &str, bind: Option<IpAddr>) -> Checked<Self> {
        let mut request = vec![INVITE];
        for field in [name, &bind.map_or_else(String::new, |ip| ip.to_string())] {
            request.push(field.len() as u8);
            request.extend(field.bytes());
        }
        let mut stream = admin(directory)?;
        stream
            .write_all(&request)
            .and_then(|()| stream.set_nonblocking(true))
            .and_then(|()| UnixStream::from_std(stream))
            .map(|stream| Self {
                stream,
                received: Zeroizing::new(Vec::with_capacity(1024)),
            })
            .map_err(|_| UNAVAILABLE)
    }

    fn length(&self) -> Option<usize> {
        let (&[_, a, b], rest) = self.received.split_first_chunk()?;
        let length = usize::from(u16::from_be_bytes([a, b]));
        (rest.len() >= length).then_some(3 + length)
    }

    /// Waits for a complete message without taking it. This can be dropped and
    /// called again. `false` means that the host is gone.
    async fn ready(&mut self) -> bool {
        while self.length().is_none() {
            if !matches!(self.stream.read_buf(&mut *self.received).await, Ok(1..)) {
                return false;
            }
        }
        true
    }

    fn take(&mut self) -> Option<(u8, Zeroizing<String>)> {
        let length = self.length()?;
        let message: Zeroizing<Vec<_>> = Zeroizing::new(self.received.drain(..length).collect());
        let text = str::from_utf8(&message[3..]).ok()?;
        Some((message[0], Zeroizing::new(text.to_owned())))
    }
}

/// What the phone scans, which is the same as what an operator would type.
pub(crate) fn qr(code: &str, address: &str) -> Zeroizing<String> {
    let text = Zeroizing::new(format!("{}/{address}", code.replace(' ', "")));
    let image = QrCode::new(text.as_bytes()).expect("the text is short enough");
    // Force black modules on a white background for dark terminal themes.
    let image = Zeroizing::new(image.render::<Dense1x2>().build());
    Zeroizing::new(format!("\x1b[30;107m{}\x1b[0m\n", *image))
}

/// Shows a code on this device and pairs with the first one that enters it. The
/// host has to be running. Returns the last line for the operator.
pub async fn invite(
    directory: &Path,
    name: &str,
    mut bind: Option<IpAddr>,
    show_qr: bool,
    terminal: &mut impl Terminal,
) -> std::result::Result<String, String> {
    validate(name)?;
    let mut request = Request::open(directory, name, bind)?;
    let mut gone = UNAVAILABLE;
    let mut open = true;
    loop {
        let present = tokio::select! {
            biased;
            present = request.ready() => present,
            () = terminal.interrupted(), if open => {
                // The host still has to say whether it saved anything.
                open = false;
                let _ = request.stream.shutdown().await;
                continue;
            }
            () = sleep(CLOSING), if !open => false,
        };
        let Some((tag, text)) = request.take().filter(|_| present) else {
            return Err(gone.into());
        };
        gone = STOPPED;
        match tag {
            CHOOSE => {
                let network = ask_network(terminal).await.map_err(|e| e.text(name))?;
                bind = Some(network.address);
                request = Request::open(directory, name, bind)?;
            }
            CODE => {
                let (code, address) = text.split_at_checked(12).ok_or(STOPPED)?;
                if show_qr {
                    terminal.say(&qr(code, address));
                }
                terminal.say(&Zeroizing::new(format!(
                    "Code     {code}\nAddress  {address}  (only if the other device asks for it)\nExpires in 5 minutes and works once. Press Control-C to cancel."
                )));
            }
            WORDS => {
                let words: Vec<_> = text.split(' ').collect();
                let words = words.try_into().map_err(|_| STOPPED)?;
                let same = tokio::select! {
                    biased;
                    // The attempt can end while the question is still open.
                    _ = request.ready() => continue,
                    same = terminal.compare(words) => same,
                };
                if same {
                    let _ = request.stream.write_u8(APPROVE).await;
                } else {
                    open = false;
                    let _ = request.stream.shutdown().await;
                }
            }
            PAIRED => return Ok(text.to_string()),
            _ => return Err(text.to_string()),
        }
    }
}

/// How to join, apart from what the operator is asked.
#[derive(Clone, Copy, Default)]
pub struct Join {
    /// Only for the first use, because a lost or locked key must never be
    /// replaced without the operator knowing.
    pub create_profile: bool,
    /// Lets macOS ask for access to the existing key.
    #[cfg(target_os = "macos")]
    pub allow_keychain_prompt: bool,
    pub bind: Option<IpAddr>,
    /// Skips the search.
    pub address: Option<SocketAddr>,
}

/// Asks for the code that another device shows and pairs with that device.
/// Returns the last line for the operator.
pub async fn join(
    directory: &Path,
    name: &str,
    options: Join,
    terminal: &mut impl Terminal,
) -> std::result::Result<String, String> {
    validate(name)?;
    #[cfg(target_os = "macos")]
    let profile = if options.allow_keychain_prompt {
        ClientProfile::retry_with_prompt(directory)
    } else {
        ClientProfile::open(directory, options.create_profile)
    }?;
    #[cfg(not(target_os = "macos"))]
    let profile = ClientProfile::open(directory, options.create_profile)?;
    match run(profile, name, options, terminal).await {
        Ok(known) => Ok(paired(name, known)),
        Err(ending) => Err(ending.text(name)),
    }
}

pub(crate) async fn run(
    profile: ClientProfile,
    name: &str,
    options: Join,
    terminal: &mut impl Terminal,
) -> Result<bool> {
    let identity = profile.key.clone();
    let mut store = Saved {
        profile,
        name: name.to_owned(),
    };
    store.wait()?;
    let network = match options {
        // The system already knows which network leads to this address.
        Join {
            address: Some(_),
            bind: None,
            ..
        } => None,
        Join { bind, .. } => match choose(bind)? {
            None => Some(ask_network(terminal).await?),
            network => network,
        },
    };
    let mut question = "Enter the code shown on the other Mac: ";
    let code = loop {
        let answer = terminal.ask(question).await.ok_or(Ending::Cancelled)?;
        if let Some(code) = Code::parse(answer.trim()) {
            break code;
        }
        question = "That is not a valid code. Check the ten digits and enter them again: ";
    };
    let (bind, offer) = locate(code.number(), network.as_ref(), options, terminal).await?;
    claim(&identity, bind, code, offer, &mut store, terminal).await
}

/// Finds the host that shows these digits, and asks for its address if the
/// search does not. The code stays the same, because none of this uses it up.
async fn locate(
    number: [u8; 3],
    network: Option<&Network>,
    Join {
        bind, mut address, ..
    }: Join,
    terminal: &mut impl Terminal,
) -> Result<(IpAddr, Offer)> {
    terminal.say("Looking for the other Mac...");
    let started = Instant::now();
    let mut missed = false;
    loop {
        let search = async {
            match (address, network) {
                (Some(address), _) => {
                    let bind = bind.or_else(|| crate::client::source(address));
                    let bind = bind.ok_or(discovery::Error::Network)?;
                    Ok((bind, discovery::ask(bind, number, address).await?))
                }
                (None, Some(network)) => {
                    Ok((network.address, discovery::find(network, number).await?))
                }
                (None, None) => Err(discovery::Error::Unsupported),
            }
        };
        match unless_cancelled(terminal, async { Ok(search.await) }).await? {
            Ok(found) => return Ok(found),
            Err(discovery::Error::Conflict) => return Err(Ending::Ambiguous),
            // Once a search has worked, this only means that no device uses the
            // address that was typed.
            Err(discovery::Error::Blocked) if !missed => {
                tokio::time::sleep_until(started + LINGER).await;
                return Err(Ending::Blocked);
            }
            Err(error) => missed |= error == discovery::Error::NotFound,
        }
        address = Some(loop {
            let answer = terminal
                .ask("Could not find the other Mac. Enter the address on its screen, or press Enter to cancel: ")
                .await
                .ok_or(Ending::Cancelled)?;
            let answer = answer.trim();
            if answer.is_empty() {
                return Err(Ending::Cancelled);
            }
            if let Ok(address) = answer.parse() {
                break address;
            }
        });
    }
}

struct Saved {
    profile: ClientProfile,
    name: String,
}

impl Saved {
    fn wait(&mut self) -> Result<()> {
        match self.profile.state.attempt_wait(Attempt::Entered, now())? {
            0 => Ok(()),
            minutes => Err(Ending::Limit(minutes)),
        }
    }
}

impl Store for Saved {
    fn count(&mut self) -> Result<()> {
        Ok(self.profile.state.count_attempt(Attempt::Entered, now())?)
    }

    fn check(&mut self, key: &[u8; 32]) -> Result<()> {
        let checked = self.profile.state.check_peer(key, &self.name);
        checked.map_err(conflict)
    }

    fn save(&mut self, key: &[u8; 32]) -> Result<bool> {
        let saved = self.profile.state.save_peer(key, &self.name);
        saved.map_err(conflict)
    }
}
