//! The two pairing commands of a computer, with everything that they say and ask.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use qrcode::{QrCode, render::unicode::Dense1x2};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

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
/// How long to keep trying to reach a host that the search found. The operator
/// may have to answer a question from macOS first, possibly on the other Mac.
const REACH: Duration = Duration::from_secs(60);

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

    fn unanswered(&mut self) {
        self.say("The other Mac does not answer yet. If macOS asks for network access on either Mac, allow it. Press Control-C to cancel.");
    }
}

/// The time of day in seconds.
pub(super) fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |time| time.as_secs() as i64)
}

/// The last line on the host, which knows what it shares.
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
    pick(Network::available()?, terminal).await
}

async fn pick(mut networks: Vec<Network>, terminal: &mut impl Terminal) -> Result<Network> {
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
pub(super) struct Request {
    pub stream: UnixStream,
    pub received: Zeroizing<Vec<u8>>,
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
    pub async fn ready(&mut self) -> bool {
        while self.length().is_none() {
            if !matches!(self.stream.read_buf(&mut *self.received).await, Ok(1..)) {
                return false;
            }
        }
        true
    }

    pub fn take(&mut self) -> Option<(u8, Zeroizing<String>)> {
        let length = self.length()?;
        let message: Zeroizing<Vec<_>> = Zeroizing::new(self.received.drain(..length).collect());
        let text = str::from_utf8(&message[3..]).ok()?;
        Some((message[0], Zeroizing::new(text.to_owned())))
    }
}

/// What the phone scans, which is the same as what an operator would type.
fn qr(code: &str, address: &str) -> Zeroizing<String> {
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
            () = terminal.interrupted(), if open => {
                // The host still has to say whether it saved anything.
                open = false;
                let _ = request.stream.shutdown().await;
                continue;
            }
            present = request.ready() => present,
            () = sleep(CLOSING), if !open => false,
        };
        let Some((tag, text)) = request.take().filter(|_| present) else {
            return Err(gone.into());
        };
        gone = STOPPED;
        match tag {
            // The operator can cancel while one of these is on its way. The host
            // ends the attempt by itself, unless it is only asking for a network.
            CHOOSE if !open => return Err(Ending::Cancelled.text(name)),
            CODE | WORDS if !open => {}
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
    /// Creates a profile if there is none yet. This has to be explicit, because
    /// a new profile has a new key.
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
    match run(profile, name, options, WINDOW, terminal).await {
        // The host can have granted something after an earlier attempt that only
        // it saved, so this device cannot say that nothing is shared.
        Ok(_) => Ok(format!(
            "Paired with {name}. Pairing shares nothing by itself."
        )),
        Err(ending) => Err(ending.text(name)),
    }
}

pub(crate) async fn run(
    profile: ClientProfile,
    name: &str,
    options: Join,
    window: Duration,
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
    let (bind, offer, patience) =
        locate(code.number(), network.as_ref(), options, terminal).await?;
    let (code, limits) = ((code, offer), (window, patience));
    claim(&identity, bind, code, limits, &mut store, terminal).await
}

/// Finds the host that shows these digits, and asks for its address if the
/// search does not. The code stays the same, because none of this uses it up.
/// Also returns how long to keep trying to connect.
async fn locate(
    number: [u8; 3],
    network: Option<&Network>,
    Join {
        bind, mut address, ..
    }: Join,
    terminal: &mut impl Terminal,
) -> Result<(IpAddr, Offer, Duration)> {
    terminal.say("Looking for the other Mac...");
    let started = Instant::now();
    let mut missed = false;
    loop {
        let search = async {
            match (address, network) {
                (Some(address), _) => {
                    let bind = bind.or_else(|| crate::client::source(address));
                    let bind = bind.ok_or(discovery::Error::Network)?;
                    let offer = discovery::ask(bind, number, address).await?;
                    // The answer shows that macOS blocks neither device.
                    Ok((bind, offer, Duration::ZERO))
                }
                (None, Some(network)) => {
                    let offer = discovery::find(network, number).await?;
                    Ok((network.address, offer, REACH))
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
                let linger = async {
                    tokio::time::sleep_until(started + LINGER).await;
                    Err(Ending::Blocked)
                };
                return unless_cancelled(terminal, linger).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers each question with the next line, and keeps what was on the screen.
    struct Script {
        answers: std::collections::VecDeque<&'static str>,
        screen: Vec<String>,
    }

    impl Script {
        fn new(answers: &[&'static str]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                screen: Vec::new(),
            }
        }
    }

    impl Terminal for Script {
        fn say(&mut self, text: &str) {
            self.screen.push(text.to_owned());
        }

        async fn ask(&mut self, question: &str) -> Option<Zeroizing<String>> {
            self.say(question);
            self.answers
                .pop_front()
                .map(|answer| answer.to_owned().into())
        }

        async fn interrupted(&mut self) {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn only_match_approves_and_only_an_empty_line_cancels() {
        for (answers, approved) in [
            (&["match"][..], true),
            (
                &["yes", "0745380261", "Match", "match match", " match "],
                true,
            ),
            (&[""], false),
            (&["mtach", "  "], false),
            // The operator pressed Control-C or closed the terminal.
            (&["mtach"], false),
        ] {
            let mut script = Script::new(answers);
            assert_eq!(
                script.compare(["harbor", "walnut", "lantern"]).await,
                approved
            );
            assert!(script.answers.is_empty());
            assert_eq!(
                script.screen[..2],
                [
                    "\nCompare all three words, in this order, with the other screen.\n\n    harbor   walnut   lantern\n",
                    "Type \"match\" only if they are the same on both screens. Press Enter to cancel: ",
                ]
            );
            let last = script.screen.last().unwrap();
            assert_eq!(last.starts_with("Approved here."), approved);
        }
    }

    #[tokio::test]
    async fn the_operator_chooses_between_networks_by_number() {
        let loopback = Network::with_address([127, 0, 0, 1].into()).unwrap();
        let networks = ["192.168.1.10", "10.0.0.5"].map(|address| {
            let mut network = loopback.clone();
            network.address = address.parse().unwrap();
            network
        });
        for (answers, chosen) in [
            (&["1"][..], Ok("192.168.1.10")),
            (&["0", "3", "en0", "10.0.0.5", " 2 "], Ok("10.0.0.5")),
            (&["3", ""], Err(Ending::Cancelled)),
            (&[], Err(Ending::Cancelled)),
        ] {
            let mut script = Script::new(answers);
            let network = pick(networks.to_vec(), &mut script).await;
            let address = network.map(|network| network.address);
            assert_eq!(address, chosen.map(|address| address.parse().unwrap()));
            assert!(script.screen[0].contains("192.168.1.10"));
        }
    }

    #[test]
    fn names_that_look_like_a_code_are_refused_without_repeating_them() {
        for name in [
            "laptop",
            "mac-2",
            "J.S_mac",
            "a0745380261",
            &"a".repeat(32),
            // An older profile can contain these.
            "2",
            "01.02",
            "555-123-4567",
            "20261225",
        ] {
            assert_eq!(validate(name), Ok(()), "{name}");
        }
        for name in [
            "",
            "0745380261",
            "074-538-0261",
            "a b",
            "caf\u{e9}",
            &"a".repeat(33),
        ] {
            let error = validate(name).unwrap_err();
            assert!(name.is_empty() || !error.contains(name));
        }
    }

    #[test]
    fn the_qr_code_holds_what_an_operator_would_type() {
        let expected = QrCode::new("0745380261/192.168.1.10:52811").unwrap();
        let expected = expected.render::<Dense1x2>().build();
        assert!(qr("074 538 0261", "192.168.1.10:52811").contains(&expected));
    }
}
