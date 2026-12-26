use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::thread;

use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use rusqlite::Connection;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::*;
use crate::enrollment::code::Code;
use crate::enrollment::discovery::{Announcement, Network, Offer, ask};
use crate::enrollment::exchange::{Claim, Comparison, Exchange, Frame};
use crate::enrollment::{Listing, exchange};
use crate::pairing::{Ending, Join, Link, Terminal, invite, join_with, read};
use crate::transport::pairing::{Client, frugal};
use crate::transport::{Endpoint, Route};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOCAL: SocketAddr = SocketAddr::new(IP, 0);
const LIMIT: Duration = Duration::from_secs(20);
/// How long operators have to compare the words, unless a test shortens it.
const WINDOW: Duration = Duration::from_secs(300);

const CODE: &str = "Enter the code shown on the other Mac: ";
const AGAIN: &str = "That is not a valid code. Check the ten digits and enter them again: ";
const ADDRESS: &str =
    "Could not find the other Mac. Enter the address on its screen, or press Enter to cancel: ";
const MATCH: &str =
    "Type \"match\" only if they are the same on both screens. Press Enter to cancel: ";
const APPROVED: &str = "Approved here. Waiting for the other device...";
#[cfg(target_os = "macos")]
const SILENT: &str = "The other Mac does not answer yet. If macOS asks for network access on either Mac, allow it. Press Control-C to cancel.";

type StoredPeer = ([u8; 32], String);

// Real profiles, locks, local administration, and transport with an in-memory
// seed provider. Tests must never access the developer's system key store.
#[derive(Clone)]
struct Device {
    dir: PathBuf,
    key: SecretKey,
}

impl Device {
    fn new(root: &Path, name: &str, config: &Path) -> Self {
        let dir = paths::directory(&root.join(name), true).unwrap();
        let database = paths::database(&dir, true).unwrap();
        paths::create_database(&database).unwrap();
        let key = SecretKey::generate();
        let profile = Profile {
            id: "a".repeat(32),
            public_key: *key.public().as_bytes(),
        };
        State::open(&database)
            .unwrap()
            .initialize(&dir, config, &profile)
            .unwrap();
        Self { dir, key }
    }

    fn identity(&self, _: &str) -> Result<identity::Identity> {
        identity::Identity::from_bytes(&self.key.to_bytes())
    }

    fn client(&self) -> ClientProfile {
        ClientProfile::load(&self.dir, |id| self.identity(id)).unwrap()
    }

    fn db(&self) -> Connection {
        Connection::open(self.dir.join("host.sqlite")).unwrap()
    }

    /// The saved devices of a profile that nothing else has open.
    fn peers(&self) -> Vec<StoredPeer> {
        self.db()
            .prepare("SELECT public_key, label FROM peers WHERE approved_at > 0")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    /// How many codes were shown and entered.
    fn attempts(&self) -> (i64, i64) {
        let sql = "SELECT count(*) - coalesce(sum(entered), 0), coalesce(sum(entered), 0)
                   FROM pairing_attempts";
        let counts = self
            .db()
            .query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?)));
        counts.unwrap()
    }

    fn refuse_new_peers(&self) {
        let trigger = "CREATE TRIGGER fault BEFORE INSERT ON peers
                       BEGIN SELECT RAISE(ABORT, 'private-marker'); END;";
        self.db().execute_batch(trigger).unwrap();
    }

    fn saved_as(&self, name: &str) -> [StoredPeer; 1] {
        [(*self.key.public().as_bytes(), name.to_owned())]
    }
}

/// A terminal that a test reads and types on.
struct Screen {
    shown: mpsc::UnboundedSender<String>,
    typed: mpsc::UnboundedReceiver<String>,
    stop: watch::Receiver<bool>,
}

impl Terminal for Screen {
    fn say(&mut self, text: &str) {
        let _ = self.shown.send(text.to_owned());
    }

    async fn ask(&mut self, question: &str) -> Option<Zeroizing<String>> {
        while self.typed.try_recv().is_ok() {}
        self.say(question);
        tokio::select! {
            biased;
            _ = self.stop.wait_for(|stop| *stop) => None,
            answer = self.typed.recv() => answer.map(Zeroizing::new),
        }
    }

    async fn interrupted(&mut self) {
        let _ = self.stop.wait_for(|stop| *stop).await;
    }
}

/// One operator and the command that they started.
struct Seat<T> {
    shown: mpsc::UnboundedReceiver<String>,
    typed: mpsc::UnboundedSender<String>,
    stop: watch::Sender<bool>,
    task: JoinHandle<T>,
}

type Invited = Seat<std::result::Result<String, String>>;
type Joined = Seat<std::result::Result<bool, Ending>>;

impl<T: Send + 'static> Seat<T> {
    fn start<F: Future<Output = T> + Send + 'static>(run: impl FnOnce(Screen) -> F) -> Self {
        let (show, shown) = mpsc::unbounded_channel();
        let (typed, read) = mpsc::unbounded_channel();
        let (stop, stopped) = watch::channel(false);
        let screen = Screen {
            shown: show,
            typed: read,
            stop: stopped,
        };
        Self {
            shown,
            typed,
            stop,
            task: tokio::spawn(run(screen)),
        }
    }

    /// Waits until the screen shows something that contains this text.
    async fn sees(&mut self, text: &str) -> String {
        loop {
            let shown = self.shown.recv().await;
            let shown = shown.unwrap_or_else(|| panic!("the command ended before {text:?}"));
            if shown.contains(text) {
                return shown;
            }
        }
    }

    fn types(&self, text: &str) {
        self.typed.send(text.to_owned()).unwrap();
    }

    /// Presses Control-C.
    fn interrupts(&self) {
        self.stop.send_replace(true);
    }

    async fn ends(self) -> T {
        self.task.await.unwrap()
    }

    /// Waits for the question about the words and returns them.
    async fn words(&mut self) -> String {
        let shown = self.sees("Compare all three words").await;
        self.sees(MATCH).await;
        let words = shown.lines().nth(3).unwrap().trim().to_owned();
        assert_eq!(words.split("   ").count(), 3);
        words
    }

    async fn approves(&mut self) {
        self.types("match");
        self.sees(APPROVED).await;
    }
}

struct Lab {
    host: Device,
    client: Device,
    service: TcpListener,
    worker: Option<thread::JoinHandle<Result<()>>>,
    root: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config = root.path().canonicalize().unwrap().join("web.yml");
        let service = TcpListener::bind(LOCAL).unwrap();
        service.set_nonblocking(true).unwrap();
        fs::write(
            &config,
            format!("services:\n  web: {}", service.local_addr().unwrap()),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let host = Device::new(root.path(), "h", &config);
        let client = Device::new(root.path(), "c", Path::new(""));
        let mut lab = Self {
            root,
            host,
            client,
            service,
            worker: None,
        };
        lab.run();
        lab
    }

    fn run(&mut self) {
        self.run_with(|_| {});
    }

    /// Shortens the time for claiming a code and the time for comparing the words.
    fn run_for(&mut self, window: Duration) {
        self.run_with(|server| server.window = window);
    }

    fn run_with(&mut self, configure: impl FnOnce(&mut crate::pairing::Server)) {
        let mut host = Host::open(
            &self.host.dir,
            &self.root.path().join("web.yml"),
            |id| self.host.identity(id),
            catalog,
        )
        .unwrap();
        configure(&mut host.pairing);
        self.worker = Some(thread::spawn(move || host.serve()));
    }

    fn stop(&mut self) {
        stop(&self.host.dir).unwrap();
        self.worker.take().unwrap().join().unwrap().unwrap();
        assert_eq!(
            self.service.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    fn invite(&self, name: &str) -> Invited {
        show_code(&self.host, name, Some(IP))
    }

    /// Starts an attempt and returns what its screen shows.
    async fn issue(&self) -> (Invited, String, SocketAddr) {
        let mut host = self.invite("phone");
        let (code, address) = offer(&mut host).await;
        (host, code, address)
    }

    fn join(&self, address: SocketAddr) -> Joined {
        join(&self.client, "laptop", address)
    }

    /// Continues until both screens show the same words.
    async fn compare(&self) -> (Invited, Joined) {
        self.compare_with(&self.client, "phone").await
    }

    async fn compare_with(&self, device: &Device, name: &str) -> (Invited, Joined) {
        let mut host = self.invite(name);
        let (code, address) = offer(&mut host).await;
        let mut guest = join(device, "laptop", address);
        guest.sees(CODE).await;
        guest.types(&code);
        assert_eq!(host.words().await, guest.words().await);
        (host, guest)
    }

    async fn pair(&self) -> (String, bool) {
        self.pair_with(&self.client, "phone").await
    }

    async fn pair_with(&self, device: &Device, name: &str) -> (String, bool) {
        let (mut host, mut guest) = self.compare_with(device, name).await;
        guest.approves().await;
        host.approves().await;
        (host.ends().await.unwrap(), guest.ends().await.unwrap())
    }

    /// Stops the host and checks that neither device saved the other one.
    fn assert_unpaired(&mut self) {
        self.stop();
        assert!(self.host.peers().is_empty() && self.client.peers().is_empty());
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = stop(&self.host.dir);
        }
    }
}

fn show_code(device: &Device, name: &str, bind: Option<IpAddr>) -> Invited {
    let (dir, name) = (device.dir.clone(), name.to_owned());
    Seat::start(async move |mut screen: Screen| invite(&dir, &name, bind, false, &mut screen).await)
}

async fn offer(host: &mut Invited) -> (String, SocketAddr) {
    let shown = host.sees("Code     ").await;
    let mut lines = shown.lines();
    let code = lines.next().unwrap().strip_prefix("Code     ").unwrap();
    let address = lines.next().unwrap().strip_prefix("Address  ").unwrap();
    let address = address.strip_suffix("  (only if the other device asks for it)");
    assert_eq!(
        lines.collect::<Vec<_>>(),
        ["Expires in 5 minutes and works once. Press Control-C to cancel."]
    );
    (code.to_owned(), address.unwrap().parse().unwrap())
}

fn join(device: &Device, name: &str, address: SocketAddr) -> Joined {
    let options = Join {
        address: Some(address),
        ..Join::default()
    };
    join_as(device, name, options)
}

fn join_as(device: &Device, name: &str, options: Join) -> Joined {
    join_for(device, name, options, WINDOW)
}

fn join_for(device: &Device, name: &str, options: Join, window: Duration) -> Joined {
    let (profile, name) = (device.client(), name.to_owned());
    Seat::start(async move |mut screen: Screen| {
        join_with(profile, &name, options, window, &mut screen).await
    })
}

/// A code that differs only in its secret digits.
fn mistyped(code: &str) -> String {
    let digits = code.replace(' ', "");
    (0..=99_999_999)
        .map(|n| format!("{}{n:07}", &digits[..3]))
        .find(|other| *other != digits && Code::parse(other).is_some())
        .unwrap()
}

/// A joining device that a test controls frame by frame.
struct Raw {
    client: Client,
    link: Link,
    exchange: Exchange,
    claim: Frame,
}

impl Raw {
    /// Connects without sending anything. The host waits five seconds for a claim.
    async fn connect(identity: &SecretKey, code: &str, offer: &Offer) -> Self {
        let code = Code::parse(code).unwrap();
        let key = SecretKey::generate();
        let (client, connection) = connect(&key, offer).await.unwrap();
        let (send, recv) = connection.open_bi().await.unwrap();
        let link = Link {
            connection,
            send,
            recv,
        };
        let seed = Zeroizing::new(identity.to_bytes());
        let channel = link.channel(key.public()).unwrap();
        let (exchange, claim) = Exchange::join(code, &offer.listing, channel, seed).unwrap();
        Self {
            client,
            link,
            exchange,
            claim,
        }
    }

    /// Whether the host closed the connection without an answer to the claim.
    async fn refused(mut self) -> bool {
        let answer = timeout(
            Duration::from_secs(2),
            read(&self.link.connection, &mut self.link.recv),
        );
        let refused = matches!(answer.await, Ok(Err(Ending::Lost)));
        self.client.close().await;
        refused
    }
}

/// A host that a test controls frame by frame. It has done its part of the
/// exchange, so both devices can show the words.
struct RawHost {
    endpoint: iroh::Endpoint,
    link: Link,
    comparison: Comparison,
}

impl RawHost {
    /// Accepts this many bytes from the joining device and nothing after them.
    async fn meet(lab: &Lab, bytes: u32, window: Duration) -> (Self, Joined) {
        let network = Network::with_address(IP).unwrap();
        let key = SecretKey::generate();
        let local = key.public();
        let endpoint = frugal(key, bytes).await;
        let address = endpoint.bound_sockets()[0];
        let (code, listing, mut announcement) = loop {
            let code = Code::generate().unwrap();
            let listing = Listing {
                number: code.number(),
                id: [9; 16],
                // An expiry in the past does not matter, because only the host
                // decides.
                expiry: 0,
                key: *local.as_bytes(),
            };
            if code.number()[1] >= b'5'
                && let Ok(started) = Announcement::start(&network, Offer { listing, address }).await
            {
                break (code, listing, started);
            }
        };
        let options = Join {
            address: Some(announcement.address()),
            ..Join::default()
        };
        let mut guest = join_for(&lab.client, "laptop", options, window);
        guest.sees(CODE).await;
        guest.types(&code.text());
        let connection = tokio::select! {
            incoming = endpoint.accept() => incoming.unwrap().await.unwrap(),
            _ = announcement.serve() => unreachable!(),
        };
        connection.set_receive_window(0u32.into());
        let (send, mut recv) = connection.accept_bi().await.unwrap();
        let claim = read(&connection, &mut recv).await.unwrap();
        let claim = Claim::read(&listing, &claim).unwrap();
        let mut link = Link {
            connection,
            send,
            recv,
        };
        let seed = Zeroizing::new(lab.host.key.to_bytes());
        let channel = link.channel(local).unwrap();
        let (exchange, frame) = Exchange::host(code, claim, channel, seed).unwrap();
        let comparison = link.exchange(exchange, frame).await.unwrap();
        guest.words().await;
        let host = Self {
            endpoint,
            link,
            comparison,
        };
        (host, guest)
    }
}

/// Finds the host, which takes a moment in case another one answers as well.
async fn listed(code: &str, address: SocketAddr) -> Offer {
    let number = Code::parse(code).unwrap().number();
    ask(IP, number, address).await.unwrap()
}

async fn connect(
    key: &SecretKey,
    offer: &Offer,
) -> std::result::Result<(Client, iroh::endpoint::Connection), crate::transport::Error> {
    let host = EndpointId::from_bytes(&offer.listing.key).unwrap();
    Client::connect(key.clone(), LOCAL, host, offer.address).await
}

#[test]
fn client_creation_and_loading_preserve_host_binding_and_lock() {
    let mut lab = Lab::new();
    for running in [true, false] {
        if !running {
            lab.stop();
        }
        let dir = &lab.host.dir;
        assert!(ClientProfile::load(dir, |_| panic!("unexpected key lookup")).is_err());
        assert!(
            initialize(
                dir,
                Path::new(""),
                |_, _| panic!("unexpected key write"),
                |_| panic!("unexpected key lookup")
            )
            .is_err()
        );
    }
    lab.run();
    assert_eq!(status(&lab.host.dir).unwrap().services, 1);
    let client = lab.client.client();
    assert!(ClientProfile::load(&lab.client.dir, |_| panic!("second writer")).is_err());
    drop(client);
    assert!(ClientProfile::load(&lab.client.dir, |id| lab.host.identity(id)).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn client_retry_keeps_the_existing_identity_and_checks_the_original_binding() {
    let lab = Lab::new();
    let denied = ClientProfile::load(&lab.client.dir, |_| Err(identity::KEYCHAIN_DENIED));
    assert!(denied.is_err_and(|e| e.contains("pair join with --allow-keychain-prompt")));
    let original = lab.client.client();
    assert!(original.key.public() == lab.client.key.public());
    drop(original);
    assert!(ClientProfile::load(&lab.client.dir, |id| lab.host.identity(id)).is_err());
    assert!(lab.client.peers().is_empty());
    assert!(ClientProfile::retry_with_prompt(&lab.root.path().join("missing")).is_err());
}

#[tokio::test]
async fn either_operator_can_approve_first_and_pairing_again_keeps_the_record() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let nothing_shared = "Paired with phone. Nothing is shared yet.";
        assert_eq!(lab.pair().await, (nothing_shared.to_owned(), false));
        lab.stop();
        assert!(lab.host.peers() == lab.client.saved_as("phone"));
        assert!(lab.client.peers() == lab.host.saved_as("laptop"));
        for device in [&lab.host, &lab.client] {
            device
                .db()
                .execute("UPDATE peers SET approved_at = 123", [])
                .unwrap();
        }

        lab.run();
        let (mut host, mut guest) = lab.compare().await;
        host.approves().await;
        guest.approves().await;
        let unchanged = "Paired with phone. Existing access has not changed.";
        assert_eq!(host.ends().await.as_deref(), Ok(unchanged));
        assert_eq!(guest.ends().await, Ok(true));
        lab.stop();
        for device in [&lab.host, &lab.client] {
            let approved: i64 = device
                .db()
                .query_row("SELECT approved_at FROM peers", [], |row| row.get(0))
                .unwrap();
            assert_eq!(approved, 123);
        }
        assert_eq!(lab.host.attempts(), (2, 0));
        assert_eq!(lab.client.attempts(), (0, 2));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipv6_pairs_both_devices() {
    let ip = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    // Some containers have no IPv6 address.
    if cfg!(target_os = "linux") && Network::with_address(ip).is_err() {
        return;
    }
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let mut host = show_code(&lab.host, "phone", Some(ip));
        let (code, address) = offer(&mut host).await;
        assert_eq!(address.ip(), ip);
        let mut guest = lab.join(address);
        guest.sees(CODE).await;
        guest.types(&code);
        assert_eq!(host.words().await, guest.words().await);
        host.approves().await;
        guest.approves().await;
        host.ends().await.unwrap();
        guest.ends().await.unwrap();
        lab.stop();
        assert!(lab.host.peers() == lab.client.saved_as("phone"));
        assert!(lab.client.peers() == lab.host.saved_as("laptop"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_different_secret_digits_use_up_the_code_and_both_devices_say_so() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (host, code, address) = lab.issue().await;
        let mut guest = lab.join(address);
        guest.sees(CODE).await;
        let mut typo = code.clone().into_bytes();
        typo[11] = b'0' + (typo[11] - b'0' + 1) % 10;
        for wrong in [
            "",
            "match",
            "1000000008",
            std::str::from_utf8(&typo).unwrap(),
        ] {
            guest.types(wrong);
            guest.sees(AGAIN).await;
        }
        guest.types(&mistyped(&code));
        let message = "the code did not match. Nothing was saved. Start again with a new code";
        assert_eq!(host.ends().await.unwrap_err(), message);
        assert_eq!(guest.ends().await, Err(Ending::WrongCode));
        assert_eq!(Ending::WrongCode.text("laptop"), message);

        // The correct code no longer works either, and nobody answers for it.
        let number = Code::parse(&code).unwrap().number();
        assert!(ask(IP, number, address).await.is_err());
        lab.assert_unpaired();
        assert_eq!(lab.host.attempts(), (1, 0));
        assert_eq!(lab.client.attempts(), (0, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn three_codes_are_allowed_and_a_restart_does_not_reset_the_count() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        for _ in 0..3 {
            let (host, code, address) = lab.issue().await;
            let mut guest = lab.join(address);
            guest.sees(CODE).await;
            guest.types(&mistyped(&code));
            assert_eq!(guest.ends().await, Err(Ending::WrongCode));
            assert!(host.ends().await.is_err());
            lab.stop();
            lab.run();
        }
        let limit = "three codes were used in the last 15 minutes. Try again in 15 minutes";
        let mut host = lab.invite("phone");
        assert_eq!((&mut host.task).await.unwrap().unwrap_err(), limit);
        assert!(host.shown.recv().await.is_none());
        // This also applies before the operator enters a code.
        let mut guest = lab.join("127.0.0.1:9".parse().unwrap());
        assert_eq!((&mut guest.task).await.unwrap(), Err(Ending::Limit(15)));
        assert!(guest.shown.recv().await.is_none());
        assert_eq!(Ending::Limit(15).text("laptop"), limit);
        assert!(
            Ending::Limit(1)
                .text("laptop")
                .ends_with("Try again in 1 minute")
        );
        lab.assert_unpaired();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_problem_with_the_network_costs_nothing_and_shows_no_code() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        for ip in ["0.0.0.0", "192.0.2.1"] {
            let mut host = show_code(&lab.host, "phone", ip.parse().ok());
            let error = (&mut host.task).await.unwrap().unwrap_err();
            assert!(error.contains("--bind") && !error.contains(ip));
            assert!(host.shown.recv().await.is_none());
        }
        lab.stop();
        assert_eq!(lab.host.attempts(), (0, 0));
        lab.run();
        lab.pair().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_on_either_device_at_any_time_saves_nothing() {
    let other = Err(Ending::OtherCancelled);
    let here = "cancelled. Nothing was saved";
    let there = "the other device cancelled. Nothing was saved";
    assert_eq!(Ending::OtherCancelled.text("laptop"), there);
    // An empty line and Control-C before approving.
    for interrupt in [false, true] {
        for by_host in [true, false] {
            timeout(LIMIT, async {
                let mut lab = Lab::new();
                let (host, guest) = lab.compare().await;
                match (by_host, interrupt) {
                    (true, false) => host.types(""),
                    (true, true) => host.interrupts(),
                    (false, false) => guest.types(""),
                    (false, true) => guest.interrupts(),
                }
                let (host, guest) = (host.ends().await, guest.ends().await);
                if by_host {
                    assert_eq!((host.unwrap_err().as_str(), guest), (here, other));
                } else {
                    assert_eq!(host.unwrap_err(), there);
                    assert_eq!(guest, Err(Ending::Cancelled));
                }
                lab.assert_unpaired();
            })
            .await
            .unwrap();
        }
    }

    // Control-C while waiting for the other device.
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (mut host, guest) = lab.compare().await;
        host.approves().await;
        host.interrupts();
        assert_eq!(host.ends().await.unwrap_err(), here);
        assert_eq!(guest.ends().await, other);
        let (host, mut guest) = lab.compare().await;
        guest.approves().await;
        guest.interrupts();
        // The host could have saved this device in the meantime.
        assert_eq!(guest.ends().await, Err(Ending::CancelledLate));
        assert_eq!(host.ends().await.unwrap_err(), there);

        // Before anyone has claimed the code.
        let (host, code, address) = lab.issue().await;
        host.interrupts();
        assert_eq!(host.ends().await.unwrap_err(), here);
        let number = Code::parse(&code).unwrap().number();
        assert!(ask(IP, number, address).await.is_err());
        lab.assert_unpaired();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopping_the_host_ends_the_attempt_and_the_identities_still_work() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (host, guest) = lab.compare().await;
        lab.stop();
        assert_eq!(
            host.ends().await.unwrap_err(),
            "cancelled. Nothing was saved"
        );
        assert_eq!(guest.ends().await, Err(Ending::OtherCancelled));
        assert!(lab.host.peers().is_empty() && lab.client.peers().is_empty());
        lab.run();
        lab.pair().await;
        lab.stop();
        assert!(lab.host.peers() == lab.client.saved_as("phone"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_host_answers_other_commands_while_the_operators_compare() {
    timeout(LIMIT, async {
        let lab = Lab::new();
        lab.pair().await;
        let (mut host, mut guest) = lab.compare().await;
        let dir = &lab.host.dir;
        assert_eq!(status(dir).unwrap().services, 1);
        assert!(desktop::report(dir).unwrap().contains("phone"));
        let (token, ..) = desktop::preview(dir, "phone", "web").unwrap();
        desktop::allow(dir, "phone", "web", token).unwrap();
        assert_eq!(desktop::revoke(dir, "phone", "web"), Ok(true));

        // There is only one attempt at a time, and a second one changes nothing.
        let second = lab.invite("tablet");
        assert!(second.ends().await.unwrap_err().contains("another pairing"));
        guest.approves().await;
        host.approves().await;
        host.ends().await.unwrap();
        assert_eq!(guest.ends().await, Ok(true));
        // The next one does not have to wait for anything.
        lab.issue().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_code_expires_unless_someone_claims_it_in_time() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        lab.run_for(Duration::from_millis(600));
        let expired = "the code expired. Nothing was saved. Start again with a new code";
        let (host, ..) = lab.issue().await;
        assert_eq!(host.ends().await.unwrap_err(), expired);

        lab.stop();
        lab.run_for(Duration::from_secs(6));
        let (mut host, code, address) = lab.issue().await;
        let shown = std::time::Instant::now();
        let mut guest = lab.join(address);
        guest.sees(CODE).await;
        // The search takes a second and a half after this.
        tokio::time::sleep(Duration::from_secs(1)).await;
        guest.types(&code);
        host.words().await;
        guest.words().await;
        // The words get their own time, and an approval does not extend it.
        guest.approves().await;
        assert_eq!(host.ends().await.unwrap_err(), expired);
        assert_eq!(guest.ends().await, Err(Ending::Expired));
        assert!(shown.elapsed() > Duration::from_secs(8));
        lab.assert_unpaired();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_claim_in_time_does_not_extend_the_code() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        lab.run_for(Duration::from_secs(4));
        let (host, code, address) = lab.issue().await;
        let listed = listed(&code, address).await;
        let mut raw = Raw::connect(&lab.client.key, &code, &listed).await;
        raw.link.send.write_all(&raw.claim).await.unwrap();
        // The host now waits five seconds for the next frame.
        read(&raw.link.connection, &mut raw.link.recv)
            .await
            .unwrap();
        let ending = Ending::Expired.text("phone");
        assert_eq!(host.ends().await.unwrap_err(), ending);
        let closed = read(&raw.link.connection, &mut raw.link.recv).await;
        assert_eq!(closed.err(), Some(Ending::Expired));
        raw.client.close().await;
        lab.stop();
        assert!(lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_the_first_claim_wins_and_another_key_cannot_take_its_name() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let rival = Device::new(lab.root.path(), "other", Path::new(""));
        let (mut host, code, address) = lab.issue().await;
        let mut seats = [lab.join(address), join(&rival, "laptop", address)];
        for seat in &mut seats {
            seat.sees(CODE).await;
            seat.types(&code);
        }
        let words = host.words().await;
        let [mut a, mut b] = seats;
        let (winner, loser, mut guest) = tokio::select! {
            lost = &mut a.task => {
                assert_eq!(lost.unwrap(), Err(Ending::Lost));
                (&rival, &lab.client, b)
            }
            lost = &mut b.task => {
                assert_eq!(lost.unwrap(), Err(Ending::Lost));
                (&lab.client, &rival, a)
            }
        };
        assert_eq!(guest.words().await, words);
        guest.approves().await;
        host.approves().await;
        host.ends().await.unwrap();
        guest.ends().await.unwrap();
        assert!(loser.peers().is_empty());

        // The name belongs to the winner now, so nobody has to compare words.
        let (mut host, code, address) = lab.issue().await;
        let mut guest = join(loser, "laptop", address);
        guest.sees(CODE).await;
        guest.types(&code);
        let error = (&mut host.task).await.unwrap().unwrap_err();
        assert!(error.contains("the name phone belongs to another saved device"));
        assert!(host.shown.recv().await.is_none());
        assert_eq!(guest.ends().await, Err(Ending::OtherFailed));

        let (winner, loser) = (winner.clone(), loser.clone());
        lab.stop();
        assert!(lab.host.peers() == winner.saved_as("phone"));
        assert!(winner.peers() == lab.host.saved_as("laptop"));
        assert!(loser.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_conflict_on_the_joining_device_stops_there_before_the_words() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.pair().await;
        let (host, code, address) = lab.issue().await;
        let mut guest = join(&lab.client, "studio", address);
        guest.sees(CODE).await;
        guest.types(&code);
        assert_eq!((&mut guest.task).await.unwrap(), Err(Ending::Conflict));
        while let Some(shown) = guest.shown.recv().await {
            assert!(!shown.contains("Compare"));
        }
        let error = host.ends().await.unwrap_err();
        assert_eq!(error, Ending::OtherFailed.text("phone"));
        lab.stop();
        assert!(lab.client.peers() == lab.host.saved_as("laptop"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_failed_save_on_the_host_leaves_both_devices_unpaired() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        lab.host.refuse_new_peers();
        lab.run();
        let (mut host, mut guest) = lab.compare().await;
        guest.approves().await;
        host.approves().await;
        let error = host.ends().await.unwrap_err();
        assert!(error.contains("storage") && !error.contains("private-marker"));
        assert_eq!(guest.ends().await, Err(Ending::OtherFailed));
        lab.assert_unpaired();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_failed_save_on_the_joining_device_can_be_completed_with_the_same_names() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        drop(lab.client.client());
        lab.client.refuse_new_peers();
        let (mut host, mut guest) = lab.compare().await;
        guest.approves().await;
        host.approves().await;
        assert_eq!(guest.ends().await, Err(Ending::NotSaved));
        let error = host.ends().await.unwrap_err();
        assert_eq!(error, "this device saved phone, but the other one did not confirm. Check its screen. If it shows an error, run both commands again with the same names");
        assert!(lab.client.peers().is_empty());

        lab.client.db().execute_batch("DROP TRIGGER fault").unwrap();
        let (line, known) = lab.pair().await;
        assert!(line.ends_with("Existing access has not changed.") && !known);
        lab.stop();
        assert!(lab.host.peers() == lab.client.saved_as("phone"));
        assert!(lab.client.peers() == lab.host.saved_as("laptop"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_host_that_disappears_after_an_approval_never_becomes_trusted() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        lab.stop();
        let (mut host, mut guest) = RawHost::meet(&lab, 1024, WINDOW).await;
        guest.approves().await;
        let vote = read(&host.link.connection, &mut host.link.recv).await;
        host.comparison.receive(&vote.unwrap()).unwrap();
        let mut state = State::open(&paths::database(&lab.host.dir, false).unwrap()).unwrap();
        state
            .save_peer(lab.client.key.public().as_bytes(), "phone")
            .unwrap();
        drop(state);
        host.link.connection.close(0u32.into(), b"");
        host.endpoint.close().await;
        assert_eq!(guest.ends().await, Err(Ending::LostLate));
        assert_eq!(Ending::LostLate.text("laptop"), "the connection was lost after you approved. Nothing was saved here, but the other device may have saved this one. Run both commands again with the same names");
        assert_eq!(lab.host.peers().len(), 1);
        assert!(lab.client.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_host_that_never_answers_cannot_hold_up_the_joining_device() {
    for approves in [true, false] {
        timeout(LIMIT, async {
            let mut lab = Lab::new();
            lab.stop();
            // The joining device allows the host five more seconds than this.
            let (_host, mut guest) = RawHost::meet(&lab, 1024, Duration::ZERO).await;
            let started = std::time::Instant::now();
            let ending = if approves {
                guest.approves().await;
                Ending::LostLate
            } else {
                Ending::Expired
            };
            assert_eq!(guest.ends().await, Err(ending));
            assert!(started.elapsed() > Duration::from_secs(4));
            assert!(lab.client.peers().is_empty());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_host_that_stops_reading_cannot_keep_the_operator_from_cancelling() {
    for cancels in [true, false] {
        timeout(LIMIT, async {
            let mut lab = Lab::new();
            lab.stop();
            // This is enough for the exchange, but not for the approval as well.
            let (_host, mut guest) = RawHost::meet(&lab, 500, WINDOW).await;
            guest.approves().await;
            let started = std::time::Instant::now();
            if cancels {
                guest.interrupts();
                assert_eq!(guest.ends().await, Err(Ending::Cancelled));
                assert!(started.elapsed() < Duration::from_secs(2));
            } else {
                assert_eq!(guest.ends().await, Err(Ending::Lost));
            }
            assert!(lab.client.peers().is_empty());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_joining_device_that_stops_reading_cannot_hold_up_the_host() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (host, code, address) = lab.issue().await;
        let listed = listed(&code, address).await;
        let key = SecretKey::generate();
        let local = key.public();
        let endpoint = frugal(key, 0).await;
        let target = EndpointAddr::from_parts(
            EndpointId::from_bytes(&listed.listing.key).unwrap(),
            [TransportAddr::Ip(listed.address)],
        );
        let connection = endpoint.connect(target, exchange::ALPN).await.unwrap();
        let (send, recv) = connection.open_bi().await.unwrap();
        let mut link = Link {
            connection,
            send,
            recv,
        };
        let seed = Zeroizing::new(lab.client.key.to_bytes());
        let (code, channel) = (Code::parse(&code).unwrap(), link.channel(local).unwrap());
        let (_, claim) = Exchange::join(code, &listed.listing, channel, seed).unwrap();
        link.send.write_all(&claim).await.unwrap();
        assert_eq!(host.ends().await.unwrap_err(), Ending::Lost.text("phone"));

        // The next attempt can start right away.
        let (host, ..) = lab.issue().await;
        host.interrupts();
        host.ends().await.unwrap_err();
        lab.stop();
        assert!(lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_approval_without_a_receipt_is_not_reported_as_a_save() {
    for action in ["cancel", "stop", "disconnect", "nothing"] {
        timeout(LIMIT, async {
            let mut lab = Lab::new();
            let (mut host, code, address) = lab.issue().await;
            let listed = listed(&code, address).await;
            let raw = Raw::connect(&lab.client.key, &code, &listed).await;
            let Raw {
                client,
                mut link,
                exchange,
                claim,
            } = raw;
            let comparison = link.exchange(exchange, claim).await.unwrap();
            host.words().await;
            let (comparison, vote) = comparison.approve().unwrap();
            link.send.write_all(&vote).await.unwrap();
            // The host sends nothing before its operator has approved as well.
            let early = timeout(
                Duration::from_millis(100),
                read(&link.connection, &mut link.recv),
            );
            assert!(early.await.is_err());
            host.approves().await;
            let vote = read(&link.connection, &mut link.recv).await.unwrap();
            let approved = comparison.receive(&vote).unwrap().finish().unwrap();
            assert!(approved.peer() == *lab.host.key.public().as_bytes());
            let (saved, _withheld) = approved.saved();
            let receipt = read(&link.connection, &mut link.recv).await.unwrap();
            saved.confirm(&receipt).unwrap();
            let started = std::time::Instant::now();
            match action {
                "cancel" => host.interrupts(),
                "stop" => lab.stop(),
                "disconnect" => link.connection.close(0u32.into(), b""),
                _ => {}
            }
            let error = host.ends().await.unwrap_err();
            assert_eq!(error, Ending::Unconfirmed.text("phone"));
            // A stopping host answers its command within two seconds.
            assert!(action == "nothing" || started.elapsed() < Duration::from_millis(1500));
            client.close().await;
            if lab.worker.is_some() {
                lab.stop();
            }
            assert!(lab.host.peers() == lab.client.saved_as("phone"));
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn nothing_but_a_valid_claim_uses_up_the_code() {
    timeout(LIMIT, async {
        let lab = Lab::new();
        let (old, code, address) = lab.issue().await;
        let previous = listed(&code, address).await;
        let previous = Raw::connect(&lab.client.key, &code, &previous).await.claim;
        old.interrupts();
        old.ends().await.unwrap_err();

        let (mut host, code, address) = lab.issue().await;
        let listed = listed(&code, address).await;
        // Neither a session nor a connection to another key gets a stream.
        let key = EndpointId::from_bytes(&listed.listing.key).unwrap();
        let session = Endpoint::bind(lab.client.key.clone(), key, Route::Direct(LOCAL));
        let session = session.await.unwrap();
        let route = TransportAddr::Ip(listed.address);
        assert!(session.connect(route).await.is_err());
        session.close().await;
        let mut wrong = listed;
        wrong.listing.key = *SecretKey::generate().public().as_bytes();
        assert!(connect(&SecretKey::generate(), &wrong).await.is_err());

        let good = Raw::connect(&lab.client.key, &code, &listed).await;
        let mut changed = good.claim.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        let long = [
            &(exchange::MAX_PAYLOAD as u16 + 1).to_be_bytes()[..],
            &[0; 9],
        ]
        .concat();
        for claim in [&previous[..], &changed, &long, &[0, 0]] {
            let mut raw = Raw::connect(&lab.client.key, &code, &listed).await;
            raw.link.send.write_all(claim).await.unwrap();
            assert!(raw.refused().await);
        }

        let Raw {
            client,
            mut link,
            exchange,
            claim,
        } = good;
        link.exchange(exchange, claim).await.unwrap();
        host.words().await;
        // The connection has one stream and can never open another one.
        let wait = Duration::from_millis(80);
        assert!(timeout(wait, link.connection.open_bi()).await.is_err());
        assert!(timeout(wait, link.connection.open_uni()).await.is_err());
        // Anything except an approval ends the attempt.
        link.send.write_all(&[0, 1, 0]).await.unwrap();
        assert_eq!(host.ends().await.unwrap_err(), Ending::Lost.text("phone"));
        client.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn waiting_connections_are_limited_and_end_once_the_code_is_claimed() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (mut host, code, address) = lab.issue().await;
        let listed = listed(&code, address).await;
        let winner = Raw::connect(&lab.client.key, &code, &listed).await;
        let Raw {
            client,
            mut link,
            exchange,
            claim,
        } = winner;
        link.send.write_all(&claim[..16]).await.unwrap();
        let mut waiting = Vec::new();
        for _ in 0..7 {
            let raw = Raw::connect(&SecretKey::generate(), &code, &listed).await;
            waiting.push(raw);
        }
        let (_client, extra) = connect(&SecretKey::generate(), &listed).await.unwrap();
        assert!(extra.open_bi().await.is_err());

        link.exchange(exchange, Zeroizing::new(claim[16..].to_vec()))
            .await
            .unwrap();
        host.words().await;
        for raw in waiting {
            assert!(raw.refused().await);
        }
        assert!(connect(&SecretKey::generate(), &listed).await.is_err());
        client.close().await;
        assert!(host.ends().await.is_err());
        lab.stop();
        assert!(lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_handshakes_and_forged_addresses_do_not_use_up_the_code() {
    timeout(LIMIT, async {
        let mut lab = Lab::new();
        let (mut host, code, address) = lab.issue().await;
        let listed = listed(&code, address).await;
        for _ in 0..33 {
            let mut wrong = listed;
            wrong.listing.key = *SecretKey::generate().public().as_bytes();
            assert!(connect(&SecretKey::generate(), &wrong).await.is_err());
        }
        let key = EndpointId::from_bytes(&listed.listing.key).unwrap();
        let _held = crate::transport::pairing::stall_handshakes(key, listed.address, false).await;
        let mut guest = lab.join(address);
        guest.sees(CODE).await;
        guest.types(&code);
        assert_eq!(host.words().await, guest.words().await);
        host.approves().await;
        guest.approves().await;
        host.ends().await.unwrap();
        guest.ends().await.unwrap();
        lab.stop();
        assert!(lab.host.peers() == lab.client.saved_as("phone"));
    })
    .await
    .unwrap();
}

#[test]
fn a_joining_device_that_loses_power_ends_the_attempt() {
    let mut lab = Lab::new();
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let (host, guest) = (runtime(), runtime());
    let (mut seat, code, address) = host.block_on(lab.issue());
    guest.block_on(async {
        let mut guest = lab.join(address);
        guest.sees(CODE).await;
        guest.types(&code);
        guest.words().await;
    });
    // Nothing is left to tell the host about this.
    drop(guest);
    host.block_on(async {
        seat.words().await;
        seat.approves().await;
        let ended = timeout(Duration::from_secs(17), seat.ends());
        let error = ended.await.unwrap().unwrap_err();
        // The host has not sent its approval, so it knows that nothing was saved.
        assert_eq!(error, Ending::Lost.text("phone"));
    });
    lab.assert_unpaired();
}

#[tokio::test]
async fn a_host_that_is_not_found_only_costs_another_question() {
    timeout(LIMIT * 2, async {
        let mut lab = Lab::new();
        let (mut host, code, address) = lab.issue().await;
        // Nothing uses this address, and the first answer is not one.
        let unused = std::net::UdpSocket::bind(LOCAL)
            .unwrap()
            .local_addr()
            .unwrap();
        // This keeps the last of the wrong addresses off the network.
        let options = Join {
            bind: Some(IP),
            address: Some(unused),
            ..Join::default()
        };
        let mut guest = join_as(&lab.client, "laptop", options);
        guest.sees(CODE).await;
        guest.types(&code);
        guest.sees("Looking for the other Mac...").await;
        for wrong in ["studio", "127.0.0.1", "192.0.2.1:9"] {
            guest.sees(ADDRESS).await;
            guest.types(wrong);
        }
        guest.sees(ADDRESS).await;
        guest.types(&format!(" {address} "));
        assert_eq!(host.words().await, guest.words().await);
        guest.types("");
        assert_eq!(guest.ends().await, Err(Ending::Cancelled));
        host.ends().await.unwrap_err();

        let mut guest = join_as(&lab.client, "laptop", options);
        guest.sees(CODE).await;
        guest.types(&code);
        guest.sees(ADDRESS).await;
        guest.types("");
        assert_eq!(guest.ends().await, Err(Ending::Cancelled));
        lab.assert_unpaired();
        assert_eq!(lab.client.attempts(), (0, 1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn two_hosts_with_the_same_digits_end_the_attempt_before_a_claim() {
    timeout(LIMIT, async {
        let lab = Lab::new();
        let socket = tokio::net::UdpSocket::bind(LOCAL).await.unwrap();
        let mut guest = lab.join(socket.local_addr().unwrap());
        guest.sees(CODE).await;
        guest.types("0745380261");
        let answers = async {
            for id in [1, 2].into_iter().cycle() {
                let (_, from) = socket.recv_from(&mut [0; 100]).await.unwrap();
                let listing = Listing {
                    number: *b"074",
                    id: [id; 16],
                    expiry: 0,
                    key: [7; 32],
                };
                let answer = [&listing.encode()[..], &[4, 127, 0, 0, 1, 0, 9]].concat();
                socket.send_to(&answer, from).await.unwrap();
            }
        };
        tokio::select! {
            ended = guest.ends() => assert_eq!(ended, Err(Ending::Ambiguous)),
            () = answers => {}
        }
        assert_eq!(lab.client.attempts(), (0, 0));
    })
    .await
    .unwrap();
}

/// macOS finds the host by itself. Everywhere else, the address is needed.
#[tokio::test]
async fn a_search_finds_the_host_without_an_address_on_macos() {
    timeout(LIMIT, async {
        let lab = Lab::new();
        let (mut host, code, address) = lab.issue().await;
        let options = Join {
            bind: Some(IP),
            ..Join::default()
        };
        let mut guest = join_as(&lab.client, "laptop", options);
        guest.sees(CODE).await;
        guest.types(&code);
        if !cfg!(target_os = "macos") {
            guest.sees(ADDRESS).await;
            guest.types(&address.to_string());
        }
        assert_eq!(host.words().await, guest.words().await);
        guest.approves().await;
        host.approves().await;
        host.ends().await.unwrap();
        guest.ends().await.unwrap();
    })
    .await
    .unwrap();
}

/// The search can succeed while macOS still asks about the local network. After
/// an answer from a typed address, there is nothing left to allow.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn only_a_host_from_the_search_gets_more_time_to_answer() {
    timeout(LIMIT * 2, async {
        let lab = Lab::new();
        let other = Device::new(lab.root.path(), "other", Path::new(""));
        let network = Network::with_address(IP).unwrap();
        let socket = std::net::UdpSocket::bind(LOCAL).unwrap();
        let (code, mut silent) = loop {
            let code = Code::generate().unwrap();
            let listing = Listing {
                number: code.number(),
                id: [9; 16],
                expiry: 0,
                key: *SecretKey::generate().public().as_bytes(),
            };
            let address = socket.local_addr().unwrap();
            if code.number()[1] >= b'5'
                && let Ok(started) = Announcement::start(&network, Offer { listing, address }).await
            {
                break (code, started);
            }
        };
        let options = Join {
            bind: Some(IP),
            ..Join::default()
        };
        let mut found = join_as(&lab.client, "laptop", options);
        let mut typed = join(&other, "laptop", silent.address());
        let attempts = async {
            for seat in [&mut found, &mut typed] {
                seat.sees(CODE).await;
                seat.types(&code.text());
            }
            assert_eq!((&mut typed.task).await.unwrap(), Err(Ending::Lost));
            while let Some(shown) = typed.shown.recv().await {
                assert_ne!(shown, SILENT);
            }
            found.sees(SILENT).await;
            found.interrupts();
            assert_eq!(found.ends().await, Err(Ending::Cancelled));
        };
        tokio::select! {
            () = attempts => {}
            _ = silent.serve() => unreachable!(),
        }
        for device in [&lab.client, &other] {
            assert_eq!(device.attempts(), (0, 0));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_older_command_line_gets_no_answer_and_changes_nothing() {
    let mut lab = Lab::new();
    // The three requests that it sent for an invitation.
    for request in [&b"\x03\x09127.0.0.1"[..], b"\x04\x05phone", b"\x05\x00"] {
        let mut stream = admin(&lab.host.dir).unwrap();
        stream.write_all(request).unwrap();
        let mut reply = Vec::new();
        // The host can close the socket before it has read the whole request.
        let _ = stream.read_to_end(&mut reply);
        assert!(reply.is_empty());
    }
    lab.stop();
    assert!(lab.host.peers().is_empty());
    assert_eq!(lab.host.attempts(), (0, 0));
}

#[path = "grant_tests.rs"]
mod grants;
