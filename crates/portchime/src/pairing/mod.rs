//! Runs one attempt to pair two devices. Pairing saves a key and a name on both
//! of them and shares nothing.
//!
//! Both devices use the code in this file from the claim to the saved result.
//! `server` adds what only the host does, and `profile` the commands and
//! questions of a computer. The phone calls `join_with_identity`.
//!
//! The host sends its approval only after both operators have approved and it
//! has saved the other device. The joining device needs that approval before it
//! can save, so until then an attempt that ends has saved nothing anywhere.

#[cfg(feature = "desktop")]
mod profile;
#[cfg(feature = "desktop")]
mod server;
#[cfg(all(test, feature = "desktop"))]
pub(crate) use profile::run as join_with;
#[cfg(feature = "desktop")]
pub use profile::{Join, Terminal, invite, join};
#[cfg(feature = "desktop")]
pub(crate) use server::Server;

use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream};
use iroh::{EndpointId, SecretKey};
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroizing;

use crate::Result as Checked;
use crate::enrollment::code::Code;
use crate::enrollment::discovery::{self, Offer};
use crate::enrollment::exchange::{
    self, Approved, Channel, Comparison, EXPORTER, Exchange, Frame, MAX_PAYLOAD, Step,
};
use crate::transport::{self, pairing::Client};

/// How long a code is valid, and how long the operators can compare the words
/// after that.
const WINDOW: Duration = Duration::from_secs(300);
/// How long the other device may take for a step that needs no operator.
const STEP: Duration = Duration::from_secs(5);
/// How long to wait for the other device to say that it saved this one.
const CONFIRM: Duration = Duration::from_secs(3);
/// What remains of that once the operator has given up or the host is stopping.
const GRACE: Duration = Duration::from_millis(250);

type Result<T> = std::result::Result<T, Ending>;

/// Why an attempt did not pair both devices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// No host answered for this code.
    NotFound,
    /// The search found a host, but that host never answered.
    NoAnswer,
    /// More than one host answered for this code.
    Ambiguous,
    /// macOS does not allow this program to use the local network.
    Blocked,
    WrongCode,
    Cancelled,
    /// The operator cancelled after approving, so the host may have saved this
    /// device.
    CancelledLate,
    OtherCancelled,
    Expired,
    /// Too many recent attempts, with the minutes until the next one.
    Limit(i64),
    Lost,
    /// The connection was lost after approving, so the host may have saved this
    /// device.
    LostLate,
    /// The other device's key or name conflicts with a saved one.
    Conflict,
    /// Saving failed on this device, but the host may have saved it.
    NotSaved,
    /// The other device could not continue, and it did not save this one.
    OtherFailed,
    /// Only this device is known to have saved the other one.
    Unconfirmed,
    Failed(&'static str),
}

impl Ending {
    /// The message for the operator. `name` is what this device calls the other.
    pub fn text(self, name: &str) -> String {
        match self {
            Self::NotFound => "could not find the other device. Nothing was saved".into(),
            Self::NoAnswer => "could not connect to the other device. Nothing was saved. Check its screen. If it is still waiting, allow the terminal app on each Mac in System Settings, Privacy & Security, Local Network, and enter the same code again".into(),
            Self::Ambiguous => "more than one device uses this code. Nothing was saved. Start again with a new code".into(),
            Self::Blocked => "macOS does not let this terminal app use the local network. Allow it in System Settings, Privacy & Security, Local Network, and try again".into(),
            Self::WrongCode => "the code did not match. Nothing was saved. Start again with a new code".into(),
            Self::Cancelled => "cancelled. Nothing was saved".into(),
            Self::CancelledLate => "cancelled after you approved. Nothing was saved here, but the other device may have saved this one. Check its screen".into(),
            Self::OtherCancelled => "the other device cancelled. Nothing was saved".into(),
            Self::Expired => "the code expired. Nothing was saved. Start again with a new code".into(),
            Self::Limit(minutes) => {
                let s = if minutes == 1 { "" } else { "s" };
                format!("three codes were used in the last 15 minutes. Try again in {minutes} minute{s}")
            }
            Self::Lost => "the connection was lost. Nothing was saved. Start again with a new code".into(),
            Self::LostLate => "the connection was lost after you approved. Nothing was saved here, but the other device may have saved this one. Run both commands again with the same names".into(),
            Self::Conflict => format!("the name {name} belongs to another saved device, or the other device is already saved here under a different name. Nothing was saved. Use the saved name or a new one, and start again with a new code"),
            Self::NotSaved => format!("could not save {name}, but the other device may have saved this one. Check the storage here, then run both commands again with the same names"),
            Self::OtherFailed => "the other device could not continue. Nothing was saved. Check its screen".into(),
            Self::Unconfirmed => format!("this device saved {name}, but the other one did not confirm. Check its screen. If it shows an error, run both commands again with the same names"),
            Self::Failed(reason) => reason.into(),
        }
    }

    /// What this device learns once the connection is gone.
    fn from_closed(connection: &Connection) -> Self {
        let Some(ConnectionError::ApplicationClosed(close)) = connection.close_reason() else {
            return Self::Lost;
        };
        match u32::try_from(u64::from(close.error_code)) {
            Ok(CANCELLED) => Self::OtherCancelled,
            Ok(EXPIRED) => Self::Expired,
            Ok(WRONG_CODE) => Self::WrongCode,
            Ok(FAILED) => Self::OtherFailed,
            _ => Self::Lost,
        }
    }
}

// Close codes. A device sends any but the first only if it has not saved the
// other one.
const DONE: u32 = 0;
const CANCELLED: u32 = 0x20;
const EXPIRED: u32 = 0x21;
const WRONG_CODE: u32 = 0x22;
const FAILED: u32 = 0x23;

/// Ends the connection, and tells the other device why if that helps it.
fn close(connection: &Connection, result: Result<bool>) {
    let code = match result {
        Err(Ending::Cancelled | Ending::CancelledLate) => CANCELLED,
        Err(Ending::Expired) => EXPIRED,
        Err(Ending::WrongCode) => WRONG_CODE,
        Err(Ending::Conflict | Ending::NotSaved | Ending::Failed(_)) => FAILED,
        _ => DONE,
    };
    connection.close(code.into(), b"");
}

impl From<&'static str> for Ending {
    fn from(reason: &'static str) -> Self {
        Self::Failed(reason)
    }
}

impl From<discovery::Error> for Ending {
    fn from(error: discovery::Error) -> Self {
        match error {
            discovery::Error::NotFound | discovery::Error::Unsupported => Self::NotFound,
            discovery::Error::Conflict => Self::Ambiguous,
            discovery::Error::Blocked => Self::Blocked,
            discovery::Error::Taken | discovery::Error::Network => Self::Failed(
                "could not use this network. Check the connection and any address given with --bind or host run --session",
            ),
        }
    }
}

impl From<exchange::Error> for Ending {
    fn from(error: exchange::Error) -> Self {
        match error {
            exchange::Error::WrongCode => Self::WrongCode,
            exchange::Error::Rejected | exchange::Error::Random => Self::Lost,
        }
    }
}

/// The person at this device.
pub trait Operator: Send {
    /// Shows the words and returns whether the operator says that they are the
    /// same on both devices. Nothing that was typed earlier may answer this.
    fn compare(&mut self, words: [&str; 3]) -> impl Future<Output = bool> + Send;

    /// Returns once the operator gives up. This can be dropped and called again.
    fn cancelled(&mut self) -> impl Future<Output = ()> + Send;

    /// Says that the host was found but does not answer yet. An attempt calls
    /// this at most once.
    fn unanswered(&mut self) {}
}

/// What this device remembers. Every change has to survive a restart by the time
/// a call returns.
pub trait Store: Send {
    /// Uses up one of the attempts that this device allows.
    fn count(&mut self) -> Result<()>;

    /// Fails if the key or its name conflicts with a saved device.
    fn check(&mut self, key: &[u8; 32]) -> Result<()>;

    /// Saves the device and returns whether it was already there.
    fn save(&mut self, key: &[u8; 32]) -> Result<bool>;
}

fn validate(name: &str) -> Checked<()> {
    if !(1..=32).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(
            "use 1 to 32 letters, digits, hyphens, underscores, or periods for the device name",
        );
    }
    // A code in the wrong place. Do not repeat it.
    let mut digits = name.bytes().filter(u8::is_ascii_digit);
    if digits.next() == Some(b'0')
        && digits.count() == 9
        && !name.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return Err(
            "that looks like a pairing code and not like a device name. Enter a code only when Portchime asks for it",
        );
    }
    Ok(())
}

/// The single stream of an attempt.
pub(crate) struct Link {
    pub connection: Connection,
    pub send: SendStream,
    pub recv: RecvStream,
}

/// Reads one complete frame. Dropping this can lose a part of it.
pub(crate) async fn read(connection: &Connection, recv: &mut RecvStream) -> Result<Frame> {
    let mut length = [0; 2];
    let lost = |_| Ending::from_closed(connection);
    recv.read_exact(&mut length).await.map_err(lost)?;
    let size = usize::from(u16::from_be_bytes(length));
    if size > MAX_PAYLOAD {
        return Err(Ending::Lost);
    }
    let mut frame = Zeroizing::new(vec![0; 2 + size]);
    frame[..2].copy_from_slice(&length);
    recv.read_exact(&mut frame[2..]).await.map_err(lost)?;
    Ok(frame)
}

/// Sends one frame. Without the limit, a device that stops reading could hold up
/// this one for as long as it keeps the connection alive.
async fn write(connection: &Connection, send: &mut SendStream, frame: &[u8]) -> Result<()> {
    timeout(STEP, send.write_all(frame))
        .await
        .map_err(|_| Ending::Lost)?
        .map_err(|_| Ending::from_closed(connection))
}

impl Link {
    pub fn channel(&self, local: EndpointId) -> Result<Channel> {
        let mut binding = [0; 32];
        self.connection
            .export_keying_material(&mut binding, EXPORTER, b"")
            .map_err(|_| Ending::Lost)?;
        Ok(Channel {
            local: *local.as_bytes(),
            remote: *self.connection.remote_id().as_bytes(),
            binding,
        })
    }

    /// Sends a frame and continues until both devices can show the words.
    pub async fn exchange(
        &mut self,
        mut exchange: Exchange,
        mut frame: Frame,
    ) -> Result<Comparison> {
        loop {
            write(&self.connection, &mut self.send, &frame).await?;
            let reply = timeout(STEP, read(&self.connection, &mut self.recv))
                .await
                .map_err(|_| Ending::Lost)??;
            // One step takes about 40 ms, which must not hold up the connection.
            let step = tokio::task::spawn_blocking(move || exchange.receive(&reply))
                .await
                .map_err(|_| Ending::Lost)??;
            match step {
                Step::Reply(next, reply) => (exchange, frame) = (next, reply),
                Step::Compare(comparison, last) => {
                    if let Some(last) = last {
                        write(&self.connection, &mut self.send, &last).await?;
                    }
                    return Ok(comparison);
                }
            }
        }
    }

    /// Collects both approvals until `limit`. The joining device sends its own
    /// right away. The host gets its own back, to send once it has saved the
    /// other device.
    async fn approve(
        &mut self,
        mut comparison: Comparison,
        host: bool,
        operator: &mut impl Operator,
        limit: impl Future<Output = ()>,
    ) -> Result<(Approved, Option<Frame>)> {
        let words = comparison.words();
        let mut other = pin!(read(&self.connection, &mut self.recv));
        let mut limit = pin!(limit);
        let mut received = false;
        {
            let mut answer = pin!(operator.compare(words));
            loop {
                tokio::select! {
                    biased;
                    () = &mut limit => return Err(Ending::Expired),
                    vote = &mut other, if !received => {
                        comparison = comparison.receive(&vote?)?;
                        received = true;
                    }
                    _ = self.connection.closed(), if received => {
                        return Err(Ending::from_closed(&self.connection));
                    }
                    same = &mut answer => {
                        if !same {
                            return Err(Ending::Cancelled);
                        }
                        break;
                    }
                }
            }
        }
        let (mut comparison, vote) = comparison.approve()?;
        let vote = if host {
            Some(vote)
        } else {
            // The host cannot use an approval that is only partly sent, so
            // stopping here still means that nothing was saved.
            let sent = write(&self.connection, &mut self.send, &vote);
            unless_cancelled(operator, sent).await?;
            None
        };
        if !received {
            // From here on, only the host knows whether it has saved this device,
            // unless it says why it closed the connection.
            let late = |ending| match ending {
                Ending::Lost if !host => Ending::LostLate,
                Ending::Cancelled if !host => Ending::CancelledLate,
                other => other,
            };
            let vote = tokio::select! {
                biased;
                vote = other => vote,
                () = operator.cancelled() => Err(Ending::Cancelled),
                () = limit => Err(if host { Ending::Expired } else { Ending::Lost }),
            };
            comparison = vote
                .and_then(|vote| Ok(comparison.receive(&vote)?))
                .map_err(late)?;
        }
        Ok((comparison.finish()?, vote))
    }

    /// Saves the other device, says so, and waits for it to do the same.
    async fn save(
        &mut self,
        (approved, vote): (Approved, Option<Frame>),
        operator: &mut impl Operator,
        store: &mut impl Store,
    ) -> Result<bool> {
        let known = store.save(&approved.peer())?;
        let (saved, receipt) = approved.saved();
        let mut confirmed = false;
        let finish = async {
            if let Some(vote) = vote {
                write(&self.connection, &mut self.send, &vote).await?;
            }
            write(&self.connection, &mut self.send, &receipt).await?;
            self.send.finish().map_err(|_| Ending::Lost)?;
            saved.confirm(&read(&self.connection, &mut self.recv).await?)?;
            confirmed = matches!(self.recv.read(&mut [0]).await, Ok(None));
            // Closing the connection could still discard the receipt on its way.
            let _ = self.send.stopped().await;
            Ok::<_, Ending>(())
        };
        tokio::select! {
            biased;
            _ = timeout(CONFIRM, finish) => {}
            () = async { operator.cancelled().await; sleep(GRACE).await } => {}
        }
        if !confirmed {
            return Err(Ending::Unconfirmed);
        }
        Ok(known)
    }
}

/// Stops `work` once the operator gives up. Use this only for work that asks the
/// operator nothing and saves nothing.
async fn unless_cancelled<T>(
    operator: &mut impl Operator,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        () = operator.cancelled() => Err(Ending::Cancelled),
        result = work => result,
    }
}

/// Connects to the host that was found. If it is silent, this tries again until
/// `patience` runs out, which is safe because only a claim uses up the code.
///
/// When a terminal app other than Terminal first uses the local network, macOS
/// asks the operator and refuses packets from that app until it has an answer
/// (Apple's technical note TN3179). This can happen on either device, and the
/// joining one only sees a host that does not answer.
async fn reach(
    bind: IpAddr,
    offer: &Offer,
    patience: Duration,
    operator: &mut impl Operator,
) -> Result<(EndpointId, Client, Connection)> {
    let host = EndpointId::from_bytes(&offer.listing.key).map_err(|_| Ending::Lost)?;
    let started = Instant::now();
    let mut told = false;
    loop {
        let key = SecretKey::generate();
        let local = key.public();
        let connect = Client::connect(key, (bind, 0).into(), host, offer.address);
        match unless_cancelled(operator, async { Ok(connect.await) }).await? {
            Ok((client, connection)) => return Ok((local, client, connection)),
            Err(transport::Error::TimedOut) if started.elapsed() < patience => {}
            Err(transport::Error::TimedOut) if told => return Err(Ending::NoAnswer),
            // The host refused, or it fell silent right after it had answered.
            Err(_) => return Err(Ending::Lost),
        }
        if !told {
            operator.unanswered();
            told = true;
        }
    }
}

/// Uses a code with the host that was found for it. Returns whether that host
/// was already saved.
async fn claim(
    identity: &SecretKey,
    bind: IpAddr,
    (code, offer): (Code, Offer),
    (window, patience): (Duration, Duration),
    store: &mut impl Store,
    operator: &mut impl Operator,
) -> Result<bool> {
    let (local, client, connection) = reach(bind, &offer, patience, operator).await?;
    let open = async {
        let opened = timeout(STEP, connection.open_bi()).await;
        opened
            .map_err(|_| Ending::Lost)?
            .map_err(|_| Ending::from_closed(&connection))
    };
    let result = match unless_cancelled(operator, open).await {
        Ok((send, recv)) => {
            let mut link = Link {
                connection: connection.clone(),
                send,
                recv,
            };
            let (own, code) = ((local, identity), (code, offer));
            let result = guest(&mut link, own, code, window, store, operator).await;
            // Close the connection before the stream, whose end says nothing.
            close(&connection, result);
            result
        }
        Err(ending) => {
            close(&connection, Err(ending));
            Err(ending)
        }
    };
    client.close().await;
    result
}

/// The joining device's side, on the one connection that carries it.
async fn guest(
    link: &mut Link,
    (local, identity): (EndpointId, &SecretKey),
    (code, offer): (Code, Offer),
    window: Duration,
    store: &mut impl Store,
    operator: &mut impl Operator,
) -> Result<bool> {
    let seed = Zeroizing::new(identity.to_bytes());
    let (exchange, frame) = Exchange::join(code, &offer.listing, link.channel(local)?, seed)?;
    // Sending the claim is what uses up the code.
    store.count()?;
    let comparison = unless_cancelled(operator, link.exchange(exchange, frame)).await?;
    store.check(&comparison.peer())?;
    // The host ends the attempt when the time is up. This one only matters if the
    // host never does, so it leaves the decision to the host's clock.
    let limit = sleep(window + STEP);
    let approved = link.approve(comparison, false, operator, limit).await?;
    let saved = link.save(approved, operator, store).await;
    saved.map_err(|ending| match ending {
        // The host saved this device before it sent its approval.
        Ending::Failed(_) | Ending::Conflict => Ending::NotSaved,
        other => other,
    })
}

/// Joins with an identity and a store that the caller owns. `address` is the one
/// that the host shows with its code.
#[cfg(feature = "client")]
pub async fn join_with_identity(
    identity: SecretKey,
    name: &str,
    code: &str,
    address: SocketAddr,
    mut store: impl Store,
    mut operator: impl Operator,
) -> Result<bool> {
    validate(name)?;
    let code = Code::parse(code).ok_or("invalid code")?;
    let bind = crate::client::source(address).ok_or(Ending::NotFound)?;
    let ask = async { Ok(discovery::ask(bind, code.number(), address).await?) };
    let offer = unless_cancelled(&mut operator, ask).await?;
    let (store, operator) = (&mut store, &mut operator);
    // The host has just answered, so there is nothing to wait for.
    let limits = (WINDOW, Duration::ZERO);
    claim(&identity, bind, (code, offer), limits, store, operator).await
}

#[cfg(all(test, feature = "desktop"))]
mod tests {
    use std::collections::HashSet;

    use tokio::net::UdpSocket;
    use tokio::sync::watch;

    use super::*;
    use crate::enrollment::Listing;
    use crate::transport::pairing::Listener;

    const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

    /// Allows the local network once the command says that the host is silent.
    struct Person {
        told: usize,
        allow: watch::Sender<bool>,
        gives_up: Duration,
    }

    impl Person {
        fn new(gives_up: u64) -> Self {
            Self {
                told: 0,
                allow: watch::Sender::new(false),
                gives_up: Duration::from_secs(gives_up),
            }
        }
    }

    impl Operator for Person {
        async fn compare(&mut self, _: [&str; 3]) -> bool {
            unreachable!()
        }

        async fn cancelled(&mut self) {
            sleep(self.gives_up).await;
        }

        fn unanswered(&mut self) {
            self.told += 1;
            self.allow.send_replace(true);
        }
    }

    /// Passes packets on between two devices, but loses all of them until they are
    /// allowed.
    async fn relay(socket: UdpSocket, host: SocketAddr, allowed: watch::Receiver<bool>) {
        let (mut packet, mut guest) = (vec![0; 65536], None);
        loop {
            let (size, from) = socket.recv_from(&mut packet).await.unwrap();
            let to = if from == host {
                guest
            } else {
                guest = Some(from);
                Some(host)
            };
            if let Some(to) = to.filter(|_| *allowed.borrow()) {
                socket.send_to(&packet[..size], to).await.unwrap();
            }
        }
    }

    fn offer(host: EndpointId, address: SocketAddr) -> Offer {
        let listing = Listing {
            number: *b"074",
            id: [1; 16],
            expiry: 0,
            key: *host.as_bytes(),
        };
        Offer { listing, address }
    }

    /// Joins a host that never answers. Returns how that ended, how often the
    /// operator heard about it, and the number of tries.
    async fn ignored(patience: u64, mut person: Person) -> (Option<Ending>, usize, usize) {
        let socket = UdpSocket::bind(LOCAL).await.unwrap();
        let offer = offer(SecretKey::generate().public(), socket.local_addr().unwrap());
        // Every try uses a new port.
        let mut ports = HashSet::new();
        let receives = async {
            loop {
                ports.insert(socket.recv_from(&mut [0; 2048]).await.unwrap().1);
            }
        };
        let patience = Duration::from_secs(patience);
        let ending = tokio::select! {
            reached = reach(LOCAL.ip(), &offer, patience, &mut person) => reached.err(),
            () = receives => unreachable!(),
        };
        (ending, person.told, ports.len())
    }

    #[tokio::test]
    async fn a_silent_host_is_tried_again_until_it_answers() {
        let key = SecretKey::generate();
        let mut host = Listener::bind(key.clone(), LOCAL).await.unwrap();
        let socket = UdpSocket::bind(LOCAL).await.unwrap();
        let offer = offer(key.public(), socket.local_addr().unwrap());
        let mut person = Person::new(300);
        tokio::spawn(relay(socket, host.address(), person.allow.subscribe()));
        let accepts = tokio::spawn(async move { host.accept().await.map(|c| (c, host)) });
        let patience = Duration::from_secs(60);
        let reached = reach(LOCAL.ip(), &offer, patience, &mut person).await;
        let (local, client, _connection) = reached.ok().unwrap();
        let (accepted, _host) = accepts.await.unwrap().ok().unwrap();
        assert!(accepted.remote_id() == local);
        assert_eq!(person.told, 1);
        client.close().await;
    }

    #[tokio::test]
    async fn a_host_that_never_answers_ends_the_attempt_once_the_time_is_up() {
        // A try takes about ten seconds, so there are three in this time. A slow
        // computer can lose one of them.
        let (ending, told, tries) = ignored(25, Person::new(300)).await;
        assert_eq!((ending, told), (Some(Ending::NoAnswer), 1));
        assert!(tries > 1);
    }

    #[tokio::test]
    async fn a_host_that_has_just_answered_gets_a_single_try() {
        let ended = ignored(0, Person::new(300)).await;
        assert_eq!(ended, (Some(Ending::Lost), 0, 1));
    }

    #[tokio::test]
    async fn the_operator_can_give_up_on_a_silent_host() {
        let ended = ignored(60, Person::new(1)).await;
        assert_eq!(ended, (Some(Ending::Cancelled), 0, 1));
    }

    #[tokio::test]
    async fn a_host_that_refuses_is_not_tried_again() {
        let key = SecretKey::generate();
        let mut host = Listener::bind(key.clone(), LOCAL).await.unwrap();
        host.stop_accepting().await;
        let offer = offer(key.public(), host.address());
        let mut person = Person::new(300);
        let reached = reach(LOCAL.ip(), &offer, Duration::from_secs(60), &mut person).await;
        assert_eq!((reached.err(), person.told), (Some(Ending::Lost), 0));
    }
}

#[cfg(all(test, feature = "desktop", feature = "client"))]
mod portable_tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use tokio::io::AsyncWriteExt;

    use super::profile::{APPROVE, CODE, ENDED, PAIRED, Request, WORDS};
    use super::*;
    use crate::policy::Policy;
    use crate::state::{Profile, State, UNCONFIGURED};

    const IP: [u8; 4] = [127, 0, 0, 1];

    struct Host {
        server: Server,
        request: Request,
        _dir: tempfile::TempDir,
    }

    impl Host {
        fn invite(key: SecretKey) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("db");
            std::fs::File::create_new(&path).unwrap();
            let mut state = State::open(&path).unwrap();
            let profile = Profile {
                id: "a".repeat(32),
                public_key: *key.public().as_bytes(),
            };
            state
                .initialize(dir.path(), UNCONFIGURED.as_ref(), &profile)
                .unwrap();
            state.prepare_unconfigured().unwrap();
            let mut server = Server::new(key, state);
            let (request, mut command) = std::os::unix::net::UnixStream::pair().unwrap();
            command.write_all(b"\x05phone\x00").unwrap();
            server.invite(request, Some(IP.into()));
            command.set_nonblocking(true).unwrap();
            let request = Request {
                stream: tokio::net::UnixStream::from_std(command).unwrap(),
                received: Zeroizing::default(),
            };
            Self {
                server,
                request,
                _dir: dir,
            }
        }

        async fn reports(&mut self, tag: u8) -> Zeroizing<String> {
            assert!(self.request.ready().await);
            let (reported, text) = self.request.take().unwrap();
            assert_eq!(reported, tag, "{}", *text);
            text
        }
    }

    /// The app's identity, store, and screen.
    struct Phone {
        allowed: bool,
        saves: bool,
        host: Arc<Policy>,
        calls: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Store for Phone {
        fn count(&mut self) -> Result<()> {
            self.calls.lock().unwrap().push("count");
            self.allowed.then_some(()).ok_or(Ending::Limit(1))
        }

        fn check(&mut self, _: &[u8; 32]) -> Result<()> {
            self.calls.lock().unwrap().push("check");
            Ok(())
        }

        fn save(&mut self, _: &[u8; 32]) -> Result<bool> {
            // The host has already saved the phone by the time that it approves.
            assert!(
                self.host
                    .lock()
                    .unwrap()
                    .state
                    .peer("phone")
                    .unwrap()
                    .is_some()
            );
            self.calls.lock().unwrap().push("save");
            self.saves.then_some(false).ok_or(Ending::Failed("storage"))
        }
    }

    struct Approves;

    impl Operator for Approves {
        async fn compare(&mut self, words: [&str; 3]) -> bool {
            words.iter().all(|word| !word.is_empty())
        }

        async fn cancelled(&mut self) {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn caller_storage_controls_the_completion_report() {
        let limit = Duration::from_secs(20);
        for (allowed, saves) in [(false, true), (true, false), (true, true)] {
            timeout(limit, async {
                let mut host = Host::invite(SecretKey::generate());
                let shown = host.reports(CODE).await;
                let (code, address) = shown.split_at(12);
                let calls = Arc::default();
                let phone = Phone {
                    allowed,
                    saves,
                    host: host.server.state.clone(),
                    calls: Arc::clone(&calls),
                };
                let key = SecretKey::generate();
                let address = address.parse().unwrap();
                let joined = join_with_identity(key, "mac", code, address, phone, Approves);
                if !allowed {
                    // Without an attempt of its own, the phone does not use up the code.
                    assert_eq!(joined.await, Err(Ending::Limit(1)));
                    let wait = timeout(Duration::from_millis(100), host.request.ready());
                    assert!(wait.await.is_err());
                    assert_eq!(*calls.lock().unwrap(), ["count"]);
                    return;
                }
                let approves = async {
                    host.reports(WORDS).await;
                    host.request.stream.write_u8(APPROVE).await.unwrap();
                    host.reports(if saves { PAIRED } else { ENDED }).await
                };
                let (joined, report) = tokio::join!(joined, approves);
                assert_eq!(*calls.lock().unwrap(), ["count", "check", "save"]);
                if saves {
                    assert_eq!(joined, Ok(false));
                } else {
                    assert_eq!(joined, Err(Ending::NotSaved));
                    assert_eq!(*report, Ending::Unconfirmed.text("phone"));
                }
            })
            .await
            .unwrap();
        }
    }
}
