//! Finds the host that shows a code, through Bonjour or an address that the
//! operator types.
//!
//! Only the three public digits leave the joining device. The host publishes
//! the listing and one address, and never a device name, a permanent key, or a
//! service.
//!
//! Anyone on the network can publish, ask, and answer. A stranger can stop an
//! attempt by publishing a second offer with the same digits, or waste a guess
//! by publishing the only one. Everything else that arrives is ignored.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, Interval, sleep, timeout_at};

use super::{Listing, VERSION};
use crate::transport::valid_ip;

#[cfg(all(feature = "desktop", target_os = "macos"))]
mod bonjour;
#[cfg(feature = "desktop")]
mod network;
#[cfg(all(test, feature = "desktop"))]
mod tests;

#[cfg(feature = "desktop")]
pub(crate) use network::Network;

/// How long a search takes to report that nothing was found. macOS sends its
/// query at the start, after about one second, and after about four. Wi-Fi can
/// lose a packet or hold it back for a device that saves power, so this leaves
/// time for an answer to the third query.
const PATIENCE: Duration = Duration::from_secs(6);
/// How long a search continues after the first answer. This includes the second
/// query, in case the first answer of another host was lost.
const SETTLE: Duration = Duration::from_millis(1500);
/// How often to send a question to a typed address.
const AGAIN: Duration = Duration::from_millis(500);
/// How long to wait before using a socket again that has just failed.
const PAUSE: Duration = Duration::from_millis(100);

pub(crate) type Result<T> = std::result::Result<T, Error>;

// Only macOS has every one of these errors.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// No host answered for these digits in time.
    NotFound,
    /// More than one offer has these digits, so the code must not be used.
    Conflict,
    /// Another host on this network already uses these digits.
    Taken,
    /// macOS does not allow this program to use the local network.
    Blocked,
    /// Bonjour is not available on this system or network, so an address is
    /// needed.
    Unsupported,
    /// The network or the address cannot be used.
    Network,
}

/// Where a listing says that the host accepts one pairing connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    pub listing: Listing,
    pub address: SocketAddr,
}

impl Offer {
    /// The length with an IPv6 address.
    const MAX: usize = Listing::LEN + 1 + 16 + 2;

    #[cfg(feature = "desktop")]
    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.listing.encode().to_vec();
        match self.address.ip() {
            IpAddr::V4(ip) => {
                bytes.push(4);
                bytes.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                bytes.push(6);
                bytes.extend(ip.octets());
            }
        }
        bytes.extend(self.address.port().to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (listing, route) = bytes.split_first_chunk()?;
        let (route, port) = route.split_last_chunk()?;
        let ip = match route {
            [4, ip @ ..] => IpAddr::from(<[u8; 4]>::try_from(ip).ok()?),
            [6, ip @ ..] => IpAddr::from(<[u8; 16]>::try_from(ip).ok()?),
            _ => return None,
        };
        let address = SocketAddr::new(ip, u16::from_be_bytes(*port));
        if address.port() == 0 || !usable(address) {
            return None;
        }
        Some(Self {
            listing: Listing::decode(listing)?,
            address,
        })
    }
}

/// Whether another device can use this address. A link-local IPv6 address needs
/// the name of an interface, which differs between the two devices.
fn usable(address: SocketAddr) -> bool {
    valid_ip(address) && !matches!(address.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
}

/// The addresses that a listing on the network may lead to. Without this, a
/// stranger could send the joining device to any address on the Internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scope {
    address: IpAddr,
    mask: IpAddr,
}

impl Scope {
    /// Every address of the same kind.
    fn any(address: IpAddr) -> Self {
        let mask = match address {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        Self { address, mask }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, self.mask, ip) {
            (IpAddr::V4(local), IpAddr::V4(mask), IpAddr::V4(ip)) => local & mask == ip & mask,
            (IpAddr::V6(local), IpAddr::V6(mask), IpAddr::V6(ip)) => local & mask == ip & mask,
            _ => false,
        }
    }
}

/// What a search has received. This keeps a single offer regardless of how many
/// arrive, because a second one is only evidence of a conflict.
#[derive(Clone, Copy)]
struct Answers {
    number: [u8; 3],
    scope: Scope,
    offer: Option<Offer>,
    conflict: bool,
}

impl Answers {
    fn new(number: [u8; 3], scope: Scope) -> Self {
        Self {
            number,
            scope,
            offer: None,
            conflict: false,
        }
    }

    fn add(&mut self, record: &[u8]) {
        let Some(offer) = Offer::decode(record) else {
            return;
        };
        if offer.listing.number != self.number || !self.scope.contains(offer.address.ip()) {
            return;
        }
        let first = *self.offer.get_or_insert(offer);
        self.conflict |= first != offer;
    }
}

/// Where a search gets its answers.
trait Source {
    /// Waits for something to arrive, valid or not. The search can stop waiting
    /// at any time and call this again without losing an answer.
    fn next(&mut self) -> impl Future<Output = Answers> + Send;

    /// Whether macOS has refused access so far.
    fn blocked(&self) -> bool;
}

/// Waits for the first offer, and then for another one that contradicts it.
async fn search(mut source: impl Source) -> Result<Offer> {
    let mut found = None;
    let mut deadline = Instant::now() + PATIENCE;
    while let Ok(answers) = timeout_at(deadline, source.next()).await {
        let Some(offer) = answers.offer else {
            continue;
        };
        if answers.conflict || found.is_some_and(|first| first != offer) {
            return Err(Error::Conflict);
        }
        if found.replace(offer).is_none() {
            deadline = Instant::now() + SETTLE;
        }
    }
    match found {
        Some(offer) => Ok(offer),
        None if source.blocked() => Err(Error::Blocked),
        None => Err(Error::NotFound),
    }
}

/// Asks a typed address for the offer with these digits. The padding makes a
/// question as long as the longest answer. As such, nobody can use the host to
/// send someone else more traffic than they send themselves.
fn question(number: [u8; 3]) -> [u8; Offer::MAX] {
    let mut packet = [0; Offer::MAX];
    packet[0] = VERSION;
    packet[1..4].copy_from_slice(&number);
    packet
}

/// Sends one answer for each valid question. This needs no limit on the rate or
/// per device, because an answer costs the network no more than its question. A
/// shared limit would let a stranger use it up and silence the host.
#[cfg(feature = "desktop")]
async fn answer(socket: &UdpSocket, offer: &Offer) -> std::convert::Infallible {
    let question = question(offer.listing.number);
    let answer = offer.encode();
    // One more byte shows that a packet is too long.
    let mut packet = [0; Offer::MAX + 1];
    loop {
        match socket.recv_from(&mut packet).await {
            Ok((length, from)) if packet[..length] == question => {
                // The sender's address can be forged, so a failure to reach it
                // says nothing about this socket.
                let _ = socket.send_to(&answer, from).await;
            }
            Ok(_) => {}
            // The other device can still find the host through Bonjour.
            Err(_) => sleep(PAUSE).await,
        }
    }
}

/// Repeats a question to one address until the search ends.
struct Lookup {
    socket: UdpSocket,
    question: [u8; Offer::MAX],
    answers: Answers,
    again: Interval,
    blocked: bool,
}

impl Source for Lookup {
    async fn next(&mut self) -> Answers {
        let mut packet = [0; Offer::MAX + 1];
        loop {
            tokio::select! {
                _ = self.again.tick() => {
                    let sent = self.socket.send(&self.question).await;
                    self.blocked &= sent.is_err_and(|error| unreachable(&error));
                }
                received = self.socket.recv(&mut packet) => match received {
                    Ok(length) => {
                        self.answers.add(&packet[..length]);
                        return self.answers;
                    }
                    // For example, nothing uses this port yet.
                    Err(_) => sleep(PAUSE).await,
                }
            }
        }
    }

    fn blocked(&self) -> bool {
        self.blocked
    }
}

/// macOS blocks local network access with the same error that it returns for an
/// address where no device responds.
fn unreachable(error: &io::Error) -> bool {
    cfg!(target_os = "macos") && error.kind() == io::ErrorKind::HostUnreachable
}

/// Asks the host at an address that the operator typed. The phone uses this too,
/// so it must not depend on `Network`.
///
/// Only trust `Blocked` if no earlier search in this attempt returned
/// `NotFound`. After an address fails to respond, macOS returns the same error
/// for it for 20 seconds, so entering a wrong address twice also ends here.
pub(crate) async fn ask(bind: IpAddr, number: [u8; 3], address: SocketAddr) -> Result<Offer> {
    if address.port() == 0
        || !usable(address)
        || bind.is_ipv4() != address.is_ipv4()
        || bind.is_loopback() != address.ip().is_loopback()
    {
        return Err(Error::Network);
    }
    let socket = UdpSocket::bind((bind, 0))
        .await
        .map_err(|_| Error::Network)?;
    // The system then discards packets from any other address.
    socket.connect(address).await.map_err(|error| {
        if unreachable(&error) {
            Error::Blocked
        } else {
            Error::Network
        }
    })?;
    let mut offer = search(Lookup {
        socket,
        question: question(number),
        answers: Answers::new(number, Scope::any(address.ip())),
        again: tokio::time::interval(AGAIN),
        // Access is blocked only if no question can be sent.
        blocked: true,
    })
    .await?;
    // The operator has already chosen the address, so only the port matters. The
    // host can have a different address on its own network, as it does for the
    // Android emulator.
    offer.address.set_ip(address.ip());
    Ok(offer)
}

/// Repeats a request to Bonjour whenever it ends. Any device can end a
/// registration by answering for the same name, the system service can restart,
/// and macOS can refuse access while it is still asking the operator.
#[cfg(all(feature = "desktop", target_os = "macos"))]
struct Repeat<T> {
    begin: Box<dyn Fn() -> Result<bonjour::Request<T>> + Send>,
    request: Option<bonjour::Request<T>>,
    // Kept here so that a caller that polls this again does not start over.
    next: Instant,
}

#[cfg(all(feature = "desktop", target_os = "macos"))]
impl<T: Copy> Repeat<T> {
    const INTERVAL: Duration = Duration::from_secs(1);

    fn new(begin: impl Fn() -> Result<bonjour::Request<T>> + Send + 'static) -> Self {
        Self {
            begin: Box::new(begin),
            request: None,
            next: Instant::now(),
        }
    }

    /// Returns each reply. After an error, the next call makes a new request.
    async fn next(&mut self) -> Result<T> {
        let request = match &mut self.request {
            Some(request) => request,
            none => {
                tokio::time::sleep_until(self.next).await;
                self.next = Instant::now() + Self::INTERVAL;
                none.insert((self.begin)()?)
            }
        };
        let reply = request.next().await;
        if reply.is_err() {
            self.request = None;
        }
        reply
    }
}

/// Publishes one offer until it is dropped.
#[cfg(feature = "desktop")]
pub(crate) struct Announcement {
    socket: UdpSocket,
    address: SocketAddr,
    offer: Offer,
    #[cfg(target_os = "macos")]
    registration: Option<Repeat<()>>,
}

#[cfg(feature = "desktop")]
impl Announcement {
    /// Returns once other devices can find the offer, which takes about a second
    /// on a real network. `Taken` means that the caller should choose another
    /// code, so do this before showing one.
    ///
    /// Without Bonjour, only the typed address works. That is always the case on
    /// Linux and on a VPN, and also if Bonjour does not respond in time.
    pub async fn start(network: &Network, offer: Offer) -> Result<Self> {
        if offer.address.ip() != network.address || offer.address.port() == 0 {
            return Err(Error::Network);
        }
        let socket = UdpSocket::bind((network.address, 0))
            .await
            .map_err(|_| Error::Network)?;
        let address = socket.local_addr().map_err(|_| Error::Network)?;
        Ok(Self {
            socket,
            address,
            offer,
            #[cfg(target_os = "macos")]
            registration: match network.bonjour {
                Some((interface, _)) => Some(register(interface, offer).await?),
                None => None,
            },
        })
    }

    /// The address to type on the other device if it cannot find this one.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Answers typed addresses, and publishes the offer again if Bonjour stops.
    /// Poll this for as long as the code is valid. Nothing that arrives from the
    /// network ends it. It returns only once macOS blocks access.
    pub async fn serve(&mut self) -> Error {
        let answers = answer(&self.socket, &self.offer);
        #[cfg(target_os = "macos")]
        if let Some(registration) = &mut self.registration {
            let blocked = async {
                while registration.next().await != Err(Error::Blocked) {}
                Error::Blocked
            };
            return tokio::select! {
                never = answers => match never {},
                error = blocked => error,
            };
        }
        match answers.await {}
    }
}

#[cfg(all(feature = "desktop", target_os = "macos"))]
async fn register(interface: u32, offer: Offer) -> Result<Repeat<()>> {
    let mut registration = Repeat::new(move || bonjour::register(interface, &offer));
    let deadline = Instant::now() + PATIENCE;
    let mut blocked = false;
    while let Ok(reply) = timeout_at(deadline, registration.next()).await {
        match reply {
            Ok(()) => return Ok(registration),
            Err(Error::Taken) => return Err(Error::Taken),
            Err(error) => blocked = error == Error::Blocked,
        }
    }
    if blocked {
        return Err(Error::Blocked);
    }
    Ok(registration)
}

#[cfg(all(feature = "desktop", target_os = "macos"))]
struct Query {
    request: Repeat<Answers>,
    blocked: bool,
}

#[cfg(all(feature = "desktop", target_os = "macos"))]
impl Source for Query {
    async fn next(&mut self) -> Answers {
        loop {
            match self.request.next().await {
                Ok(answers) => return answers,
                Err(error) => self.blocked = error == Error::Blocked,
            }
        }
    }

    fn blocked(&self) -> bool {
        self.blocked
    }
}

/// Searches one network for the host that shows these public digits.
#[cfg(all(feature = "desktop", target_os = "macos"))]
pub(crate) async fn find(network: &Network, number: [u8; 3]) -> Result<Offer> {
    let (interface, scope) = network.bonjour.ok_or(Error::Unsupported)?;
    let answers = Answers::new(number, scope);
    search(Query {
        request: Repeat::new(move || bonjour::query(interface, answers)),
        blocked: false,
    })
    .await
}

/// Always `Unsupported`, because Bonjour is part of macOS.
#[cfg(all(feature = "desktop", not(target_os = "macos")))]
pub(crate) async fn find(_network: &Network, _number: [u8; 3]) -> Result<Offer> {
    Err(Error::Unsupported)
}
