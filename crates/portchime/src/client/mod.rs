//! Sessions pinned to the host key in a protected client profile.

#[cfg(feature = "client")]
mod portable;
#[cfg(feature = "client")]
pub use portable::{Failure, Portable};

use std::collections::HashSet;
#[cfg(feature = "desktop")]
use std::fs::{File, TryLockError};
use std::io::ErrorKind;
#[cfg(feature = "desktop")]
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
#[cfg(feature = "desktop")]
use std::path::Path;
use std::pin::{Pin, pin};
#[cfg(feature = "desktop")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use iroh::endpoint::{Connection, ConnectionError};
use iroh::{EndpointId, SecretKey, TransportAddr};
use tokio::net::TcpStream;
#[cfg(feature = "desktop")]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinSet;
use tokio::time::{
    Instant, Interval, MissedTickBehavior, interval, sleep, sleep_until, timeout, timeout_at,
};

use crate::forward::{self, Error, Listener, Open};
use crate::protocol::session::{self, FULL, FrameError, ListReply, Status, UNPAIRED};
use crate::state::Result;
use crate::transport::{self, Endpoint, Route};

/// The host refused the service or no longer lists its grant.
pub const DENIED: &str = "access denied";
/// The host no longer has this device. Only pairing again can help.
pub const REMOVED: &str =
    "the host no longer recognizes this device. Pair the two devices again to restore access";
const BAD_ROUTE: &str = "invalid route. Check --route and --bind";
const RELAY_OFFLINE: &str =
    "could not reach the relay. Check its address and this computer's network connection";
const HOST_FULL: &str =
    "too many sessions from this device. Close another forward or try again in 30 seconds";
#[cfg(feature = "desktop")]
const SHARED_RELAY: &str = "another forward from this profile is using a relay. Stop it, then open both services in one command with --also";
#[cfg(feature = "desktop")]
const UNLOCKABLE: &str = "could not lock the relay for this profile. Check the --profile directory";
const INVALID: &str = "invalid service list";
const INTERRUPTED: &str = "session interrupted. Check the route and start a new session";
const LISTENER: &str = "loopback listener interrupted";
const SESSION_LIMIT: &str = "session limit reached";
const UNAVAILABLE: &str = "requested loopback port unavailable";

const FIRST_DELAY: Duration = Duration::from_millis(250);
// The last failed attempt, the wait after it, and a successful one have to fit
// in the 30 seconds that a forward may take once the network is back.
const LONGEST_DELAY: Duration = Duration::from_secs(5);
// Registering with the relay can take 10 seconds of this on a slow network.
const ATTEMPT: Duration = Duration::from_secs(20);
const PROBE: Duration = Duration::from_secs(5);
const DRAIN: Duration = Duration::from_secs(10);
const CLOSE: Duration = Duration::from_secs(1);

/// Where to look for the paired host. The pinned key decides whether it is the host.
#[derive(Clone, PartialEq, Eq)]
pub enum Reach {
    Direct(SocketAddr),
    Relay(iroh::RelayUrl),
}

impl From<SocketAddr> for Reach {
    fn from(address: SocketAddr) -> Self {
        Self::Direct(address)
    }
}

/// What a caller needs to display a running forward.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The session works. Repeats when it moves between a relay and a direct path.
    Connected { relayed: bool },
    /// The session is gone, and a new one is being attempted.
    Connecting,
    /// An attempt failed, and the next one follows after a pause.
    Offline,
    /// One application connection ended early, or with `SessionLimit`, the
    /// whole session is about to be replaced.
    Failed(Error),
    /// The host no longer grants this service. The others continue.
    Revoked(Open),
}

pub(crate) struct Session {
    pub endpoint: Endpoint,
    pub connection: Connection,
    pub host: EndpointId,
}

impl Session {
    // The host frees this session's place at once if the notice arrives. When
    // the route is gone, waiting for an acknowledgement only delays the rest.
    async fn close(self) {
        let _ = timeout(CLOSE, self.endpoint.close()).await;
    }

    /// Whether a network change took a direct session's local address away. A
    /// relayed session continues without one, because Iroh reconnects to the
    /// relay. It gets a current address for a direct path when it is replaced.
    fn moved(&self) -> bool {
        match self.endpoint.address() {
            TransportAddr::Ip(local) => !available(local.ip()),
            _ => false,
        }
    }

    /// Resolves each name to its current grant and reserves the ports.
    pub(crate) async fn begin(
        &self,
        services: &[(String, SocketAddr)],
    ) -> Result<Vec<(Open, Listener)>> {
        // Avoid advertising a stale listener. Each TCP connection still needs
        // its own host authorization, including connections accepted after List.
        let entries = catalog(&self.connection).await?;
        let find = |name| entries.iter().find(|(_, n)| n == name).ok_or(DENIED);
        let selectors: Vec<_> = services
            .iter()
            .map(|(n, _)| find(n))
            .collect::<Result<_>>()?;
        std::iter::zip(selectors, services)
            .map(|((selector, _), (_, listen))| Ok((*selector, fixed_listener(*listen)?)))
            .collect()
    }
}

/// Everything needed to reach the host again. The key and the pin are read
/// once, because a reconnect must not depend on a Keychain that locks during
/// sleep or on the profile lock, which another forward can hold.
pub(crate) struct Dialer {
    pub key: SecretKey,
    pub host: EndpointId,
    pub bind: IpAddr,
    pub reach: Reach,
}

impl Dialer {
    #[cfg(feature = "desktop")]
    fn load(directory: &Path, label: &str, bind: IpAddr, reach: Reach) -> Result<Self> {
        if let Reach::Direct(route) = reach
            && (bind.is_ipv4() != route.is_ipv4() || bind.is_loopback() != route.ip().is_loopback())
        {
            return Err(
                "use --bind with a local address matching the route's IP family and loopback scope",
            );
        }
        let (key, host) = crate::host::client_keys(directory, label)?;
        Ok(Self {
            key,
            host,
            bind,
            reach,
        })
    }

    async fn connect(&self, bind: IpAddr) -> Result<Session> {
        let local = SocketAddr::from((bind, 0));
        let (route, address) = match &self.reach {
            Reach::Direct(route) => (Route::Direct(local), TransportAddr::Ip(*route)),
            Reach::Relay(relay) => (
                Route::Anywhere {
                    bind: (!bind.is_loopback()).then_some(local),
                    relay: relay.clone(),
                },
                TransportAddr::Relay(relay.clone()),
            ),
        };
        let endpoint = Endpoint::bind(self.key.clone(), self.host, route)
            .await
            .map_err(|error| match error {
                transport::Error::InvalidRoute => BAD_ROUTE,
                transport::Error::RelayUnavailable => RELAY_OFFLINE,
                _ => "could not bind client endpoint. Check --bind",
            })?;
        match endpoint.connect(address).await {
            Ok(connection) => Ok(Session {
                endpoint,
                connection,
                host: self.host,
            }),
            Err(error) => {
                let _ = timeout(CLOSE, endpoint.close()).await;
                Err(match error {
                    transport::Error::InvalidRoute => BAD_ROUTE,
                    _ => "could not connect to the paired host. Check the route and pairing",
                })
            }
        }
    }

    pub async fn reconnect(&self) -> Result<Session> {
        self.connect(self.current_address()).await
    }

    /// The requested local address, or a stand-in when a network change took
    /// it away. Without one, a relay session continues on the relay alone.
    fn current_address(&self) -> IpAddr {
        if available(self.bind) {
            return self.bind;
        }
        // Reserved for documentation, so only the default route can match.
        let elsewhere: IpAddr = match self.bind {
            IpAddr::V4(_) => Ipv4Addr::new(192, 0, 2, 1).into(),
            IpAddr::V6(_) => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
        };
        match self.reach {
            Reach::Direct(route) => source(route).unwrap_or(self.bind),
            Reach::Relay(_) => source((elsewhere, 9).into()).unwrap_or(Ipv4Addr::LOCALHOST.into()),
        }
    }
}

/// Whether an interface on this computer still has the address.
fn available(address: IpAddr) -> bool {
    #[cfg(all(test, feature = "desktop"))]
    if tests::GONE.get() == Some(address) {
        return false;
    }
    UdpSocket::bind((address, 0)).is_ok()
}

/// The local address the system would use to reach this one. Connecting a UDP
/// socket looks up the route and sends nothing.
pub(crate) fn source(remote: SocketAddr) -> Option<IpAddr> {
    let any: IpAddr = match remote {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect(remote).ok()?;
    let local = socket.local_addr().ok()?;
    (transport::valid_ip(local) && local.ip().is_loopback() == remote.ip().is_loopback())
        .then_some(local.ip())
}

/// A relay delivers only to the newest connection with a given device key, so
/// two forwards would keep disconnecting each other. The system releases this
/// lock when the process ends, however it ends.
#[cfg(feature = "desktop")]
fn relay_lock(directory: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(directory.join("relay.lock"))
        .map_err(|_| UNLOCKABLE)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(SHARED_RELAY),
        Err(TryLockError::Error(_)) => Err(UNLOCKABLE),
    }
}

/// Prints the events of the `open` command.
#[cfg(feature = "desktop")]
fn console(names: Vec<(Open, String)>) -> impl Fn(Event) {
    let online = AtomicBool::new(true);
    move |event| {
        if let Some(line) = line(event, &online, &names) {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    }
}

/// Scripts match these lines.
#[cfg(feature = "desktop")]
fn line(event: Event, online: &AtomicBool, names: &[(Open, String)]) -> Option<String> {
    Some(match event {
        Event::Connected { .. } if !online.swap(true, Ordering::Relaxed) => "Reconnected.".into(),
        Event::Connecting if online.swap(false, Ordering::Relaxed) => {
            "Connection lost. Reconnecting.".into()
        }
        Event::Connected { .. } | Event::Connecting | Event::Offline => return None,
        Event::Revoked(selector) => {
            let name = names.iter().find(|(id, _)| *id == selector);
            let name = name.map_or("a service", |(_, name)| name);
            format!("Access to {name} was removed. The other services are still open.")
        }
        Event::Failed(Error::Denied) => "Host refused Open on the active session.".into(),
        Event::Failed(Error::SessionLimit) => {
            "Session limit reached. Existing transfers can finish before a new session starts."
                .into()
        }
        Event::Failed(error) => format!("error: {error}"),
    })
}

/// Notices that this process stopped running for a while, as it does when the
/// computer sleeps. The monotonic clock behind every timeout stands still
/// during sleep, so only the wall clock shows how long it took.
struct Wake {
    timer: Interval,
    last: SystemTime,
}

impl Wake {
    const TICK: Duration = Duration::from_secs(2);

    fn new() -> Self {
        let mut timer = interval(Self::TICK);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            timer,
            last: wall_clock(),
        }
    }

    /// Resolves every two seconds, with true after a gap. Setting the clock
    /// forward looks the same and costs one extra check of the session.
    async fn tick(&mut self) -> bool {
        self.timer.tick().await;
        let now = wall_clock();
        let gap = now.duration_since(self.last).unwrap_or_default();
        self.last = now;
        gap > Self::TICK * 3
    }
}

fn wall_clock() -> SystemTime {
    #[cfg(all(test, feature = "desktop"))]
    return SystemTime::now() + tests::SLEPT.get();
    #[cfg(not(all(test, feature = "desktop")))]
    SystemTime::now()
}

/// One service's local listener. It outlives the sessions that serve it.
struct Port {
    selector: Open,
    listener: Listener,
    retry: Retry,
}

impl Port {
    fn new((selector, listener): (Open, Listener)) -> Self {
        Self {
            selector,
            listener,
            retry: Retry::default(),
        }
    }

    async fn accept(&mut self) -> Result<TcpStream> {
        self.retry.accept(|| self.listener.accept()).await
    }
}

/// How often a listener has failed in a row. The count and the pause have to
/// survive cancellation, because activity on another port or in a transfer
/// restarts the wait for all of them.
#[derive(Default)]
struct Retry {
    failures: u32,
    after: Option<Instant>,
}

impl Retry {
    const PAUSE: Duration = Duration::from_millis(100);
    const LIMIT: u32 = 300;

    /// A shortage of file descriptors or memory leaves the connection queued,
    /// so retrying at once would spin. Most shortages end, and a broken
    /// listener never does.
    async fn accept<T, F: Future<Output = std::io::Result<T>>>(
        &mut self,
        mut next: impl FnMut() -> F,
    ) -> Result<T> {
        loop {
            if let Some(after) = self.after {
                sleep_until(after).await;
                self.after = None;
            }
            match next().await {
                Ok(socket) => {
                    self.failures = 0;
                    return Ok(socket);
                }
                Err(error) if error.kind() == ErrorKind::ConnectionAborted => {}
                Err(_) if self.failures < Self::LIMIT => {
                    self.failures += 1;
                    self.after = Some(Instant::now() + Self::PAUSE);
                }
                Err(_) => return Err(LISTENER),
            }
        }
    }
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

enum End {
    Stopped,
    Lost,
}

/// Keeps the local ports through a lost session, so an application that retries
/// finds them again and no other program can take them. Nothing is replayed.
/// Open application connections close, and each new one gets a new stream.
///
/// Every service shares the one session, and each selector may appear once. A
/// service ends when its grant is gone, whether that happened during a session
/// or between two. The last one to end returns its error.
pub(crate) async fn keep<D: Future<Output = Result<Session>>>(
    mut session: Session,
    services: Vec<(Open, Listener)>,
    dial: impl Fn() -> D,
    stop: impl Future,
    report: impl Fn(Event),
) -> Result<()> {
    let mut ports: Vec<Port> = services.into_iter().map(Port::new).collect();
    let mut stop = pin!(stop);
    let mut wake = Wake::new();
    let mut delay = FIRST_DELAY;
    loop {
        let started = Instant::now();
        let end = serve(&session, &mut ports, &mut wake, stop.as_mut(), &report).await;
        let end = end.and_then(|end| match closed_with(&session.connection, UNPAIRED) {
            true => Err(REMOVED),
            false => Ok(end),
        });
        if !matches!(end, Ok(End::Lost)) {
            session.close().await;
            return end.map(drop);
        }
        // A host that accepts sessions and drops them must not cause a tight loop.
        if started.elapsed() > Duration::from_secs(30) {
            delay = FIRST_DELAY;
        }
        let next = reconnect(
            session,
            &mut ports,
            &dial,
            &mut delay,
            &mut wake,
            stop.as_mut(),
            &report,
        );
        let Some(next) = next.await? else {
            return Ok(());
        };
        session = next;
    }
}

/// Runs every port on one session until it is lost or no grant is left.
async fn serve(
    session: &Session,
    ports: &mut Vec<Port>,
    wake: &mut Wake,
    mut stop: Pin<&mut impl Future>,
    report: &impl Fn(Event),
) -> Result<End> {
    let connection = &session.connection;
    let mut relayed = is_relayed(connection).unwrap_or_default();
    report(Event::Connected { relayed });
    let mut probe: Option<Boxed<'_, bool>> = None;
    let suspect = Notify::new();
    let watched = |event| {
        if event == Event::Failed(Error::TimedOut) {
            suspect.notify_one();
        }
        report(event);
    };
    let (halt, halted) = oneshot::channel::<()>();
    let mut running = pin!(run(
        connection,
        session.host,
        ports,
        Some(DRAIN),
        halted,
        watched
    ));
    let end = loop {
        tokio::select! {
            biased;
            _ = stop.as_mut() => break End::Stopped,
            result = running.as_mut() => return match result {
                Err(error @ (DENIED | LISTENER)) => Err(error),
                _ => Ok(End::Lost),
            },
            // Iroh takes up to 35 seconds to give up on a silent session. After
            // a sleep, all of that can still lie ahead.
            slept = wake.tick() => {
                if (slept || session.moved()) && probe.is_none() {
                    probe = Some(Box::pin(answers(connection)));
                }
                if let Some(now) = is_relayed(connection)
                    && now != relayed
                {
                    relayed = now;
                    report(Event::Connected { relayed });
                }
            }
            // The host answers every Open within ten seconds, even if the
            // service does not. A session that crashed with the host is silent.
            () = suspect.notified(), if probe.is_none() => {
                probe = Some(Box::pin(responds(connection)));
            }
            alive = async { probe.as_mut().unwrap().await }, if probe.is_some() => {
                probe = None;
                if !alive {
                    break End::Lost;
                }
            }
        }
    };
    // Close the accepted sockets before anything else happens to the ports.
    drop(halt);
    let _ = running.await;
    Ok(end)
}

/// Accepts connections on every port until the session ends. A session that
/// reaches its limit accepts nothing more but can finish its transfers. With a
/// time limit, the ports stay open and refuse connections meanwhile, because a
/// long transfer must not leave an application waiting. Without one, the ports
/// close and the transfers have as long as they need.
async fn run(
    connection: &Connection,
    host: EndpointId,
    ports: &mut Vec<Port>,
    drain: Option<Duration>,
    stop: impl Future,
    report: impl Fn(Event),
) -> Result<()> {
    let mut stop = pin!(stop);
    let mut deadline = pin!(sleep(Duration::ZERO));
    let mut retired = false;
    let mut conn_closed = false;
    let mut workers = JoinSet::new();
    let result = loop {
        let drained = retired && workers.is_empty();
        if drained && conn_closed {
            break Err(SESSION_LIMIT);
        }
        let retiring = tokio::select! {
            biased;
            _ = stop.as_mut() => break Ok(()),
            _ = connection.closed(), if !conn_closed => {
                conn_closed = true;
                if !retired && !forward::is_session_limit_close(connection) {
                    break Err(INTERRUPTED);
                }
                #[cfg(all(test, feature = "desktop"))]
                forward::test_hooks::on_client_budget_close_observed(connection.stable_id());
                // Keep polling existing workers so any transfer whose
                // final bytes and FIN are already buffered in QUIC can
                // finish writing to a paused local TCP application.
                true
            }
            Some(result) = workers.join_next(), if !workers.is_empty() => {
                match result {
                    Err(_) => break Err(INTERRUPTED),
                    Ok((_, Err(Error::SessionLimit))) => true,
                    Ok((selector, result)) => {
                        if let Err(error) = result {
                            report(Event::Failed(error));
                            if error == Error::Denied {
                                let open = ports.len();
                                ports.retain(|port| port.selector != selector);
                                if ports.is_empty() {
                                    break Err(DENIED);
                                }
                                // Several connections can report one revoke.
                                if ports.len() < open {
                                    report(Event::Revoked(selector));
                                }
                            }
                        }
                        forward::is_client_retired(connection)
                    }
                }
            }
            () = forward::wait_pending_acks(connection), if drained => {
                connection.close(forward::SESSION_BUDGET_CODE.into(), b"budget");
                true
            }
            () = deadline.as_mut(), if retired && drain.is_some() => break Err(SESSION_LIMIT),
            (selector, incoming) = accept_any(ports), if !ports.is_empty() => {
                let socket = match incoming {
                    Ok(socket) => socket,
                    Err(error) => break Err(error),
                };
                if retired || workers.len() >= forward::SESSION_CREDIT as usize {
                    drop(socket);
                    continue;
                }
                let connection = connection.clone();
                workers.spawn(async move {
                    let result = forward::forward(&connection, host, selector, socket).await;
                    (selector, result)
                });
                false
            }
        };
        // Say so as soon as the session stops accepting, even when only
        // acknowledgements remain and the exit may still be far off.
        if retiring && !retired {
            retired = true;
            match drain {
                Some(limit) => deadline.as_mut().reset(Instant::now() + limit),
                None => ports.clear(),
            }
            report(Event::Failed(Error::SessionLimit));
        }
    };
    workers.shutdown().await;
    result
}

/// Replaces a lost session, or returns None once stopped. Ports whose grant is
/// gone are removed.
async fn reconnect<D: Future<Output = Result<Session>>>(
    lost: Session,
    ports: &mut Vec<Port>,
    dial: impl Fn() -> D,
    delay: &mut Duration,
    wake: &mut Wake,
    mut stop: Pin<&mut impl Future>,
    report: &impl Fn(Event),
) -> Result<Option<Session>> {
    report(Event::Connecting);
    let mut lost = Some(lost);
    let (next, entries) = {
        // Fail fast so the application keeps its own retry schedule.
        let mut refuse = pin!(refuse(ports));
        loop {
            let (retry, pause) = (lost.is_none(), *delay);
            let attempt = async {
                if let Some(lost) = lost.take() {
                    lost.close().await;
                }
                sleep(pause).await;
                if retry {
                    report(Event::Connecting);
                }
                let deadline = Instant::now() + ATTEMPT;
                let next = timeout_at(deadline, dial()).await;
                let next = next.unwrap_or(Err(INTERRUPTED))?;
                let entries = timeout_at(deadline, catalog(&next.connection)).await;
                match entries.unwrap_or(Err(INTERRUPTED)) {
                    Ok(entries) => Ok((next, entries)),
                    // Otherwise the host keeps a place for this session.
                    Err(error) => {
                        next.close().await;
                        Err(error)
                    }
                }
            };
            let mut attempt = pin!(attempt);
            let result = loop {
                tokio::select! {
                    biased;
                    _ = stop.as_mut() => return Ok(None),
                    result = attempt.as_mut() => break Some(result),
                    error = refuse.as_mut() => return Err(error),
                    slept = wake.tick() => if slept { break None },
                }
            };
            match result {
                Some(Ok(next)) => break next,
                // A host that cannot read its grants also refuses to list them.
                // Only a list without the grant means that it is gone.
                Some(Err(error @ (REMOVED | BAD_ROUTE))) => return Err(error),
                Some(Err(_)) => {
                    report(Event::Offline);
                    *delay = (*delay * 2).min(LONGEST_DELAY);
                }
                // The attempt began on a network that may be gone.
                None => *delay = FIRST_DELAY,
            }
        }
    };
    let granted = |port: &Port| entries.iter().any(|(id, _)| *id == port.selector);
    if !ports.iter().any(granted) {
        next.close().await;
        return Err(DENIED);
    }
    for port in ports.extract_if(.., |port| !granted(port)) {
        report(Event::Revoked(port.selector));
    }
    Ok(Some(next))
}

async fn first<F: Future + Unpin>(futures: &mut [F]) -> F::Output {
    std::future::poll_fn(|cx| {
        let mut ready = futures.iter_mut().map(|future| Pin::new(future).poll(cx));
        ready.find(Poll::is_ready).unwrap_or(Poll::Pending)
    })
    .await
}

/// Resolves with the next application connection on any port.
async fn accept_any(ports: &mut [Port]) -> (Open, Result<TcpStream>) {
    let ready = ports
        .iter_mut()
        .enumerate()
        .map(|(index, port)| Box::pin(async move { (index, port.selector, port.accept().await) }));
    let (index, selector, result) = first(&mut ready.collect::<Vec<_>>()).await;
    // The lowest index wins when several are ready. Put this port last, so
    // that a busy application cannot keep the others waiting.
    ports.rotate_left(index + 1);
    (selector, result)
}

/// Closes every new application connection. Returns only if a listener breaks.
async fn refuse(ports: &mut [Port]) -> &'static str {
    loop {
        if let (_, Err(error)) = accept_any(ports).await {
            return error;
        }
    }
}

/// Any reply shows that the host still has the session.
async fn answers(connection: &Connection) -> bool {
    matches!(timeout(PROBE, next_page(connection, None)).await, Ok(Ok(_)))
}

/// Like `answers`, but any packet from the host counts too. A large transfer
/// through a slow relay can delay the reply on a session that works.
async fn responds(connection: &Connection) -> bool {
    let received = || connection.stats().udp_rx.datagrams;
    let before = received();
    answers(connection).await || received() > before
}

fn closed_with(connection: &Connection, code: u32) -> bool {
    matches!(
        connection.close_reason(),
        Some(ConnectionError::ApplicationClosed(close)) if close.error_code == code.into()
    )
}

/// None while no path is open, which is brief unless the session is ending.
fn is_relayed(connection: &Connection) -> Option<bool> {
    let paths = connection.paths();
    let selected = paths.iter().find(|path| path.is_selected());
    selected
        .or_else(|| paths.iter().next())
        .map(|path| path.is_relay())
}

/// One service on a connection that the test controls. The port closes when
/// the session reaches its limit.
#[cfg(all(test, feature = "desktop"))]
pub(crate) struct Forward {
    connection: Connection,
    host: EndpointId,
    selector: Open,
}

#[cfg(all(test, feature = "desktop"))]
impl Forward {
    pub(crate) async fn prepare(
        connection: Connection,
        host: EndpointId,
        selector: Open,
    ) -> Result<Self> {
        let entries = catalog(&connection).await?;
        entries
            .iter()
            .find(|(id, _)| *id == selector)
            .ok_or(DENIED)?;
        Ok(Self {
            connection,
            host,
            selector,
        })
    }

    pub(crate) async fn run(
        self,
        listener: Listener,
        stop: impl Future,
        report: impl Fn(Error),
    ) -> Result<()> {
        let mut ports = vec![Port::new((self.selector, listener))];
        let report = |event| {
            if let Event::Failed(error) = event {
                report(error);
            }
        };
        run(&self.connection, self.host, &mut ports, None, stop, report).await
    }
}

pub(crate) fn fixed_listener(address: SocketAddr) -> Result<Listener> {
    if address.port() == 0 || !address.ip().is_loopback() || !crate::transport::valid_ip(address) {
        return Err("use a loopback address with a fixed port");
    }
    let listener = Listener::bind(address).map_err(|_| UNAVAILABLE)?;
    if listener.local_addr().map_err(|_| UNAVAILABLE)? != address {
        return Err(UNAVAILABLE);
    }
    Ok(listener)
}

async fn next_page(connection: &Connection, after: Option<[u8; 16]>) -> Result<ListReply> {
    let (mut send, recv) = connection.open_bi().await.map_err(|_| INTERRUPTED)?;
    send.write_all(&session::list(after))
        .await
        .map_err(|_| INTERRUPTED)?;
    send.finish().map_err(|_| INTERRUPTED)?;
    ListReply::read(recv).await.map_err(|err| match err {
        FrameError::Interrupted => INTERRUPTED,
        _ => INVALID,
    })
}

async fn catalog(connection: &Connection) -> Result<Vec<(Open, String)>> {
    // The host completes the handshake before it can refuse the device.
    pages(connection).await.map_err(|error| {
        if closed_with(connection, UNPAIRED) {
            REMOVED
        } else if closed_with(connection, FULL) {
            HOST_FULL
        } else {
            error
        }
    })
}

async fn pages(connection: &Connection) -> Result<Vec<(Open, String)>> {
    const TIMED_OUT: &str = "service list timed out";
    timeout(Duration::from_secs(15), async {
        let mut entries = Vec::new();
        let mut grants = HashSet::new();
        let mut names = HashSet::new();
        let mut after = None;
        // Even the shortest YAML destination needs at least eight bytes
        // including its separator. Bound storage across all pages as well.
        let mut remaining = crate::MAX_CONFIG_BYTES;
        loop {
            let reply = timeout(Duration::from_secs(5), next_page(connection, after))
                .await
                .map_err(|_| TIMED_OUT)??;
            let (page, more) = match reply {
                ListReply::Entries(page, more) => (page, more),
                ListReply::Refused(Status::Denied) => return Err(DENIED),
                ListReply::Refused(Status::Busy) => return Err("host busy"),
                ListReply::Refused(_) => return Err(INVALID),
            };
            for (selector, name) in page {
                remaining = remaining.checked_sub(name.len() + 8).ok_or(INVALID)?;
                if after.is_some_and(|id| id >= selector.service)
                    || !grants.insert(selector.grant)
                    || !names.insert(name.clone())
                {
                    return Err(INVALID);
                }
                after = Some(selector.service);
                entries.push((selector, name));
            }
            if !more {
                return Ok(entries);
            }
        }
    })
    .await
    .map_err(|_| TIMED_OUT)?
}

/// Returns only the services advertised to this client on the supplied route.
#[cfg(feature = "desktop")]
pub async fn list(
    directory: &Path,
    label: &str,
    bind: IpAddr,
    reach: impl Into<Reach>,
) -> Result<Vec<(Open, String)>> {
    let dialer = Dialer::load(directory, label, bind, reach.into())?;
    let session = dialer.connect(bind).await?;
    let result = catalog(&session.connection).await;
    session.close().await;
    result
}

/// Runs a fixed loopback listener for each service until interrupted, over one
/// session that reconnects when it is lost. Each name selects a grant once, at
/// the start.
#[cfg(feature = "desktop")]
pub async fn open(
    directory: &Path,
    label: &str,
    bind: IpAddr,
    reach: impl Into<Reach>,
    services: &[(String, SocketAddr)],
) -> Result<()> {
    let mut unique = HashSet::new();
    if services.is_empty() || !services.iter().all(|(name, _)| unique.insert(name)) {
        return Err("name each service once");
    }
    let dialer = Dialer::load(directory, label, bind, reach.into())?;
    let _relay = match dialer.reach {
        Reach::Direct(_) => None,
        Reach::Relay(_) => Some(relay_lock(directory)?),
    };
    let session = dialer.connect(bind).await?;
    let forwards = match session.begin(services).await {
        Ok(forwards) => forwards,
        Err(error) => {
            session.close().await;
            return Err(error);
        }
    };
    let names = std::iter::zip(&forwards, services)
        .map(|((selector, _), (name, _))| (*selector, name.clone()))
        .collect();
    let mut stop = signal(SignalKind::interrupt()).map_err(|_| INTERRUPTED)?;
    let mut stdout = std::io::stdout();
    writeln!(stdout, "Listening.")
        .and_then(|()| stdout.flush())
        .map_err(|_| INTERRUPTED)?;
    let dial = || dialer.reconnect();
    keep(session, forwards, dial, stop.recv(), console(names)).await
}

#[cfg(all(test, feature = "desktop"))]
pub(crate) mod tests {
    use super::*;
    use iroh::SecretKey;
    use socket2::SockRef;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    thread_local! {
        /// Hides one local address, as after a move to another network.
        pub(crate) static GONE: std::cell::Cell<Option<IpAddr>> = const { std::cell::Cell::new(None) };
        /// Makes the wall clock run ahead of every timeout, as after a sleep.
        pub(crate) static SLEPT: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
    }

    /// Picks a port that `fixed_listener` can claim. On macOS that includes the
    /// wildcard, which fails if another user's process has a connection from
    /// the same port on any address. A port that is free on loopback can
    /// therefore still be refused.
    pub(crate) fn free_port(loopback: IpAddr) -> SocketAddr {
        let unused = || {
            let probe = std::net::TcpListener::bind((loopback, 0)).unwrap();
            probe.local_addr().unwrap()
        };
        std::iter::repeat_with(unused)
            .take(20)
            .find(|address| fixed_listener(*address).is_ok())
            .expect("no claimable port")
    }

    #[tokio::test]
    async fn listener_reuses_exact_port_after_sending_the_first_fin() {
        timeout(Duration::from_secs(5), check_fixed_ports())
            .await
            .unwrap();
    }

    #[test]
    fn incompatible_bind_is_rejected_before_profile_access() {
        for route in ["[::1]:1234", "192.0.2.2:1234"] {
            let error = Dialer::load(
                Path::new(""),
                "unused",
                "127.0.0.1".parse().unwrap(),
                Reach::Direct(route.parse().unwrap()),
            )
            .err()
            .unwrap();
            assert!(error.contains("--bind"));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn fixed_listener_respects_wildcard_reservations_without_connecting() {
        // Bind only. No service is exposed on any external interface.
        for (any, ip) in [("0.0.0.0", "127.0.0.1"), ("::", "::1")] {
            let address = free_port(ip.parse().unwrap());
            let reserved = if address.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            }
            .unwrap();
            reserved.set_reuseaddr(true).unwrap();
            let any = SocketAddr::new(any.parse().unwrap(), address.port());
            reserved.bind(any).unwrap();
            assert_eq!(fixed_listener(address).unwrap_err(), UNAVAILABLE);
            drop(reserved);
            assert!(fixed_listener(address).is_ok());
        }
    }

    async fn check_fixed_ports() {
        for invalid in ["127.0.0.1:0", "0.0.0.0:80", "[::1%2]:80"] {
            assert!(fixed_listener(invalid.parse().unwrap()).is_err());
        }
        for ip in ["127.0.0.1", "::1"] {
            let address = free_port(ip.parse().unwrap());
            let reserved = TcpListener::bind(address).await.unwrap();
            assert_eq!(fixed_listener(address).unwrap_err(), UNAVAILABLE);
            drop(reserved);
            let listener = fixed_listener(address).unwrap();
            assert_eq!(fixed_listener(address).unwrap_err(), UNAVAILABLE);
            let mut application = TcpStream::connect(address).await.unwrap();
            let mut accepted = listener.accept().await.unwrap();
            // Use the same orderly finish as a successful forward so that
            // the Portchime side enters TIME_WAIT.
            SockRef::from(&accepted).set_linger(None).unwrap();
            accepted.shutdown().await.unwrap();
            assert_eq!(application.read(&mut [0]).await.unwrap(), 0);
            application.shutdown().await.unwrap();
            assert_eq!(accepted.read(&mut [0]).await.unwrap(), 0);
            drop((application, accepted, listener));
            assert_eq!(
                fixed_listener(address).unwrap().local_addr().unwrap(),
                address
            );
        }
    }

    fn entry(id: u128) -> (Open, String) {
        (
            Open {
                service: id.to_be_bytes(),
                grant: (!id).to_be_bytes(),
            },
            format!("service{id}"),
        )
    }

    async fn reply(host: &Connection, after: Option<[u8; 16]>, payload: Vec<u8>) {
        let (mut send, mut recv) = host.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(21).await.unwrap(), session::list(after));
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }

    #[tokio::test]
    async fn list_continues_after_the_last_encoded_entry_and_rechecks_uniqueness() {
        timeout(Duration::from_secs(10), check_pages())
            .await
            .unwrap();
    }

    async fn check_pages() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let peer = a.public();
        let route = Route::Direct("127.0.0.1:0".parse().unwrap());
        let host = Endpoint::bind(a, b.public(), route.clone()).await.unwrap();
        let client = Endpoint::bind(b, peer, route).await.unwrap();
        let (caller, server) = tokio::join!(client.connect(host.address()), host.accept());
        let (caller, server) = (caller.unwrap(), server.unwrap());
        let entries: Vec<_> = (0..500).map(entry).collect();
        let first = session::page(&entries);
        assert!(first.len() <= 16 * 1024 + 5);
        assert_eq!(first.last(), Some(&1));
        let count = u16::from_be_bytes([first[5], first[6]]) as usize;
        let cursor = Some(entries[count - 1].0.service);
        let serve = async {
            reply(&server, None, first).await;
            reply(&server, cursor, session::page(&entries[count..])).await;
        };
        let (result, ()) = tokio::join!(catalog(&caller), serve);
        assert!(result.unwrap() == entries);

        let (first, name) = entry(10);
        for duplicate in [
            entry(9),
            (
                Open {
                    service: first.service,
                    ..entry(11).0
                },
                "other".into(),
            ),
            (
                Open {
                    grant: first.grant,
                    ..entry(11).0
                },
                "other".into(),
            ),
            (entry(11).0, name.clone()),
        ] {
            let mut initial = session::page(&[entry(10)]);
            *initial.last_mut().unwrap() = 1;
            let serve = async {
                reply(&server, None, initial).await;
                reply(&server, Some(first.service), session::page(&[duplicate])).await;
            };
            let (result, ()) = tokio::join!(catalog(&caller), serve);
            assert_eq!(result.err(), Some(INVALID));
        }
        let (result, ()) = tokio::join!(
            catalog(&caller),
            reply(&server, None, Status::Denied.encode().to_vec())
        );
        assert_eq!(result.err(), Some(DENIED));

        // Only a granted name may reach the bind step. A live listener makes
        // that step observable without starting a forward.
        let session = Session {
            endpoint: client,
            connection: caller,
            host: peer,
        };
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (name, expected) in [("service11", DENIED), ("service12", UNAVAILABLE)] {
            let services = [(name.to_owned(), occupied.local_addr().unwrap())];
            let (result, ()) = tokio::join!(
                session.begin(&services),
                reply(&server, None, session::page(&[entry(12)]))
            );
            assert_eq!(result.err(), Some(expected));
        }
    }

    #[tokio::test]
    async fn accept_waits_out_a_shortage_and_gives_up_on_a_broken_listener() {
        // Descriptor exhaustion (EMFILE) has the same number on macOS and Linux.
        let shortage = || std::io::Error::from_raw_os_error(24);
        let mut results = vec![
            Ok(7),
            Err(shortage()),
            Err(ErrorKind::ConnectionAborted.into()),
            Err(shortage()),
        ];
        let mut retry = Retry::default();
        let started = Instant::now();
        let next = || std::future::ready(results.pop().unwrap());
        assert_eq!(retry.accept(next).await, Ok(7));
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert_eq!(retry.failures, 0);

        // Activity elsewhere cancels the wait again and again.
        let mut attempts = 0;
        let mut broken = || {
            attempts += 1;
            std::future::ready(Err::<(), _>(ErrorKind::InvalidInput.into()))
        };
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(1) {
            let wait = retry.accept(&mut broken);
            assert!(timeout(Duration::from_millis(10), wait).await.is_err());
        }
        let failures = retry.failures;
        retry.failures = Retry::LIMIT;
        assert_eq!(retry.accept(&mut broken).await, Err(LISTENER));
        assert!(
            (5..15).contains(&failures),
            "{failures} failures in a second"
        );
        assert_eq!(attempts, failures + 1);
    }

    #[tokio::test]
    async fn a_busy_port_does_not_keep_the_others_waiting() {
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let mut ports: Vec<_> = (1..=3)
            .map(|id| Port::new((entry(id).0, Listener::bind(any).unwrap())))
            .collect();
        let mut applications = Vec::new();
        for port in &ports {
            for _ in 0..4 {
                let address = port.listener.local_addr().unwrap();
                applications.push(TcpStream::connect(address).await.unwrap());
            }
        }
        // Every port has a queue, and each of them is served in turn.
        for _ in 0..4 {
            let mut served = Vec::new();
            for _ in 0..3 {
                let (selector, socket) = accept_any(&mut ports).await;
                socket.unwrap();
                assert!(!served.contains(&selector.service));
                served.push(selector.service);
            }
        }
    }

    /// The host's endpoint has to outlive the connection it returns.
    async fn connected() -> (Session, Endpoint, Connection) {
        let (a, b) = (SecretKey::generate(), SecretKey::generate());
        let peer = a.public();
        let route = Route::Direct("127.0.0.1:0".parse().unwrap());
        let host = Endpoint::bind(a, b.public(), route.clone()).await.unwrap();
        let endpoint = Endpoint::bind(b, peer, route).await.unwrap();
        let (caller, server) = tokio::join!(endpoint.connect(host.address()), host.accept());
        let session = Session {
            endpoint,
            connection: caller.unwrap(),
            host: peer,
        };
        (session, host, server.unwrap())
    }

    // The host refuses List when it cannot read its grants. A revoked grant is
    // simply absent from the list.
    #[tokio::test]
    async fn a_refused_list_does_not_end_the_forward() {
        let (session, _first, lost) = connected().await;
        let (refusing, _second, refuses) = connected().await;
        let (working, _third, lists) = connected().await;
        let next = std::cell::RefCell::new(vec![working, refusing]);
        let dial = || std::future::ready(Ok(next.borrow_mut().pop().unwrap()));
        let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let events = std::cell::RefCell::new(Vec::new());
        let report = |event| events.borrow_mut().push(event);
        let host = async {
            lost.close(1u32.into(), b"stopped");
            reply(&refuses, None, Status::Denied.encode().to_vec()).await;
            reply(&lists, None, session::page(&[entry(1)])).await;
            while events.borrow().last() != Some(&Event::Connected { relayed: false }) {
                sleep(Duration::from_millis(5)).await;
            }
            stop.send(()).unwrap();
        };
        let services = vec![(entry(1).0, listener)];
        let (result, ()) = tokio::join!(keep(session, services, dial, stopped, report), host);
        assert_eq!(result, Ok(()));
        assert!(events.borrow().contains(&Event::Offline));
    }

    #[tokio::test]
    async fn a_slow_host_still_responds_and_a_missing_one_does_not() {
        let (session, _host, server) = connected().await;
        let caller = &session.connection;
        // It acknowledges the request and never replies to it.
        assert!(!answers(caller).await);
        assert!(responds(caller).await);
        server.close(0u32.into(), b"");
        caller.closed().await;
        assert!(!responds(caller).await);
    }

    #[test]
    fn only_one_forward_can_use_a_relay_and_its_end_releases_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let held = relay_lock(dir.path()).unwrap();
        assert_eq!(relay_lock(dir.path()).err(), Some(SHARED_RELAY));
        drop(held);
        drop(relay_lock(dir.path()).unwrap());
        let link = dir.path().join("link");
        std::fs::create_dir(&link).unwrap();
        std::os::unix::fs::symlink(dir.path().join("relay.lock"), link.join("relay.lock")).unwrap();
        assert!(relay_lock(&link).is_err());
    }

    #[test]
    fn a_reconnect_replaces_only_a_local_address_that_is_gone() {
        let dialer = |bind: &str, reach: Reach| Dialer {
            key: SecretKey::generate(),
            host: SecretKey::generate().public(),
            bind: bind.parse().unwrap(),
            reach,
        };
        let local = Reach::Direct("127.0.0.1:9".parse().unwrap());
        let relay = || Reach::Relay("https://relay.invalid".parse().unwrap());
        let current = |bind, reach| dialer(bind, reach).current_address();
        let loopback = IpAddr::from(Ipv4Addr::LOCALHOST);
        assert_eq!(current("127.0.0.1", local.clone()), loopback);
        assert_eq!(current("127.0.0.1", relay()), loopback);
        // An address that no interface has. The route decides the replacement.
        assert_eq!(current("192.0.2.7", local), loopback);
        let replacement = current("192.0.2.7", relay());
        assert_ne!(replacement, "192.0.2.7".parse::<IpAddr>().unwrap());
        assert!(!replacement.is_unspecified());
    }

    #[test]
    fn console_lines_match_the_ones_that_scripts_expect() {
        let (web, name) = entry(1);
        let (online, names) = (AtomicBool::new(true), [(web, name)]);
        let print = |event| line(event, &online, &names).unwrap_or_default();
        let connected = Event::Connected { relayed: true };
        assert_eq!(print(connected), "");
        assert_eq!(print(Event::Connecting), "Connection lost. Reconnecting.");
        assert_eq!(print(Event::Offline), "");
        assert_eq!(print(Event::Connecting), "");
        assert_eq!(print(connected), "Reconnected.");
        assert_eq!(print(Event::Connected { relayed: false }), "");
        for (error, expected) in [
            (Error::Interrupted, "error: forward interrupted"),
            (Error::Denied, "Host refused Open on the active session."),
        ] {
            assert_eq!(print(Event::Failed(error)), expected);
        }
        assert_eq!(
            print(Event::Revoked(web)),
            "Access to service1 was removed. The other services are still open."
        );
    }

    #[tokio::test]
    async fn each_service_is_named_once() {
        let port = |port| SocketAddr::from(([127, 0, 0, 1], port));
        for services in [
            vec![],
            vec![("web".into(), port(1)), ("web".into(), port(2))],
        ] {
            let bind = Ipv4Addr::LOCALHOST.into();
            let result = open(Path::new(""), "unused", bind, port(9), &services).await;
            assert_eq!(result, Err("name each service once"));
        }
    }
}
