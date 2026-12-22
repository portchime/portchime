//! Loopback TCP forwarding over admitted sessions. The unpublished lab's
//! single in-memory Service is independent of the desktop policy owner.

#[cfg(feature = "desktop")]
pub(crate) mod desktop;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::task::Poll;
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{Connection, ReadError, RecvStream, SendStream, Side, WeakConnectionHandle};
use rustls::NamedGroup;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

pub use crate::protocol::session::Open;
use crate::{
    parse_services,
    protocol::session::{FrameError, Status},
    transport::{SESSION, negotiated_group},
};

const CONTROL: Duration = Duration::from_secs(5);
const DIAL: Duration = Duration::from_secs(5);
const BUFFER: usize = 16 * 1024;
const PEER_FORWARDS: usize = 32;
const CONNECTIONS: usize = 4;
pub(crate) const SESSION_BUDGET_CODE: u32 = 2;

/// Hard cap on the stop-notification registrations of one QUIC connection.
/// noq 1.7 keeps an entry in `conn.stopped` for any stream that ends in a
/// local reset or receives a stop before registration. Every registration
/// first reserves one of these entries, so permanent charges, live transfers,
/// and unacknowledged finishes together never exceed the cap.
pub const STOP_BUDGET: usize = 1024;

/// Permanent charges at which a connection retires. A charge is conservative.
/// It counts every entry whose removal Portchime could not confirm, including
/// the rare one that noq had just removed. A transfer that can still return
/// its entry never retires the connection. The margin gives transfers that are
/// already open room to finish. Without it, one long transfer could hold the
/// last entry and refuse every open without a restart instruction.
pub const STOP_RETIRE: usize = STOP_BUDGET - SESSION_CREDIT as usize;

/// Only admitted forwarding sessions receive this many QUIC streams. noq 1.7
/// can withhold five of 40 freed credits until a sixth stream is released.
/// Even then, 32 forwards and a request for a Busy reply must fit.
pub const SESSION_CREDIT: u32 = 40;
const _: () = assert!((SESSION_CREDIT - SESSION_CREDIT / 8) as usize > PEER_FORWARDS);

/// The two registration limits of one connection, separate so that tests can
/// choose each one independently.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StopLimits {
    pub(crate) cap: usize,
    pub(crate) retire_at: usize,
}

impl StopLimits {
    pub(crate) const PRODUCTION: Self = Self {
        cap: STOP_BUDGET,
        retire_at: STOP_RETIRE,
    };
}

#[cfg(test)]
pub(crate) const fn stops(cap: usize, retire_at: usize) -> StopLimits {
    StopLimits { cap, retire_at }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Invalid,
    Denied,
    Unavailable,
    Busy,
    Interrupted,
    TimedOut,
    SessionLimit,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid service or session frame",
            Self::Denied => "access denied",
            Self::Unavailable => "service unavailable",
            Self::Busy => "forwarding capacity reached",
            Self::Interrupted => "forward interrupted",
            Self::TimedOut => "open timed out",
            Self::SessionLimit => "session limit reached",
        })
    }
}

impl std::error::Error for Error {}

fn admitted(connection: &Connection, side: Side, expected: EndpointId) -> bool {
    connection.side() == side
        && connection.remote_id() == expected
        && connection.alpn() == SESSION
        && negotiated_group(connection) == Some(NamedGroup::X25519MLKEM768)
}

fn local_ip(address: SocketAddr) -> bool {
    address.ip().is_loopback() && !matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0)
}

fn loopback(address: SocketAddr) -> bool {
    local_ip(address) && address.port() != 0
}

fn tcp_socket(address: SocketAddr) -> std::io::Result<TcpSocket> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_zero_linger()?;
    Ok(socket)
}

/// A loopback listener that protects accepted sockets before dispatch.
#[derive(Debug)]
pub struct Listener(TcpListener);

impl Listener {
    /// Port zero requests an ephemeral port in the lab.
    pub fn bind(address: SocketAddr) -> std::io::Result<Self> {
        if !local_ip(address) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let socket = tcp_socket(address)?;
        // Allow a fixed port to be rebound after an orderly close leaves
        // accepted connections in TIME_WAIT. Never share a live listener.
        if address.port() != 0 {
            socket.set_reuseaddr(true)?;
        }
        // On macOS SO_REUSEADDR can shadow a wildcard reservation. Bind
        // the wildcard without listening while claiming the exact address.
        // A connect probe would create an accept in another application.
        #[cfg(target_os = "macos")]
        let _reservation = if address.port() != 0 {
            let reservation = tcp_socket(address)?;
            reservation.set_reuseaddr(true)?;
            let any = match address {
                SocketAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
                SocketAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
            };
            reservation.bind(SocketAddr::new(any, address.port()))?;
            Some(reservation)
        } else {
            None
        };
        socket.bind(address)?;
        let listener = socket.listen(1024)?;
        if !loopback(listener.local_addr()?) {
            return Err(std::io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(Self(listener))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub async fn accept(&self) -> std::io::Result<TcpStream> {
        let (socket, _) = self.0.accept().await?;
        // On macOS an accepted socket can report 120 seconds of linger even
        // though the listener requested zero. Rearm before yielding the socket.
        // An application that reset in the accept queue can cause EINVAL
        // here. Fail this socket without taking down a working listener.
        socket
            .set_zero_linger()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e))?;
        Ok(socket)
    }
}

// The target can accept before Tokio polls connect a second time. The
// socket must already be abortive if the stream is cancelled in that gap.
async fn dial(target: SocketAddr) -> std::io::Result<TcpStream> {
    tcp_socket(target)?.connect(target).await
}

// A killed process cannot run Drop. Keep reset-on-close in the kernel until
// the peer has finished its payload and all of it has been written to TCP.
struct TcpLeg {
    socket: TcpStream,
    // Dropped after `socket` so test observation sees the closed descriptor.
    #[cfg(all(test, feature = "desktop"))]
    _guard: test_hooks::LegGuard,
}

impl TcpLeg {
    fn new(socket: TcpStream, expected: Option<SocketAddr>) -> Result<Self, Error> {
        socket.set_zero_linger().map_err(|_| Error::Interrupted)?;
        let local = socket.local_addr().map_err(|_| Error::Interrupted)?;
        let remote = socket.peer_addr().map_err(|_| Error::Interrupted)?;
        if !loopback(local) || !loopback(remote) || expected.is_some_and(|target| target != remote)
        {
            return Err(Error::Invalid);
        }
        socket.set_nodelay(true).map_err(|_| Error::Interrupted)?;
        // A reset can be lost behind a closed TCP window. Probe the local
        // peer without imposing a read deadline on a healthy idle service.
        let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(5));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let keepalive = keepalive
            .with_interval(Duration::from_secs(2))
            .with_retries(3);
        SockRef::from(&socket)
            .set_tcp_keepalive(&keepalive)
            .map_err(|_| Error::Interrupted)?;
        #[cfg(all(test, feature = "desktop"))]
        test_hooks::configure_buffer(&socket, remote).map_err(|_| Error::Interrupted)?;
        Ok(Self {
            socket,
            #[cfg(all(test, feature = "desktop"))]
            _guard: test_hooks::LegGuard::open(local, remote),
        })
    }

    fn restore_close(socket: &TcpStream) -> std::io::Result<()> {
        SockRef::from(socket).set_linger(None)
    }
}

/// A single immutable grant. Share the same instance across all connections
/// so a second connection cannot bypass the peer's stream limit.
pub struct Service {
    peer: EndpointId,
    selector: Open,
    target: SocketAddr,
    connections: Semaphore,
    streams: Semaphore,
}

impl Service {
    /// Lab-only entry point. The controller must supply an authenticated peer and
    /// a single local catalog entry. This grant expires with the service instance.
    pub fn new(peer: EndpointId, selector: Open, catalog: &str) -> Result<Self, Error> {
        let services = parse_services(catalog).map_err(|_| Error::Invalid)?;
        let mut entries = services.into_iter();
        let (name, target) = entries.next().ok_or(Error::Invalid)?;
        if name.len() > 255 || entries.next().is_some() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            peer,
            selector,
            target,
            connections: Semaphore::new(CONNECTIONS),
            streams: Semaphore::new(PEER_FORWARDS),
        })
    }

    /// Serve a completed connection from [crate::transport::Endpoint::accept].
    /// The transport withholds stream credit until admission. A stream's 0-RTT
    /// flag records the handshake state at accept time, not when its data arrived.
    /// Dropping this future also cancels this connection's TCP workers.
    pub async fn serve(self: &Arc<Self>, connection: Connection) -> Result<(), Error> {
        self.serve_with_limits(connection, StopLimits::PRODUCTION)
            .await
    }

    async fn serve_with_limits(
        self: &Arc<Self>,
        connection: Connection,
        limits: StopLimits,
    ) -> Result<(), Error> {
        if !admitted(&connection, Side::Server, self.peer) {
            connection.close(1u32.into(), b"denied");
            return Err(Error::Denied);
        }
        // Claim exclusive serving ownership before enforcing the connection
        // limit so a duplicate `serve` on an already-active connection at
        // capacity returns `Busy` without closing the owner's transfers.
        let budget = connection_budget_with_limits(&connection, limits)?;
        let Some(serving) = budget.try_claim_serve() else {
            return Err(Error::Busy);
        };
        let Ok(_connection) = self.connections.try_acquire() else {
            connection.close(1u32.into(), b"busy");
            return Err(Error::Busy);
        };
        let service = self.clone();
        let peer = connection.remote_id();
        serve_claimed_connection(connection, budget, serving, move |mut stream| {
            let service = service.clone();
            async move {
                // Take the slot before reading, so that a stalled partial Open
                // still occupies one. Read the Open even without a slot, so
                // that Busy hides neither a denial nor a retired connection.
                match service.streams.try_acquire() {
                    Ok(_slot) => stream.handle_with_slot(peer, &service).await,
                    Err(_) => stream.handle_at_capacity(peer, &service).await,
                }
            }
        })
        .await
    }
}

#[cfg(feature = "desktop")]
async fn serve_connection_with_limits<F>(
    connection: Connection,
    dispatch: impl Fn(Stream) -> F,
    limits: StopLimits,
) -> Result<(), Error>
where
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    let budget = connection_budget_with_limits(&connection, limits)?;
    let Some(serving) = budget.try_claim_serve() else {
        return Err(Error::Busy);
    };
    serve_claimed_connection(connection, budget, serving, dispatch).await
}

async fn serve_claimed_connection<F>(
    connection: Connection,
    budget: Arc<RegistrationBudget>,
    _serving: ServeGuard,
    dispatch: impl Fn(Stream) -> F,
) -> Result<(), Error>
where
    F: Future<Output = Result<(), Error>> + Send + 'static,
{
    // Keep the transport's handshake and pairing limits independent of
    // forwarding. Extra credit admits a control reply, never a TCP dial.
    connection.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
    let mut workers = JoinSet::new();
    let mut violations = 0;
    let mut peer_retired = false;
    let outcome = loop {
        if peer_retired && workers.is_empty() {
            break Err(Error::SessionLimit);
        }
        tokio::select! {
            biased;
            result = workers.join_next(), if !workers.is_empty() => {
                match result {
                    Some(Ok(Err(Error::Invalid))) => {
                        violations += 1;
                        if violations >= 3 {
                            workers.shutdown().await;
                            connection.close(1u32.into(), b"invalid");
                            break Err(Error::Invalid);
                        }
                    }
                    Some(Err(_)) => break Err(Error::Interrupted),
                    _ => {}
                }
            }
            // Before retirement, so that an ordinary close keeps its own reason.
            _ = connection.closed(), if !peer_retired => {
                if is_session_limit_close(&connection) && !workers.is_empty() {
                    peer_retired = true;
                    #[cfg(all(test, feature = "desktop"))]
                    test_hooks::on_host_peer_retired(connection.remote_id());
                } else {
                    break Err(closed_error(&connection));
                }
            }
            // The remaining workers are still reading a request or refusing
            // one. None can be admitted now, so they must not delay the close.
            // Until then this loop keeps answering, because a peer that waits
            // for its last acknowledgement still needs its refusals.
            () = budget.drained(), if !peer_retired => {
                workers.shutdown().await;
                if connection.close_reason().is_some() {
                    break Err(closed_error(&connection));
                }
                connection.close(SESSION_BUDGET_CODE.into(), b"budget");
                break Err(Error::SessionLimit);
            }
            incoming = connection.accept_bi(), if !peer_retired && workers.len() < SESSION_CREDIT as usize => {
                // An error means that the connection has closed.
                let Ok((send, recv)) = incoming else {
                    continue;
                };
                workers.spawn(dispatch(Stream::new(send, recv, budget.clone())));
            }
        }
    };
    workers.shutdown().await;
    outcome
}

/// Forward one accepted loopback socket using a completed
/// [crate::transport::Endpoint::connect] connection. An interruption ends this
/// socket because replaying its bytes could repeat an application request.
/// Use [Listener] to protect the interval before this call. Passing a socket
/// from an ordinary listener leaves that interval unprotected. This function
/// arms the socket synchronously, including cancellation before its first poll.
pub fn forward(
    connection: &Connection,
    host: EndpointId,
    selector: Open,
    socket: TcpStream,
) -> impl Future<Output = Result<(), Error>> + '_ {
    let leg = TcpLeg::new(socket, None);
    async move {
        let socket = leg?;
        if !admitted(connection, Side::Client, host) {
            return Err(Error::Denied);
        }
        let budget = connection_budget(connection)?;
        // Reserve a registration before opening a QUIC stream so that a
        // refusal on this side never causes a dial on the host.
        let permit = budget.try_reserve()?;
        let mut stream = timeout(CONTROL, async {
            let (send, recv) = connection.open_bi().await.map_err(|err| match err {
                iroh::endpoint::ConnectionError::ApplicationClosed(close)
                    if close.error_code == SESSION_BUDGET_CODE.into() =>
                {
                    Error::SessionLimit
                }
                _ => Error::Interrupted,
            })?;
            let mut stream = Stream::new(send, recv, budget.clone());
            stream
                .send
                .write_all(&selector.encode())
                .await
                .map_err(|err| match err {
                    iroh::endpoint::WriteError::Stopped(code) => {
                        if code == SESSION_BUDGET_CODE.into() {
                            Error::SessionLimit
                        } else {
                            Error::Interrupted
                        }
                    }
                    iroh::endpoint::WriteError::ConnectionLost(
                        iroh::endpoint::ConnectionError::ApplicationClosed(close),
                    ) if close.error_code == SESSION_BUDGET_CODE.into() => Error::SessionLimit,
                    _ => Error::Interrupted,
                })?;
            Ok::<_, Error>(stream)
        })
        .await
        .map_err(|_| Error::TimedOut)??;
        // The host must have time for both the request and an authorized dial.
        match timeout(CONTROL + DIAL, Status::read(&mut stream.recv)).await {
            Err(_) => Err(Error::TimedOut),
            Ok(Err(FrameError::Interrupted)) => {
                // Prefer an observed stream reset code over any concurrent
                // connection close so an ordinary reset (code 1) is never
                // misclassified as budget exhaustion (code 2).
                match poll_now(pin!(stream.recv.received_reset())).await {
                    Poll::Ready(Ok(Some(code))) => {
                        if code == SESSION_BUDGET_CODE.into() {
                            Err(Error::SessionLimit)
                        } else {
                            Err(Error::Interrupted)
                        }
                    }
                    Poll::Ready(Err(iroh::endpoint::ResetError::ConnectionLost(
                        iroh::endpoint::ConnectionError::ApplicationClosed(close),
                    ))) if close.error_code == SESSION_BUDGET_CODE.into() => {
                        Err(Error::SessionLimit)
                    }
                    Poll::Ready(Ok(None) | Err(_)) | Poll::Pending => Err(Error::Interrupted),
                }
            }
            Ok(Err(FrameError::Invalid | FrameError::Unsupported)) | Ok(Ok(Status::Invalid)) => {
                Err(Error::Invalid)
            }
            Ok(Ok(Status::Denied)) => Err(Error::Denied),
            Ok(Ok(Status::Unavailable)) => Err(Error::Unavailable),
            Ok(Ok(Status::Busy)) => Err(Error::Busy),
            Ok(Ok(Status::Ok)) => {
                let watch = StopWatch::register(&stream.send, permit, budget).await?;
                stream.copy_with_watch(socket, watch).await
            }
        }
    }
}

// Poll once without waiting, for a check that must not delay its caller.
async fn poll_now<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

// Cancelling noq 1.7's received_reset() with data and FIN already buffered
// leaves a blocked reader registered after EOF. A zero-length chunk read
// waits for readability only when there are no bytes available. It consumes
// neither payload nor flow-control credit, and a reset discards buffered data.
async fn wait_for_receive_end(
    recv: &mut RecvStream,
    connection: &WeakConnectionHandle,
) -> Result<(), ReadError> {
    // A readable prefix can hide a connection error even after the reverse
    // FIN was acknowledged. Watch the close separately while that prefix lasts.
    let closed = async {
        match connection.closed().await {
            Some(close) => ReadError::ConnectionLost(close.reason),
            None => ReadError::ClosedStream,
        }
    };
    tokio::pin!(closed);
    while let Some(chunk) = recv.read_chunk(0).await? {
        if !chunk.is_empty() {
            return Err(ReadError::ClosedStream);
        }
        // Buffered data stays readable. Limit retries to 20 per second
        // while the dial or TCP write is blocked. Idle streams need no timer.
        tokio::select! {
            error = &mut closed => return Err(error),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    Ok(())
}

// Wait for the error that ends a local socket while nothing is reading it.
// That is the case after the local FIN, when the reverse half can wait on QUIC
// for as long as it likes, and while the upload is blocked by a remote reader
// that has paused. A reset would otherwise have no consumer and would hold the
// slot. Read readiness stays set in both cases and would spin, so wait for the
// error condition alone. A healthy peer never raises one, however long it
// stays silent. A peer that closes normally raises one only when its kernel
// resets a late write or stops tracking the closed socket. Linux reports the
// latter in reply to a keepalive probe from this leg.
//
// Reading the pending error clears it, so the caller must act on the result.
async fn socket_error(socket: &TcpStream) -> std::io::Error {
    // A caller's socket can also raise error readiness for its error queue, so
    // only a pending socket error ends the wait. Check for it inside async_io,
    // which clears the readiness that led to this check and nothing newer. A
    // reset that arrives in between still wakes the next wait.
    let error = socket.async_io(Interest::ERROR, || {
        SockRef::from(socket)
            .take_error()?
            .ok_or_else(|| std::io::ErrorKind::WouldBlock.into())
    });
    // The wait itself fails only when the runtime is shutting down.
    error.await.unwrap_or_else(|error| error)
}

// Linux reports a reset as EPIPE once it has the peer's FIN and this leg has
// not sent its own. It still returns the unread payload and that FIN after the
// error has been read. Every other error may follow a partial payload, which
// would end in a clean EOF if the socket were read further. That includes a
// Linux reset after both sides have sent a FIN, and every reset on macOS.
fn follows_fin(error: &std::io::Error) -> bool {
    cfg!(target_os = "linux") && error.kind() == std::io::ErrorKind::BrokenPipe
}

#[cfg(all(test, feature = "desktop"))]
pub(crate) mod test_hooks {
    use iroh::EndpointId;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, LazyLock, Mutex};
    use tokio::sync::Notify;

    pub(crate) type LegKey = (SocketAddr, SocketAddr);

    pub(crate) struct LegRecord {
        open: AtomicBool,
        blocked: AtomicBool,
        tcp_blocked: AtomicBool,
        tcp_bytes_written: AtomicUsize,
        epipe: AtomicBool,
        cancelled: AtomicBool,
    }

    impl LegRecord {
        fn new() -> Self {
            Self {
                open: AtomicBool::new(true),
                blocked: AtomicBool::new(false),
                tcp_blocked: AtomicBool::new(false),
                tcp_bytes_written: AtomicUsize::new(0),
                epipe: AtomicBool::new(false),
                cancelled: AtomicBool::new(false),
            }
        }

        pub(crate) fn on_write_blocked(&self) {
            if !self.blocked.swap(true, Ordering::SeqCst) {
                NOTIFY.notify_waiters();
            }
        }

        pub(crate) fn on_tcp_write_blocked(&self) {
            if !self.tcp_blocked.swap(true, Ordering::SeqCst) {
                NOTIFY.notify_waiters();
            }
        }

        pub(crate) fn on_tcp_bytes_written(&self, count: usize) {
            self.tcp_bytes_written.fetch_add(count, Ordering::SeqCst);
        }

        pub(crate) fn on_epipe_consumed(&self) {
            if !self.epipe.swap(true, Ordering::SeqCst) {
                NOTIFY.notify_waiters();
            }
        }

        pub(crate) fn on_cancelled(&self) {
            if !self.cancelled.swap(true, Ordering::SeqCst) {
                NOTIFY.notify_waiters();
            }
        }
    }

    static ACTIVE: LazyLock<Mutex<HashMap<LegKey, Arc<LegRecord>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static BUFFERS: LazyLock<Mutex<HashMap<SocketAddr, Buffer>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static HOST_PEER_RETIRED: LazyLock<Mutex<HashMap<EndpointId, usize>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static CLIENT_BUDGET_CLOSE: LazyLock<Mutex<HashMap<usize, usize>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static NOTIFY: Notify = Notify::const_new();

    #[derive(Clone, Copy)]
    enum Buffer {
        Send(usize),
        #[cfg(target_os = "linux")]
        Receive(usize),
    }

    pub(crate) struct BufferGuard(SocketAddr);

    impl Drop for BufferGuard {
        fn drop(&mut self) {
            BUFFERS.lock().unwrap().remove(&self.0);
        }
    }

    pub(crate) fn constrain_send_buffer(peer: SocketAddr, size: usize) -> BufferGuard {
        BUFFERS.lock().unwrap().insert(peer, Buffer::Send(size));
        BufferGuard(peer)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn reserve_receive_buffer(peer: SocketAddr, size: usize) -> BufferGuard {
        BUFFERS.lock().unwrap().insert(peer, Buffer::Receive(size));
        BufferGuard(peer)
    }

    pub(super) fn configure_buffer(
        socket: &tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> std::io::Result<()> {
        let buffer = BUFFERS.lock().unwrap().get(&peer).copied();
        let socket = socket2::SockRef::from(socket);
        match buffer {
            Some(Buffer::Send(size)) => socket.set_send_buffer_size(size),
            #[cfg(target_os = "linux")]
            Some(Buffer::Receive(size)) => socket.set_recv_buffer_size(size),
            None => Ok(()),
        }
    }

    pub(crate) fn host_peer_retired_count(peer: EndpointId) -> usize {
        HOST_PEER_RETIRED
            .lock()
            .unwrap()
            .get(&peer)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn on_host_peer_retired(peer: EndpointId) {
        *HOST_PEER_RETIRED.lock().unwrap().entry(peer).or_insert(0) += 1;
        NOTIFY.notify_waiters();
    }

    pub(crate) async fn wait_host_peer_retired(peer: EndpointId, before: usize) {
        loop {
            let notified = NOTIFY.notified();
            if host_peer_retired_count(peer) > before {
                return;
            }
            notified.await;
        }
    }

    // A connection ID can be reused once its connection is gone, so a waiter
    // compares this count with the one it read before the close.
    pub(crate) fn client_budget_closes(conn_id: usize) -> usize {
        let closes = CLIENT_BUDGET_CLOSE.lock().unwrap();
        closes.get(&conn_id).copied().unwrap_or(0)
    }

    pub(crate) fn on_client_budget_close_observed(conn_id: usize) {
        *CLIENT_BUDGET_CLOSE
            .lock()
            .unwrap()
            .entry(conn_id)
            .or_insert(0) += 1;
        NOTIFY.notify_waiters();
    }

    pub(crate) async fn wait_client_budget_close(conn_id: usize, before: usize) {
        loop {
            let notified = NOTIFY.notified();
            if client_budget_closes(conn_id) > before {
                return;
            }
            notified.await;
        }
    }

    pub(crate) struct LegGuard {
        key: LegKey,
        record: Arc<LegRecord>,
    }

    impl LegGuard {
        pub(crate) fn open(local: SocketAddr, peer: SocketAddr) -> Self {
            let key = (local, peer);
            let record = Arc::new(LegRecord::new());
            ACTIVE.lock().unwrap().insert(key, Arc::clone(&record));
            NOTIFY.notify_waiters();
            Self { key, record }
        }

        pub(crate) fn record(&self) -> Arc<LegRecord> {
            Arc::clone(&self.record)
        }
    }

    impl Drop for LegGuard {
        fn drop(&mut self) {
            self.record.open.store(false, Ordering::SeqCst);
            let mut active = ACTIVE.lock().unwrap();
            if active
                .get(&self.key)
                .is_some_and(|current| Arc::ptr_eq(current, &self.record))
            {
                active.remove(&self.key);
            }
            drop(active);
            NOTIFY.notify_waiters();
        }
    }

    pub(crate) fn active_record(key: LegKey) -> Option<Arc<LegRecord>> {
        ACTIVE.lock().unwrap().get(&key).cloned()
    }

    /// Observer bound directly to one leg's record via shared ownership.
    pub(crate) struct LegWatch {
        record: Arc<LegRecord>,
    }

    impl LegWatch {
        pub(crate) fn bind(local: SocketAddr, peer: SocketAddr) -> Self {
            let record =
                active_record((local, peer)).expect("leg must be active before binding watch");
            Self { record }
        }

        pub(crate) fn is_open(&self) -> bool {
            self.record.open.load(Ordering::SeqCst)
        }

        pub(crate) fn was_cancelled(&self) -> bool {
            self.record.cancelled.load(Ordering::SeqCst)
        }

        pub(crate) fn was_tcp_write_blocked(&self) -> bool {
            self.record.tcp_blocked.load(Ordering::SeqCst)
        }

        pub(crate) fn tcp_bytes_written(&self) -> usize {
            self.record.tcp_bytes_written.load(Ordering::SeqCst)
        }

        pub(crate) async fn wait_write_blocked(&self) {
            loop {
                let notified = NOTIFY.notified();
                if self.record.blocked.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        }

        pub(crate) async fn wait_tcp_write_blocked(&self) {
            loop {
                let notified = NOTIFY.notified();
                if self.record.tcp_blocked.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        }

        #[cfg(target_os = "linux")]
        pub(crate) async fn wait_epipe_consumed(&self) {
            loop {
                let notified = NOTIFY.notified();
                if self.record.epipe.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        }
    }
}

// A registration whose worker has exited while its finish is unacknowledged.
// It stays within the cap until noq reports the acknowledgement.
struct PendingPermit {
    permit: Option<OwnedSemaphorePermit>,
    budget: Arc<RegistrationBudget>,
}

impl PendingPermit {
    fn new(permit: OwnedSemaphorePermit, budget: Arc<RegistrationBudget>) -> Self {
        budget.pending_acks.fetch_add(1, Ordering::SeqCst);
        Self {
            permit: Some(permit),
            budget,
        }
    }

    fn settle(mut self, removed: bool) {
        if let Some(permit) = self.permit.take()
            && !removed
        {
            self.budget.charge(permit);
        }
    }
}

impl Drop for PendingPermit {
    fn drop(&mut self) {
        // Still unsettled means that the connection's runtime is shutting down,
        // and `Untrack` is about to close the connection. Withhold the permit
        // without a charge, which would look like a retirement until then.
        if let Some(permit) = self.permit.take() {
            permit.forget();
        }
        if self.budget.pending_acks.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.budget.changed.notify_waiters();
        }
    }
}

// Every registration holds one permit. The permit returns only once noq is
// known to have removed the entry, and `charge` is the only other way to give
// it up. Charges and outstanding permits therefore never exceed `limits.cap`.
// The weak handle cannot keep the connection open.
struct RegistrationBudget {
    connection: WeakConnectionHandle,
    runtime: Handle,
    limits: StopLimits,
    permits: Arc<Semaphore>,
    charged: AtomicUsize,
    admitted: AtomicUsize,
    pending_acks: AtomicUsize,
    // Signals retirement, the last admitted transfer, and the last pending
    // acknowledgement. Each waiter checks its own condition again.
    changed: Notify,
    serving: AtomicBool,
    #[cfg(test)]
    drain_waits: AtomicUsize,
    #[cfg(test)]
    drain_wait_armed: Notify,
    #[cfg(test)]
    during_reserve: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

struct ServeGuard(Arc<RegistrationBudget>);

impl Drop for ServeGuard {
    fn drop(&mut self) {
        self.0.serving.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// The connection can never accept another transfer.
    Retired,
    /// Every entry left below the cap is held by work that can return it.
    Busy,
}

impl From<Refused> for Error {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Retired => Self::SessionLimit,
            Refused::Busy => Self::Busy,
        }
    }
}

// Retirement waits for admitted transfers alone. A transfer can outlive its
// permit when its own half finishes first, so the two are counted separately.
struct Admitted(Arc<RegistrationBudget>);

impl Drop for Admitted {
    fn drop(&mut self) {
        if self.0.admitted.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.changed.notify_waiters();
        }
    }
}

struct Admission {
    permit: OwnedSemaphorePermit,
    admitted: Admitted,
}

impl RegistrationBudget {
    fn new(connection: WeakConnectionHandle, runtime: Handle, limits: StopLimits) -> Self {
        Self {
            connection,
            runtime,
            limits,
            permits: Arc::new(Semaphore::new(limits.cap)),
            charged: AtomicUsize::new(0),
            admitted: AtomicUsize::new(0),
            pending_acks: AtomicUsize::new(0),
            changed: Notify::new(),
            serving: AtomicBool::new(false),
            #[cfg(test)]
            drain_waits: AtomicUsize::new(0),
            #[cfg(test)]
            drain_wait_armed: Notify::new(),
            #[cfg(test)]
            during_reserve: Mutex::new(None),
        }
    }

    fn try_claim_serve(self: &Arc<Self>) -> Option<ServeGuard> {
        if self.serving.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(ServeGuard(Arc::clone(self)))
        }
    }

    fn is_retired(&self) -> bool {
        self.charged.load(Ordering::SeqCst) >= self.limits.retire_at
    }

    /// Give up a permit for an entry that noq may keep until the close.
    fn charge(&self, permit: OwnedSemaphorePermit) {
        // noq drops every entry at the close. The transfers that the close
        // interrupts must not make it look like a retirement.
        let open = self
            .connection
            .upgrade()
            .is_some_and(|connection| connection.close_reason().is_none());
        if !open {
            return;
        }
        permit.forget();
        if self.charged.fetch_add(1, Ordering::SeqCst) + 1 == self.limits.retire_at {
            self.changed.notify_waiters();
        }
    }

    fn try_reserve(&self) -> Result<OwnedSemaphorePermit, Refused> {
        let permit = self.permits.clone().try_acquire_owned();
        #[cfg(test)]
        if let Some(interleaved) = self.during_reserve.lock().unwrap().take() {
            interleaved();
        }
        // Check last. A permit that returns while the connection retires must
        // not admit an open that found none before.
        if self.is_retired() {
            return Err(Refused::Retired);
        }
        permit.map_err(|_| Refused::Busy)
    }

    fn try_admit(self: &Arc<Self>) -> Result<Admission, Refused> {
        // Count the transfer before checking for retirement, because `drained`
        // checks them in the opposite order. Either this call is refused or
        // `drained` waits for it.
        self.admitted.fetch_add(1, Ordering::SeqCst);
        let admitted = Admitted(Arc::clone(self));
        let permit = self.try_reserve()?;
        Ok(Admission { permit, admitted })
    }

    fn defer_ack(self: &Arc<Self>, stopped: Pin<Box<noq::Stopped>>, permit: OwnedSemaphorePermit) {
        let permit = PendingPermit::new(permit, Arc::clone(self));
        #[cfg(test)]
        let peer = self.connection.upgrade().map(|open| open.remote_id());
        // The acknowledgement can only arrive while this runtime runs, and the
        // task ends with it. A close resolves the future with an error.
        self.runtime.spawn(async move {
            let removed = stopped.await.is_ok();
            #[cfg(test)]
            if let Some(peer) = peer {
                gates::wait(gates::Gate::Acknowledgements(peer)).await;
            }
            permit.settle(removed);
        });
    }

    /// Wait until a retired connection has nothing left to deliver.
    async fn drained(&self) {
        loop {
            let changed = self.changed.notified();
            // A worker defers its acknowledgement before it stops counting as
            // admitted, so checking in this order cannot miss one.
            if self.is_retired()
                && self.admitted.load(Ordering::SeqCst) == 0
                && self.pending_acks.load(Ordering::SeqCst) == 0
            {
                return;
            }
            #[cfg(test)]
            self.on_drain_wait();
            changed.await;
        }
    }

    #[cfg(any(feature = "desktop", feature = "client"))]
    async fn wait_pending_acks(&self) {
        loop {
            let changed = self.changed.notified();
            if self.pending_acks.load(Ordering::SeqCst) == 0 {
                return;
            }
            changed.await;
        }
    }

    #[cfg(test)]
    fn on_drain_wait(&self) {
        self.drain_waits.fetch_add(1, Ordering::SeqCst);
        self.drain_wait_armed.notify_waiters();
    }

    #[cfg(test)]
    async fn wait_drain_wait(&self, before: usize) {
        loop {
            let armed = self.drain_wait_armed.notified();
            if self.drain_waits.load(Ordering::SeqCst) > before {
                return;
            }
            armed.await;
        }
    }
}

// The accounting of one admitted connection, found by its ID. noq uses an
// address as that ID, and the weak handle keeps the address from being reused
// while this entry exists.
struct Tracked {
    connection: WeakConnectionHandle,
    runtime: Handle,
    budget: OnceLock<Arc<RegistrationBudget>>,
}

fn tracked() -> &'static Mutex<HashMap<usize, Tracked>> {
    static TRACKED: LazyLock<Mutex<HashMap<usize, Tracked>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    &TRACKED
}

struct Untrack {
    id: usize,
    connection: WeakConnectionHandle,
}

impl Drop for Untrack {
    fn drop(&mut self) {
        // Still open means that the transport is going away first. Nothing
        // drives this connection any more, so release whoever waits on it.
        if let Some(connection) = self.connection.upgrade()
            && connection.close_reason().is_none()
        {
            connection.close(1u32.into(), b"interrupted");
        }
        tracked().lock().unwrap().remove(&self.id);
    }
}

/// Account for a connection from its admission until it closes. The transport
/// owns the returned future and polls it on the runtime that drives the
/// connection, which also waits for the connection's acknowledgements.
pub(crate) fn track(
    connection: &Connection,
    runtime: Handle,
) -> impl Future<Output = ()> + Send + use<> {
    let weak = connection.weak_handle();
    let untrack = Untrack {
        id: connection.stable_id(),
        connection: weak.clone(),
    };
    let entry = Tracked {
        connection: weak,
        runtime,
        budget: OnceLock::new(),
    };
    tracked().lock().unwrap().insert(untrack.id, entry);
    async move {
        let untrack = untrack;
        untrack.connection.closed().await;
        #[cfg(test)]
        gates::wait(gates::Gate::Untrack(untrack.id)).await;
    }
}

fn closed_error(connection: &Connection) -> Error {
    if is_session_limit_close(connection) {
        Error::SessionLimit
    } else {
        Error::Interrupted
    }
}

/// The first caller sets the limits. The transport tracks every connection
/// that it admits, so one without an entry has already closed.
fn connection_budget_with_limits(
    connection: &Connection,
    limits: StopLimits,
) -> Result<Arc<RegistrationBudget>, Error> {
    let id = connection.stable_id();
    let tracked = tracked().lock().unwrap();
    let entry = tracked.get(&id).ok_or_else(|| closed_error(connection))?;
    let budget = entry.budget.get_or_init(|| {
        let (connection, runtime) = (entry.connection.clone(), entry.runtime.clone());
        Arc::new(RegistrationBudget::new(connection, runtime, limits))
    });
    Ok(Arc::clone(budget))
}

/// Lets a test pause work that otherwise follows an event at once.
#[cfg(test)]
pub(crate) mod gates {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub(crate) enum Gate {
        /// The return of entries for finishes that this peer acknowledged.
        Acknowledgements(EndpointId),
        /// The removal of this closed connection's accounting.
        Untrack(usize),
    }

    static HELD: LazyLock<Mutex<HashMap<Gate, Arc<Semaphore>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(crate) struct Held(Gate);

    pub(crate) fn hold(gate: Gate) -> Held {
        let previous = HELD
            .lock()
            .unwrap()
            .insert(gate, Arc::new(Semaphore::new(0)));
        assert!(previous.is_none());
        Held(gate)
    }

    impl Drop for Held {
        fn drop(&mut self) {
            HELD.lock().unwrap().remove(&self.0).unwrap().close();
        }
    }

    pub(super) async fn wait(gate: Gate) {
        let held = HELD.lock().unwrap().get(&gate).cloned();
        if let Some(held) = held {
            // Nothing adds a permit, so this ends when `Held` is dropped.
            let _ = held.acquire().await;
        }
    }
}

fn connection_budget(connection: &Connection) -> Result<Arc<RegistrationBudget>, Error> {
    connection_budget_with_limits(connection, StopLimits::PRODUCTION)
}

#[cfg(test)]
pub(crate) fn set_connection_limits_for_test(connection: &Connection, limits: StopLimits) {
    connection_budget_with_limits(connection, limits).unwrap();
}

#[cfg(any(feature = "desktop", feature = "client"))]
pub(crate) fn is_client_retired(connection: &Connection) -> bool {
    connection_budget(connection).is_ok_and(|budget| budget.is_retired())
}

#[cfg(any(feature = "desktop", feature = "client"))]
pub(crate) async fn wait_pending_acks(connection: &Connection) {
    if let Ok(budget) = connection_budget(connection) {
        budget.wait_pending_acks().await;
    }
}

pub(crate) fn is_session_limit_close(connection: &Connection) -> bool {
    matches!(
        connection.close_reason(),
        Some(iroh::endpoint::ConnectionError::ApplicationClosed(close))
            if close.error_code == SESSION_BUDGET_CODE.into()
    )
}

// Holds the single `noq::Stopped` registration for a stream plus its permit.
// The permit returns only when the first synchronous poll was Pending (proving
// insertion preceded any Stopped or Finished event) and noq later resolves the
// future without an error, which is when it removes the entry. noq also
// resolves it once a local reset is acknowledged, and then keeps the entry, so
// this must be dropped before the stream is reset.
struct StopWatch {
    stopped: Option<Pin<Box<noq::Stopped>>>,
    permit: Option<OwnedSemaphorePermit>,
    budget: Arc<RegistrationBudget>,
    acknowledged: bool,
}

impl StopWatch {
    async fn register(
        send: &SendStream,
        permit: OwnedSemaphorePermit,
        budget: Arc<RegistrationBudget>,
    ) -> Result<Self, Error> {
        let mut stopped = Box::pin(send.stopped());
        match poll_now(stopped.as_mut()).await {
            Poll::Pending => Ok(Self {
                stopped: Some(stopped),
                permit: Some(permit),
                budget,
                acknowledged: false,
            }),
            Poll::Ready(_) => {
                budget.charge(permit);
                Err(Error::Interrupted)
            }
        }
    }

    fn refund(&mut self) {
        self.permit = None;
    }

    fn consume(&mut self) {
        if let Some(permit) = self.permit.take() {
            self.budget.charge(permit);
        }
    }

    /// Keep the permit of a finished stream until its acknowledgement.
    fn hand_off_for_ack(mut self) {
        if let Some(permit) = self.permit.take() {
            self.budget.defer_ack(self.stopped.take().unwrap(), permit);
        }
    }
}

impl Drop for StopWatch {
    fn drop(&mut self) {
        self.consume();
    }
}

// Dropping a bare QUIC sender implies FIN, which would turn a cancelled or
// partially copied transfer into apparent success at the other end.
struct Stream {
    send: SendStream,
    recv: RecvStream,
    complete: bool,
    reset_code: u32,
    budget: Arc<RegistrationBudget>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.send.reset(self.reset_code.into());
            let _ = self.recv.stop(self.reset_code.into());
        }
    }
}

impl Stream {
    fn new(send: SendStream, recv: RecvStream, budget: Arc<RegistrationBudget>) -> Self {
        Self {
            send,
            recv,
            complete: false,
            reset_code: 1,
            budget,
        }
    }

    fn reject_budget(&mut self) -> Error {
        self.reset_code = SESSION_BUDGET_CODE;
        Error::SessionLimit
    }

    async fn admit(&mut self) -> Result<Admission, Error> {
        match self.budget.try_admit() {
            Ok(admission) => Ok(admission),
            Err(Refused::Retired) => Err(self.reject_budget()),
            Err(Refused::Busy) => {
                self.reject(Status::Busy).await;
                Err(Error::Busy)
            }
        }
    }

    async fn reject(&mut self, status: Status) {
        if matches!(
            timeout(CONTROL, self.send.write_all(&status.encode())).await,
            Ok(Ok(()))
        ) {
            self.complete = self.send.finish().is_ok();
        }
    }

    async fn read_authorized_open(
        &mut self,
        peer: EndpointId,
        service: &Service,
    ) -> Result<bool, Error> {
        let request = match timeout(CONTROL, Open::read(&mut self.recv)).await {
            Ok(Ok(request)) => request,
            Ok(Err(FrameError::Interrupted)) => return Err(Error::Interrupted),
            Err(_) => {
                self.reject(Status::Invalid).await;
                return Err(Error::TimedOut);
            }
            Ok(Err(FrameError::Unsupported)) => {
                self.reject(Status::Invalid).await;
                return Ok(false);
            }
            Ok(Err(FrameError::Invalid)) => {
                self.reject(Status::Invalid).await;
                return Err(Error::Invalid);
            }
        };
        if peer != service.peer || request != service.selector {
            self.reject(Status::Denied).await;
            return Err(Error::Denied);
        }
        Ok(true)
    }

    async fn handle_with_slot(&mut self, peer: EndpointId, service: &Service) -> Result<(), Error> {
        if !self.read_authorized_open(peer, service).await? {
            return Ok(());
        }
        let admission = self.admit().await?;
        self.connect_admitted(service.target, dial(service.target), admission, || true)
            .await
    }

    async fn handle_at_capacity(
        &mut self,
        peer: EndpointId,
        service: &Service,
    ) -> Result<(), Error> {
        if !self.read_authorized_open(peer, service).await? {
            return Ok(());
        }
        if self.budget.is_retired() {
            return Err(self.reject_budget());
        }
        self.reject(Status::Busy).await;
        Err(Error::Busy)
    }

    #[cfg(test)]
    async fn connect(
        &mut self,
        target: SocketAddr,
        dial: impl Future<Output = std::io::Result<TcpStream>>,
    ) -> Result<(), Error> {
        let admission = self.admit().await?;
        self.connect_admitted(target, dial, admission, || true)
            .await
    }

    async fn connect_admitted(
        &mut self,
        target: SocketAddr,
        dial: impl Future<Output = std::io::Result<TcpStream>>,
        admission: Admission,
        promote: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        // Declared first so that `watch` settles its permit before the
        // connection can count this transfer as finished.
        let Admission {
            permit,
            admitted: _admitted,
        } = admission;
        let mut watch = StopWatch::register(&self.send, permit, self.budget.clone()).await?;
        let socket = tokio::select! {
            biased;
            res = watch.stopped.as_mut().unwrap().as_mut() => {
                if matches!(res, Ok(Some(_))) {
                    watch.refund();
                } else {
                    watch.consume();
                }
                return Err(Error::Interrupted);
            }
            Err(_) = wait_for_receive_end(&mut self.recv, &self.budget.connection) => return Err(Error::Interrupted),
            result = timeout(DIAL, dial) => result,
        };
        let Ok(Ok(socket)) = socket else {
            self.reject(Status::Unavailable).await;
            if self.complete {
                watch.hand_off_for_ack();
            }
            return Err(Error::Unavailable);
        };
        let Ok(socket) = TcpLeg::new(socket, Some(target)) else {
            self.reject(Status::Unavailable).await;
            if self.complete {
                watch.hand_off_for_ack();
            }
            return Err(Error::Unavailable);
        };
        if !promote() {
            drop(socket);
            self.reject(Status::Denied).await;
            if self.complete {
                watch.hand_off_for_ack();
            }
            return Err(Error::Denied);
        }
        timeout(CONTROL, self.send.write_all(&Status::Ok.encode()))
            .await
            .map_err(|_| Error::TimedOut)?
            .map_err(|_| Error::Interrupted)?;
        self.copy_with_watch(socket, watch).await
    }

    #[cfg(test)]
    async fn copy(&mut self, leg: TcpLeg) -> Result<(), Error> {
        let permit = self.budget.try_reserve()?;
        let watch = StopWatch::register(&self.send, permit, self.budget.clone()).await?;
        self.copy_with_watch(leg, watch).await
    }

    async fn copy_with_watch(
        &mut self,
        mut leg: TcpLeg,
        mut watch: StopWatch,
    ) -> Result<(), Error> {
        #[cfg(all(test, feature = "desktop"))]
        let leg_record = leg._guard.record();
        let (mut reader, mut writer) = leg.socket.split();
        let upload_done = AtomicBool::new(false);
        let upload = async {
            let mut bytes = vec![0; BUFFER];
            let mut gone = false;
            loop {
                let count = reader.read(&mut bytes).await?;
                if count == 0 {
                    self.send.finish()?;
                    upload_done.store(true, Ordering::SeqCst);
                    return Ok::<_, std::io::Error>((reader, gone));
                }
                // A blocked QUIC writer must still notice a local reset. The
                // remote reader may never drain what is already in flight.
                let mut write = pin!(self.send.write_all(&bytes[..count]));
                tokio::select! {
                    biased;
                    result = &mut write => result?,
                    error = async {
                        #[cfg(all(test, feature = "desktop"))]
                        leg_record.on_write_blocked();
                        socket_error(reader.as_ref()).await
                    }, if !gone => {
                        if !follows_fin(&error) {
                            return Err(error);
                        }
                        // The payload is complete and only its delivery is
                        // left. An ordinary close ends up here as well, about
                        // a minute later, so let the remote reader set the
                        // pace. The error was cleared, so remember it.
                        gone = true;
                        #[cfg(all(test, feature = "desktop"))]
                        leg_record.on_epipe_consumed();
                        write.await?;
                    }
                }
            }
        };
        let download = async {
            let mut bytes = vec![0; BUFFER];
            let mut peer_retired = false;
            while let Some(count) = self.recv.read(&mut bytes).await? {
                // A blocked TCP writer must still notice a remote reset. If
                // the peer closed with SESSION_BUDGET_CODE after draining its
                // workers and FIN acknowledgments, keep delivering already
                // buffered bytes; any unreceived tail will fail the next read.
                let mut write = pin!(writer.write_all(&bytes[..count]));
                loop {
                    tokio::select! {
                        biased;
                        result = &mut write => {
                            result?;
                            #[cfg(all(test, feature = "desktop"))]
                            leg_record.on_tcp_bytes_written(count);
                            break;
                        }
                        res = async {
                            #[cfg(all(test, feature = "desktop"))]
                            leg_record.on_tcp_write_blocked();
                            wait_for_receive_end(&mut self.recv, &self.budget.connection).await
                        }, if !peer_retired => match res {
                            Ok(()) => peer_retired = true,
                            Err(ReadError::ConnectionLost(
                                iroh::endpoint::ConnectionError::ApplicationClosed(ref close),
                            )) if close.error_code == SESSION_BUDGET_CODE.into() => {
                                peer_retired = true;
                            }
                            Err(_) => {
                                return Err(std::io::ErrorKind::ConnectionReset.into());
                            }
                        },
                    }
                }
            }
            // macOS can reject changes to SO_LINGER after the final FIN.
            // A clean QUIC FIN commits this direction, even if the reverse
            // half is still sending a request.
            TcpLeg::restore_close(writer.as_ref())?;
            writer.shutdown().await
        };
        let transfer = async {
            let mut upload = pin!(upload);
            let mut download = pin!(download);
            tokio::select! {
                result = &mut upload => {
                    let (reader, gone) = result?;
                    let left = async {
                        if !gone {
                            socket_error(reader.as_ref()).await;
                        }
                    };
                    tokio::select! {
                        biased;
                        result = &mut download => result.map(|()| true),
                        () = left => Ok(false),
                    }
                }
                result = &mut download => {
                    result?;
                    upload.await.map(|_| true)
                }
            }
        };
        let mut transfer = pin!(transfer);
        let complete = match loop {
            tokio::select! {
                // noq can return Ok from finish() after STOP_SENDING. Give a
                // queued stop priority over simultaneous clean EOFs in both legs.
                biased;
                result = watch.stopped.as_mut().unwrap().as_mut(), if !watch.acknowledged => match result {
                    // The peer acknowledged the finished upload, so no stop
                    // can follow and noq removed the entry from conn.stopped.
                    Ok(None) => {
                        watch.acknowledged = true;
                        watch.refund();
                    }
                    Ok(Some(_)) => {
                        watch.refund();
                        return Err(Error::Interrupted);
                    }
                    Err(iroh::endpoint::StoppedError::ConnectionLost(
                        iroh::endpoint::ConnectionError::ApplicationClosed(ref close),
                    )) if close.error_code == SESSION_BUDGET_CODE.into() => {
                        // A retiring peer closes only after its workers finish
                        // reading our upload. If our upload has already sent
                        // FIN, let any buffered download finish draining to a
                        // paused TCP reader; otherwise abort so an unfinished
                        // upload cannot wait indefinitely in `reader.read()`.
                        watch.consume();
                        if upload_done.load(Ordering::SeqCst) {
                            watch.acknowledged = true;
                        } else {
                            return Err(Error::Interrupted);
                        }
                    }
                    Err(_) => {
                        watch.consume();
                        return Err(Error::Interrupted);
                    }
                },
                result = &mut transfer => break result,
            }
        } {
            Ok(complete) => complete,
            Err(_) => {
                if !watch.acknowledged
                    && matches!(
                        poll_now(watch.stopped.as_mut().unwrap().as_mut()).await,
                        Poll::Ready(Ok(None) | Ok(Some(_)))
                    )
                {
                    watch.acknowledged = true;
                    watch.refund();
                }
                return Err(Error::Interrupted);
            }
        };
        if !complete {
            // The local peer reset after its clean FIN, so only the reverse
            // half is unfinished. Dropping the stream at once would withdraw
            // a finished upload that the remote endpoint has not yet
            // acknowledged. Allow a bounded interval for that acknowledgement.
            // This is best effort. A remote worker that has not yet copied
            // the payload still discards it when the stop arrives.
            if !watch.acknowledged
                && matches!(
                    timeout(CONTROL, watch.stopped.as_mut().unwrap().as_mut()).await,
                    Ok(Ok(None) | Ok(Some(_)))
                )
            {
                watch.acknowledged = true;
                watch.refund();
            }
            return Err(Error::Interrupted);
        }
        // finish() also returns Ok for a stopped sender, and a stop can be
        // processed after the select last polled the registration. Check it
        // once more without waiting for an acknowledgement.
        if !watch.acknowledged {
            match poll_now(watch.stopped.as_mut().unwrap().as_mut()).await {
                Poll::Ready(Ok(None)) => {
                    watch.acknowledged = true;
                    watch.refund();
                }
                Poll::Ready(Ok(Some(_))) => {
                    watch.refund();
                    return Err(Error::Interrupted);
                }
                Poll::Ready(Err(iroh::endpoint::StoppedError::ConnectionLost(
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref close),
                ))) if close.error_code == SESSION_BUDGET_CODE.into()
                    && upload_done.load(Ordering::SeqCst) =>
                {
                    watch.consume();
                    watch.acknowledged = true;
                }
                Poll::Ready(Err(_)) => {
                    watch.consume();
                    return Err(Error::Interrupted);
                }
                Poll::Pending => {}
            }
        }
        self.complete = true;
        watch.hand_off_for_ack();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{Endpoint, Route};
    use iroh::SecretKey;

    async fn pair() -> (Endpoint, Endpoint, Connection, Connection) {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let route = Route::Direct("127.0.0.1:0".parse().unwrap());
        let host = Endpoint::bind(a.clone(), b.public(), route.clone())
            .await
            .unwrap();
        let client = Endpoint::bind(b, a.public(), route).await.unwrap();
        let (outgoing, incoming) = tokio::join!(client.connect(host.address()), host.accept());
        (client, host, outgoing.unwrap(), incoming.unwrap())
    }

    async fn expect_reset(mut peer: TcpStream) {
        let result = timeout(Duration::from_secs(3), peer.read_u8())
            .await
            .unwrap();
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn cancellation_before_the_host_claims_the_connected_socket_resets_the_target() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            // Poll just far enough to submit the connect. The kernel can complete
            // it while cancellation wins the select, before the next poll.
            let mut pending = Box::pin(dial(listener.local_addr().unwrap()));
            let initial =
                std::future::poll_fn(|cx| std::task::Poll::Ready(pending.as_mut().poll(cx))).await;
            let (target, _) = listener.accept().await.unwrap();
            drop(initial);
            drop(pending);
            expect_reset(target).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_before_polling_forward_resets_the_application() {
        let (_client, _host, outgoing, _incoming) = pair().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let selector = Open {
            service: [1; 16],
            grant: [2; 16],
        };
        drop(forward(&outgoing, outgoing.remote_id(), selector, socket));
        expect_reset(app).await;
    }

    #[tokio::test]
    async fn failed_client_admission_resets_the_application() {
        let (_client, _host, outgoing, _incoming) = pair().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let selector = Open {
            service: [1; 16],
            grant: [2; 16],
        };
        let other = SecretKey::generate().public();
        assert_eq!(
            forward(&outgoing, other, selector, socket).await,
            Err(Error::Denied)
        );
        expect_reset(app).await;
    }

    #[tokio::test]
    async fn finish_reports_success_after_a_stop_that_the_registration_still_reports() {
        timeout(CONTROL, async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let (mut request, mut response) = outgoing.open_bi().await.unwrap();
            request.finish().unwrap();
            let (mut send, _recv) = incoming.accept_bi().await.unwrap();
            let mut stopped = pin!(send.stopped());
            assert!(poll_now(stopped.as_mut()).await.is_pending());
            response.stop(1u32.into()).unwrap();
            let seen = loop {
                if let Poll::Ready(seen) = poll_now(stopped.as_mut()).await {
                    break seen;
                }
                tokio::task::yield_now().await;
            };
            // noq accepts the finish, so only the registration shows the stop.
            assert!(send.finish().is_ok());
            assert!(seen.unwrap().is_some());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn listener_and_both_tcp_legs_preserve_abort_and_probe_idle_peers() {
        for invalid in ["0.0.0.0:0", "192.0.2.1:0", "[::1%1]:0"] {
            assert_eq!(
                Listener::bind(invalid.parse().unwrap()).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = Listener::bind(address.parse().unwrap()).unwrap();
            assert_eq!(
                SockRef::from(&listener.0).linger().unwrap(),
                Some(Duration::ZERO)
            );
            let bound = listener.local_addr().unwrap();
            let dialed = dial(bound).await.unwrap();
            let accepted = listener.accept().await.unwrap();
            assert_eq!(accepted.linger().unwrap(), Some(Duration::ZERO));
            for leg in [
                TcpLeg::new(dialed, Some(bound)),
                TcpLeg::new(accepted, None),
            ] {
                let leg = leg.unwrap();
                let socket = SockRef::from(&leg.socket);
                assert!(leg.socket.nodelay().unwrap());
                assert!(socket.keepalive().unwrap());
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(5));
                    assert_eq!(
                        socket.tcp_keepalive_interval().unwrap(),
                        Duration::from_secs(2)
                    );
                    assert_eq!(socket.tcp_keepalive_retries().unwrap(), 3);
                }
            }
        }
    }

    #[tokio::test]
    async fn stop_takes_precedence_over_ready_fin_and_tcp_eof() {
        timeout(Duration::from_secs(10), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            for _ in 0..32 {
                let mut app = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (socket, _) = listener.accept().await.unwrap();
                app.shutdown().await.unwrap();
                socket.readable().await.unwrap();
                let (mut request, mut response) = outgoing.open_bi().await.unwrap();
                request.finish().unwrap();
                response.stop(1u32.into()).unwrap();
                let (send, recv) = incoming.accept_bi().await.unwrap();
                assert!(send.stopped().await.unwrap().is_some());
                let mut stream = Stream::new(send, recv, connection_budget(&incoming).unwrap());
                let leg = TcpLeg::new(socket, None).unwrap();
                assert!(leg.socket.nodelay().unwrap());
                assert_eq!(stream.copy(leg).await, Err(Error::Interrupted));
                assert_eq!(
                    app.read_u8().await.unwrap_err().kind(),
                    std::io::ErrorKind::ConnectionReset
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reset_after_eof_aborts_only_the_unfinished_direction() {
        timeout(Duration::from_secs(10), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            for immediate in [false, true] {
                let mut app = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (socket, _) = listener.accept().await.unwrap();
                let (mut request, mut response) = outgoing.open_bi().await.unwrap();
                request.write_all(b"x").await.unwrap();
                let (send, mut recv) = incoming.accept_bi().await.unwrap();
                assert_eq!(recv.read_u8().await.unwrap(), b'x');
                let mut stream = Stream::new(send, recv, connection_budget(&incoming).unwrap());
                let leg = TcpLeg::new(socket, None).unwrap();
                app.write_all(b"complete").await.unwrap();
                app.shutdown().await.unwrap();
                let copy = stream.copy(leg);
                if immediate {
                    // This runtime has one thread, so the copy first runs
                    // after the kernel holds the payload, FIN, and reset.
                    app.set_zero_linger().unwrap();
                    drop(app);
                    assert_eq!(copy.await, Err(Error::Interrupted));
                } else {
                    // Reset only after the finished upload has reached the
                    // peer. The silent reverse half must not end the copy.
                    let mut copy = pin!(copy);
                    let body = tokio::select! {
                        result = &mut copy => panic!("a silent peer ended the copy: {result:?}"),
                        body = response.read_to_end(8) => body.unwrap(),
                    };
                    assert_eq!(body, b"complete");
                    app.set_zero_linger().unwrap();
                    drop(app);
                    assert_eq!(copy.await, Err(Error::Interrupted));
                }
                drop(stream);
                // The peer sees a stop for the direction that cannot finish.
                assert!(request.stopped().await.unwrap().is_some());
                // Linux reports the FIN before the reset, so the finished
                // upload must still end cleanly. macOS reports the reset in
                // place of an unread FIN, which is an ordinary abort.
                if immediate && cfg!(target_os = "linux") {
                    assert_eq!(response.read_to_end(8).await.unwrap(), b"complete");
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_worker_that_starts_after_a_stop_never_ends_a_payload_cleanly() {
        timeout(Duration::from_secs(10), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut delivered = 0;
            for _ in 0..8 {
                let mut app = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (socket, _) = listener.accept().await.unwrap();
                let mut target = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (remote_socket, _) = listener.accept().await.unwrap();
                let (mut tx, rx) = outgoing.open_bi().await.unwrap();
                tx.write_all(b"x").await.unwrap();
                let (remote_tx, mut remote_rx) = incoming.accept_bi().await.unwrap();
                assert_eq!(remote_rx.read_u8().await.unwrap(), b'x');
                let acknowledged = tx.stopped();
                let mut local = Stream::new(tx, rx, connection_budget(&outgoing).unwrap());
                let mut remote =
                    Stream::new(remote_tx, remote_rx, connection_budget(&incoming).unwrap());
                app.write_all(b"complete").await.unwrap();
                app.shutdown().await.unwrap();
                {
                    // The local worker resets only after the remote endpoint
                    // has acknowledged the finished upload.
                    let mut copy = pin!(local.copy(TcpLeg::new(socket, None).unwrap()));
                    tokio::select! {
                        result = &mut copy => panic!("a silent peer ended the copy: {result:?}"),
                        result = acknowledged => assert_eq!(result.unwrap(), None),
                    }
                    app.set_zero_linger().unwrap();
                    drop(app);
                    assert_eq!(copy.await, Err(Error::Interrupted));
                }
                drop(local);
                // The remote worker first runs once the stop has arrived. It
                // may discard the acknowledged payload, but a partial payload
                // must never end in a clean EOF.
                assert!(remote.send.stopped().await.unwrap().is_some());
                let leg = TcpLeg::new(remote_socket, None).unwrap();
                assert_eq!(remote.copy(leg).await, Err(Error::Interrupted));
                drop(remote);
                let mut body = Vec::new();
                let end = target.read_to_end(&mut body).await;
                assert!(
                    end.is_err() || body == b"complete",
                    "{body:?} ended cleanly"
                );
                delivered += usize::from(body == b"complete");
            }
            println!("a worker that started after the stop delivered {delivered} of 8 payloads");
        })
        .await
        .unwrap();
    }

    #[test]
    fn requires_unscoped_loopback_and_nonzero_tcp_ports() {
        for address in [
            "127.0.0.1:0",
            "0.0.0.0:9",
            "192.0.2.1:9",
            "[::1%1]:9",
            "[::]:9",
        ] {
            assert!(!loopback(address.parse().unwrap()));
        }
    }

    #[tokio::test]
    async fn buffered_fin_before_dial_preserves_the_payload_and_reply() {
        timeout(Duration::from_secs(5), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (mut tx, mut reply) = outgoing.open_bi().await.unwrap();
            tx.write_all(b"complete").await.unwrap();
            tx.finish().unwrap();
            let (send, recv) = incoming.accept_bi().await.unwrap();
            // No more readable events can arrive to clear a cancelled reset
            // wait once the peer has acknowledged the buffered payload and FIN.
            assert_eq!(tx.stopped().await.unwrap(), None);
            let mut stream = Stream::new(send, recv, connection_budget(&incoming).unwrap());
            let target = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut body = Vec::new();
                socket.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"complete");
                socket.write_all(b"reply").await.unwrap();
                socket.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(stream.connect(addr, dial(addr)), target);
            assert_eq!(result, Ok(()));
            drop(stream);
            assert_eq!(Status::read(&mut reply).await.unwrap(), Status::Ok);
            assert_eq!(reply.read_to_end(5).await.unwrap(), b"reply");
        })
        .await
        .unwrap();
    }

    #[cfg(feature = "desktop")]
    #[tokio::test]
    async fn buffered_fin_survives_a_blocked_tcp_write() {
        timeout(Duration::from_secs(10), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            // Advertise the small window during the handshake. Shrinking
            // it after connecting can stall Linux until a window probe.
            let peer = TcpSocket::new_v4().unwrap();
            peer.set_recv_buffer_size(8192).unwrap();
            let mut peer = peer.connect(listener.local_addr().unwrap()).await.unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            SockRef::from(&socket).set_send_buffer_size(8192).unwrap();
            let leg = TcpLeg::new(socket, None).unwrap();
            let watch = test_hooks::LegWatch::bind(
                leg.socket.local_addr().unwrap(),
                leg.socket.peer_addr().unwrap(),
            );

            // Fit the entire payload in the QUIC window but exceed both TCP
            // buffers. The writer must block after the last readable event.
            let bytes: Vec<_> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
            let (mut tx, mut reply) = outgoing.open_bi().await.unwrap();
            tx.write_all(&bytes).await.unwrap();
            tx.finish().unwrap();
            let (send, recv) = incoming.accept_bi().await.unwrap();
            assert_eq!(tx.stopped().await.unwrap(), None);

            let mut stream = Stream::new(send, recv, connection_budget(&incoming).unwrap());
            {
                let mut copy = pin!(stream.copy(leg));
                tokio::select! {
                    result = &mut copy => panic!("copy ended before the drain: {result:?}"),
                    () = watch.wait_tcp_write_blocked() => {}
                }
                let drain = async {
                    let mut body = Vec::new();
                    peer.read_to_end(&mut body).await.unwrap();
                    assert!(body == bytes);
                    peer.write_all(b"reply").await.unwrap();
                    peer.shutdown().await.unwrap();
                };
                let (result, ()) = tokio::join!(copy, drain);
                assert_eq!(result, Ok(()));
            }
            drop(stream);
            assert_eq!(reply.read_to_end(5).await.unwrap(), b"reply");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unread_data_neither_advances_nor_hides_a_reset_or_connection_close() {
        timeout(Duration::from_secs(5), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let connection = incoming.weak_handle();
            for close in [false, true] {
                let (mut tx, _reply) = outgoing.open_bi().await.unwrap();
                tx.write_all(b"unread").await.unwrap();
                let (_send, mut recv) = incoming.accept_bi().await.unwrap();
                assert!(recv.read_chunk(0).await.unwrap().unwrap().is_empty());
                assert_eq!(recv.bytes_read().unwrap(), 0);
                {
                    let mut probe = pin!(wait_for_receive_end(&mut recv, &connection));
                    assert!(poll_now(probe.as_mut()).await.is_pending());
                }
                assert_eq!(recv.bytes_read().unwrap(), 0);
                let mut pending = pin!(wait_for_receive_end(&mut recv, &connection));
                assert!(poll_now(pending.as_mut()).await.is_pending());
                if close {
                    outgoing.close(1u32.into(), b"");
                    assert!(matches!(
                        pending.await,
                        Err(ReadError::ConnectionLost(
                            iroh::endpoint::ConnectionError::ApplicationClosed(_)
                        ))
                    ));
                } else {
                    tx.reset(1u32.into()).unwrap();
                    assert!(matches!(
                        pending.await,
                        Err(ReadError::Reset(code)) if code == 1u32.into()
                    ));
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_or_misdirected_dial_returns_only_unavailable() {
        timeout(Duration::from_secs(10), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            for stall in [false, true] {
                let (mut request, mut response) = outgoing.open_bi().await.unwrap();
                request.finish().unwrap();
                let (send, recv) = incoming.accept_bi().await.unwrap();
                let mut stream = Stream::new(send, recv, connection_budget(&incoming).unwrap());
                let dial = async {
                    if stall {
                        return std::future::pending().await;
                    }
                    TcpStream::connect(listener.local_addr().unwrap()).await
                };
                let mut expected = listener.local_addr().unwrap();
                expected.set_port(if expected.port() == 1 { 2 } else { 1 });
                let start = tokio::time::Instant::now();
                assert_eq!(
                    stream.connect(expected, dial).await,
                    Err(Error::Unavailable)
                );
                if stall {
                    assert!(start.elapsed() >= DIAL);
                } else {
                    let (mut target, _) = listener.accept().await.unwrap();
                    assert_eq!(
                        target.read_u8().await.unwrap_err().kind(),
                        std::io::ErrorKind::ConnectionReset
                    );
                }
                assert_eq!(response.read_to_end(5).await.unwrap(), [3, 0, 0, 0, 0]);
            }
        })
        .await
        .unwrap();
    }

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    async fn service_pair(
        target: SocketAddr,
        limits: StopLimits,
    ) -> (
        Endpoint,
        Endpoint,
        Arc<Service>,
        EndpointId,
        Open,
        Connection,
        tokio::task::JoinHandle<Result<(), Error>>,
    ) {
        let host_key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let host_id = host_key.public();
        let selector = Open {
            service: [0x11; 16],
            grant: [0x22; 16],
        };
        let service = Arc::new(
            Service::new(
                client_key.public(),
                selector,
                &format!("services:\n  web: {target}\n"),
            )
            .unwrap(),
        );
        let route = Route::Direct("127.0.0.1:0".parse().unwrap());
        let host_ep = Endpoint::bind(host_key, client_key.public(), route.clone())
            .await
            .unwrap();
        let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();
        let (client_conn, host_conn) =
            tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
        let client_conn = client_conn.unwrap();
        let host_conn = host_conn.unwrap();
        set_connection_limits_for_test(&client_conn, limits);
        let s = service.clone();
        let server = tokio::spawn(async move { s.serve_with_limits(host_conn, limits).await });
        (
            client_ep,
            host_ep,
            service,
            host_id,
            selector,
            client_conn,
            server,
        )
    }

    #[tokio::test]
    async fn clean_transfers_refund_permits_and_exceed_small_stop_budget() {
        timeout(Duration::from_secs(20), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client_ep, host_ep, _service, host_id, selector, conn, server) =
                service_pair(listener.local_addr().unwrap(), stops(6, 2)).await;

            for i in 0u8..50 {
                let (mut app, sock) = loopback_pair().await;
                let fwd = tokio::spawn({
                    let conn = conn.clone();
                    async move { forward(&conn, host_id, selector, sock).await }
                });
                let (mut target, _) = listener.accept().await.unwrap();
                app.write_all(&[i]).await.unwrap();
                app.shutdown().await.unwrap();
                let mut req = Vec::new();
                target.read_to_end(&mut req).await.unwrap();
                assert_eq!(req, [i]);
                target.write_all(&[!i]).await.unwrap();
                target.shutdown().await.unwrap();
                let mut rep = Vec::new();
                app.read_to_end(&mut rep).await.unwrap();
                assert_eq!(rep, [!i]);
                assert_eq!(fwd.await.unwrap(), Ok(()));
            }

            conn.close(0u32.into(), b"");
            let _ = server.await;
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn preregistration_stops_consume_budget_and_retire_at_limit() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(6, 4);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client_ep, host_ep, _service, _host_id, selector, conn, server) =
                service_pair(listener.local_addr().unwrap(), LIMITS).await;

            // Send a complete Open frame and immediately stop the host's sender
            // in the same flight so STOP_SENDING arrives before `stopped()` is
            // registered. `StopWatch::register` sees immediate Ready and charges
            // the budget, retiring the session at the threshold.
            let mut opened = 0usize;
            for _ in 0..32 {
                let Ok((mut tx, mut rx)) = conn.open_bi().await else {
                    break;
                };
                if tx.write_all(&selector.encode()).await.is_err() {
                    break;
                }
                let _ = tx.finish();
                let _ = rx.stop(1u32.into());
                let _ = rx.read(&mut [0]).await;
                opened += 1;
            }
            assert!(
                opened >= LIMITS.retire_at,
                "retired after {opened} attempts"
            );
            assert_eq!(server.await.unwrap(), Err(Error::SessionLimit));
            timeout(Duration::from_secs(5), conn.closed())
                .await
                .unwrap();
            assert!(is_session_limit_close(&conn));

            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    /// Relays datagrams between two endpoints and can hold back one direction,
    /// so that a transfer completes while its acknowledgement stays missing.
    /// The client has only IPv4 and the host only IPv6, so iroh cannot move
    /// the connection to a direct path around the relay.
    struct Relay {
        address: SocketAddr,
        hold_to_host: Arc<AtomicBool>,
        hold_to_client: Arc<AtomicBool>,
        _tasks: JoinSet<()>,
    }

    impl Relay {
        async fn start(host: SocketAddr) -> Self {
            // Datagrams queue here and in the socket, and are never dropped.
            async fn wait(hold: &AtomicBool) {
                while hold.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let back = Arc::new(tokio::net::UdpSocket::bind("[::1]:0").await.unwrap());
            back.connect(host).await.unwrap();
            let address = front.local_addr().unwrap();
            let hold_to_host = Arc::new(AtomicBool::new(false));
            let hold_to_client = Arc::new(AtomicBool::new(false));
            let client = Arc::new(Mutex::new(None));
            let mut tasks = JoinSet::new();
            tasks.spawn({
                let (front, back) = (front.clone(), back.clone());
                let (client, hold) = (client.clone(), hold_to_host.clone());
                async move {
                    let mut bytes = vec![0; 65_536];
                    while let Ok((count, from)) = front.recv_from(&mut bytes).await {
                        *client.lock().unwrap() = Some(from);
                        wait(&hold).await;
                        let _ = back.send(&bytes[..count]).await;
                    }
                }
            });
            tasks.spawn({
                let hold = hold_to_client.clone();
                async move {
                    let mut bytes = vec![0; 65_536];
                    while let Ok(count) = back.recv(&mut bytes).await {
                        wait(&hold).await;
                        let to = *client.lock().unwrap();
                        if let Some(to) = to {
                            let _ = front.send_to(&bytes[..count], to).await;
                        }
                    }
                }
            });
            Self {
                address,
                hold_to_host,
                hold_to_client,
                _tasks: tasks,
            }
        }
    }

    struct Transfer {
        app: TcpStream,
        target: TcpStream,
        forward: tokio::task::JoinHandle<Result<(), Error>>,
    }

    impl Transfer {
        /// Prove that both directions still carry data.
        async fn exchange(&mut self) {
            self.app.write_all(b"ask").await.unwrap();
            let mut bytes = [0; 3];
            self.target.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ask");
            self.target.write_all(b"say").await.unwrap();
            self.app.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"say");
        }

        async fn finish_request(&mut self) {
            self.app.shutdown().await.unwrap();
            assert_eq!(self.target.read(&mut [0]).await.unwrap(), 0);
        }

        async fn finish_reply(&mut self) {
            self.target.shutdown().await.unwrap();
            assert_eq!(self.app.read(&mut [0]).await.unwrap(), 0);
        }

        async fn finish(mut self) {
            self.exchange().await;
            self.finish_request().await;
            self.finish_reply().await;
            assert_eq!(self.forward.await.unwrap(), Ok(()));
        }
    }

    /// One served connection, with a view of the accounting on both endpoints.
    struct Serving {
        listener: TcpListener,
        client_ep: Endpoint,
        host_ep: Endpoint,
        service: Arc<Service>,
        host_id: EndpointId,
        connection: Connection,
        host: Arc<RegistrationBudget>,
        client: Arc<RegistrationBudget>,
        server: tokio::task::JoinHandle<Result<(), Error>>,
        relay: Option<Relay>,
        leaked: Vec<RecvStream>,
    }

    impl Serving {
        const SELECTOR: Open = Open {
            service: [0x51; 16],
            grant: [0x52; 16],
        };

        async fn start(host: StopLimits, client: StopLimits) -> Self {
            Self::start_by(host, client, false).await
        }

        async fn start_by(host: StopLimits, client: StopLimits, relayed: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (host_key, client_key) = (SecretKey::generate(), SecretKey::generate());
            let host_id = host_key.public();
            let catalog = format!("services:\n  web: {}\n", listener.local_addr().unwrap());
            let service = Service::new(client_key.public(), Self::SELECTOR, &catalog).unwrap();
            let service = Arc::new(service);
            let bind = if relayed { "[::1]:0" } else { "127.0.0.1:0" };
            let host_route = Route::Direct(bind.parse().unwrap());
            let host_ep = Endpoint::bind(host_key, client_key.public(), host_route)
                .await
                .unwrap();
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();
            let mut address = host_ep.address();
            let mut relay = None;
            if relayed {
                let iroh::TransportAddr::Ip(direct) = address else {
                    panic!("expected a direct route");
                };
                let started = Relay::start(direct).await;
                address = iroh::TransportAddr::Ip(started.address);
                relay = Some(started);
            }
            let (outgoing, incoming) = tokio::join!(client_ep.connect(address), host_ep.accept());
            let (connection, incoming) = (outgoing.unwrap(), incoming.unwrap());
            let client = connection_budget_with_limits(&connection, client).unwrap();
            let budget = connection_budget_with_limits(&incoming, host).unwrap();
            let server = tokio::spawn({
                let service = service.clone();
                async move { service.serve_with_limits(incoming, host).await }
            });
            Self {
                listener,
                client_ep,
                host_ep,
                service,
                host_id,
                connection,
                host: budget,
                client,
                server,
                relay,
                leaked: Vec::new(),
            }
        }

        async fn attempt(&self) -> (TcpStream, tokio::task::JoinHandle<Result<(), Error>>) {
            let (app, socket) = loopback_pair().await;
            let (connection, host_id) = (self.connection.clone(), self.host_id);
            let forward =
                tokio::spawn(
                    async move { forward(&connection, host_id, Self::SELECTOR, socket).await },
                );
            (app, forward)
        }

        async fn open(&self) -> Transfer {
            let (app, forward) = self.attempt().await;
            let (target, _) = timeout(Duration::from_secs(5), self.listener.accept())
                .await
                .expect("an authorized open was not dialed")
                .unwrap();
            let mut transfer = Transfer {
                app,
                target,
                forward,
            };
            transfer.exchange().await;
            transfer
        }

        async fn refusal(&self) -> Error {
            let (_app, forward) = self.attempt().await;
            let error = forward.await.unwrap().unwrap_err();
            self.expect_no_dial().await;
            error
        }

        async fn expect_no_dial(&self) {
            let dial = timeout(Duration::from_millis(100), self.listener.accept()).await;
            assert!(dial.is_err(), "a refused open reached the target");
        }

        /// Charge one host entry. The client resets its half and never stops
        /// the host's, so noq keeps the host's registration.
        async fn charge_host(&mut self) {
            let charged = self.host.charged.load(Ordering::SeqCst);
            let (tx, rx, mut target) = self.open_raw().await;
            reset_raw(tx, &mut target).await;
            self.leaked.push(rx);
            assert_eq!(self.host.charged.load(Ordering::SeqCst), charged + 1);
        }

        async fn open_raw(&self) -> (SendStream, RecvStream, TcpStream) {
            let (mut tx, mut rx) = self.connection.open_bi().await.unwrap();
            tx.write_all(&Self::SELECTOR.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
            let (target, _) = self.listener.accept().await.unwrap();
            (tx, rx, target)
        }

        async fn expect_retired_close(self) {
            assert_eq!(
                timeout(Duration::from_secs(5), self.server)
                    .await
                    .expect("the drained connection stayed open")
                    .unwrap(),
                Err(Error::SessionLimit)
            );
            timeout(Duration::from_secs(5), self.connection.closed())
                .await
                .unwrap();
            assert!(is_session_limit_close(&self.connection));
            drop(self.leaked);
            self.client_ep.close().await;
            self.host_ep.close().await;
        }

        async fn close(self) {
            assert!(!self.host.is_retired());
            assert!(self.connection.close_reason().is_none());
            self.connection.close(0u32.into(), b"");
            let _ = self.server.await;
            self.client_ep.close().await;
            self.host_ep.close().await;
        }
    }

    async fn reset_raw(mut tx: SendStream, target: &mut TcpStream) {
        tx.reset(1u32.into()).unwrap();
        assert!(target.read(&mut [0]).await.is_err());
    }

    async fn eventually(what: &str, check: impl Fn() -> bool) {
        timeout(Duration::from_secs(5), async {
            while !check() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    fn is_tracked(id: usize) -> bool {
        tracked().lock().unwrap().contains_key(&id)
    }

    fn free(budget: &RegistrationBudget) -> usize {
        budget.permits.available_permits()
    }

    fn charged(budget: &RegistrationBudget) -> usize {
        budget.charged.load(Ordering::SeqCst)
    }

    #[test]
    fn production_limits_leave_one_session_of_stream_credit_before_the_cap() {
        assert_eq!(STOP_BUDGET, 1024);
        assert_eq!(STOP_RETIRE, 984);
        assert_eq!(StopLimits::PRODUCTION.cap, STOP_BUDGET);
        assert_eq!(StopLimits::PRODUCTION.retire_at, STOP_RETIRE);
        assert_eq!(STOP_BUDGET - STOP_RETIRE, SESSION_CREDIT as usize);
    }

    #[tokio::test]
    async fn one_returned_entry_admits_one_of_two_opens_without_retiring() {
        timeout(Duration::from_secs(20), async {
            // Two charges and two live transfers fill the cap below the threshold.
            let mut lab = Serving::start(stops(4, 3), StopLimits::PRODUCTION).await;
            lab.charge_host().await;
            lab.charge_host().await;
            let mut sibling = lab.open().await;
            let returning = lab.open().await;
            assert_eq!((charged(&lab.host), free(&lab.host)), (2, 0));
            for _ in 0..3 {
                assert_eq!(lab.refusal().await, Error::Busy);
            }
            assert!(!lab.host.is_retired());

            // A clean finish returns exactly one entry, with 30 slots free.
            returning.finish().await;
            eventually("the returned entry", || free(&lab.host) == 1).await;
            let (first_app, first) = lab.attempt().await;
            let (second_app, second) = lab.attempt().await;
            let (target, _) = lab.listener.accept().await.unwrap();
            let (mut first, mut second) = (first, second);
            let (loser, app, forward) = tokio::select! {
                result = &mut first => (result, second_app, second),
                result = &mut second => (result, first_app, first),
            };
            // The winner still runs here, so its entry cannot have moved on.
            assert_eq!(loser.unwrap(), Err(Error::Busy));
            lab.expect_no_dial().await;
            let mut winner = Transfer {
                app,
                target,
                forward,
            };
            winner.exchange().await;
            assert_eq!((charged(&lab.host), free(&lab.host)), (2, 0));
            winner.finish().await;

            // The same session keeps accepting work after each refund.
            for _ in 0..3 {
                eventually("the returned entry", || free(&lab.host) == 1).await;
                lab.open().await.finish().await;
            }
            assert!(!lab.host.is_retired());

            // The third charge is permanent. It retires the connection without
            // another open, while the ordinary two-way sibling keeps its entry.
            eventually("the returned entry", || free(&lab.host) == 1).await;
            lab.charge_host().await;
            assert!(lab.host.is_retired());
            assert_eq!((charged(&lab.host), free(&lab.host)), (3, 0));
            assert_eq!(lab.refusal().await, Error::SessionLimit);
            sibling.exchange().await;
            sibling.finish().await;
            lab.expect_retired_close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_final_charges_retire_once_within_the_cap() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(9, 5);
            let mut lab = Serving::start(LIMITS, StopLimits::PRODUCTION).await;
            for _ in 0..3 {
                lab.charge_host().await;
            }
            let clean = lab.open().await;
            let (late_tx, late_rx, mut late_target) = lab.open_raw().await;
            let mut finals = Vec::new();
            for _ in 0..4 {
                finals.push(lab.open_raw().await);
            }
            assert_eq!((charged(&lab.host), free(&lab.host)), (3, 0));

            // Four charges cross the threshold together while opens compete.
            let barrier = Arc::new(tokio::sync::Barrier::new(8));
            let mut resets = JoinSet::new();
            for (tx, rx, mut target) in finals {
                let barrier = barrier.clone();
                resets.spawn(async move {
                    barrier.wait().await;
                    reset_raw(tx, &mut target).await;
                    rx
                });
            }
            let mut opens = JoinSet::new();
            for _ in 0..4 {
                let (app, socket) = loopback_pair().await;
                let (barrier, host_id) = (barrier.clone(), lab.host_id);
                let connection = lab.connection.clone();
                opens.spawn(async move {
                    let _app = app;
                    barrier.wait().await;
                    forward(&connection, host_id, Serving::SELECTOR, socket).await
                });
            }
            lab.leaked.extend(resets.join_all().await);
            for result in opens.join_all().await {
                assert!(matches!(result, Err(Error::Busy | Error::SessionLimit)));
            }
            lab.expect_no_dial().await;
            assert_eq!((charged(&lab.host), free(&lab.host)), (7, 0));
            assert!(lab.host.is_retired());

            // A transfer that fails after retirement is still inside the cap.
            reset_raw(late_tx, &mut late_target).await;
            lab.leaked.push(late_rx);
            assert_eq!((charged(&lab.host), free(&lab.host)), (8, 0));
            assert!(!lab.server.is_finished());
            clean.finish().await;
            let host = lab.host.clone();
            lab.expect_retired_close().await;
            assert!(charged(&host) + free(&host) <= LIMITS.cap);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn client_entry_stays_reserved_until_a_finished_upload_is_acknowledged() {
        timeout(Duration::from_secs(20), async {
            let lab = Serving::start_by(StopLimits::PRODUCTION, stops(1, 1), true).await;
            let relay = lab.relay.as_ref().unwrap();
            let mut transfer = lab.open().await;
            transfer.finish_reply().await;
            assert_eq!(free(&lab.client), 0);

            // The target receives the whole request, but its acknowledgement
            // cannot reach the client. The worker exits and keeps the entry.
            relay.hold_to_client.store(true, Ordering::SeqCst);
            transfer.finish_request().await;
            assert_eq!(transfer.forward.await.unwrap(), Ok(()));
            assert_eq!(lab.client.pending_acks.load(Ordering::SeqCst), 1);
            assert_eq!((charged(&lab.client), free(&lab.client)), (0, 0));
            assert_eq!(lab.refusal().await, Error::Busy);

            relay.hold_to_client.store(false, Ordering::SeqCst);
            eventually("the acknowledgement", || free(&lab.client) == 1).await;
            lab.open().await.finish().await;
            assert!(!lab.client.is_retired());
            lab.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn host_entry_stays_reserved_and_delays_the_close_until_acknowledged() {
        timeout(Duration::from_secs(20), async {
            let mut lab = Serving::start_by(stops(2, 1), StopLimits::PRODUCTION, true).await;
            let mut transfer = lab.open().await;
            lab.charge_host().await;
            assert!(lab.host.is_retired());
            transfer.finish_request().await;
            let relay = lab.relay.as_ref().unwrap();

            relay.hold_to_host.store(true, Ordering::SeqCst);
            transfer.target.write_all(b"last").await.unwrap();
            transfer.target.shutdown().await.unwrap();
            let mut reply = Vec::new();
            transfer.app.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"last");
            assert_eq!(transfer.forward.await.unwrap(), Ok(()));
            eventually("the host worker", || {
                lab.host.admitted.load(Ordering::SeqCst) == 0
            })
            .await;
            assert_eq!(lab.host.pending_acks.load(Ordering::SeqCst), 1);
            assert_eq!((charged(&lab.host), free(&lab.host)), (1, 0));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !lab.server.is_finished(),
                "closed before the acknowledgement"
            );
            assert!(lab.connection.close_reason().is_none());

            relay.hold_to_host.store(false, Ordering::SeqCst);
            lab.expect_retired_close().await;
        })
        .await
        .unwrap();
    }

    /// The margin that production leaves after its last permitted charge.
    const ONE_CHARGE_LEFT: StopLimits = stops(STOP_BUDGET - STOP_RETIRE + 1, 1);

    #[tokio::test]
    async fn host_margin_covers_every_slot_and_drains_the_other_transfers() {
        timeout(Duration::from_secs(30), async {
            let lab = Serving::start(ONE_CHARGE_LEFT, StopLimits::PRODUCTION).await;
            let mut live = Vec::new();
            for _ in 0..PEER_FORWARDS {
                live.push(lab.open().await);
            }
            assert_eq!((charged(&lab.host), free(&lab.host)), (0, 9));
            assert_eq!(lab.refusal().await, Error::Busy);
            assert!(!lab.host.is_retired());

            // One target reset retires the host with every other slot in use.
            let Transfer {
                app,
                target,
                forward,
            } = live.pop().unwrap();
            target.set_zero_linger().unwrap();
            drop(target);
            assert_eq!(forward.await.unwrap(), Err(Error::Interrupted));
            drop(app);
            eventually("retirement", || lab.host.is_retired()).await;
            assert_eq!((charged(&lab.host), free(&lab.host)), (1, 9));
            assert_eq!(lab.refusal().await, Error::SessionLimit);
            assert_eq!(live.len(), 31);
            for transfer in &mut live {
                transfer.exchange().await;
            }
            for transfer in live {
                assert!(!lab.server.is_finished());
                transfer.finish().await;
            }
            let service = lab.service.clone();
            lab.expect_retired_close().await;
            assert_eq!(service.streams.available_permits(), PEER_FORWARDS);
            assert_eq!(service.connections.available_permits(), CONNECTIONS);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn client_burst_is_busy_until_acknowledgements_return_without_retiring() {
        timeout(Duration::from_secs(30), async {
            // Unacknowledged finishes outlive their workers on the client, so
            // they can use up its margin while every host slot is free.
            let lab = Serving::start_by(StopLimits::PRODUCTION, ONE_CHARGE_LEFT, true).await;
            let relay = lab.relay.as_ref().unwrap();
            let mut finished = Vec::new();
            for _ in 0..PEER_FORWARDS {
                let mut transfer = lab.open().await;
                transfer.finish_reply().await;
                finished.push(transfer);
            }
            relay.hold_to_client.store(true, Ordering::SeqCst);
            for mut transfer in finished {
                transfer.finish_request().await;
                assert_eq!(transfer.forward.await.unwrap(), Ok(()));
            }
            eventually("the host slots", || {
                lab.service.streams.available_permits() == PEER_FORWARDS
            })
            .await;
            assert_eq!(lab.client.pending_acks.load(Ordering::SeqCst), 32);
            assert_eq!((charged(&lab.client), free(&lab.client)), (0, 9));

            let mut opens = Vec::new();
            for _ in 0..12 {
                opens.push(lab.attempt().await);
            }
            eventually("the local refusals", || {
                opens.iter().filter(|(_, open)| open.is_finished()).count() == 3
            })
            .await;
            let (refused, mut waiting): (Vec<_>, Vec<_>) =
                opens.into_iter().partition(|(_, open)| open.is_finished());
            for (_app, open) in refused {
                assert_eq!(open.await.unwrap(), Err(Error::Busy));
            }
            // 32 finishes and nine waiting opens hold all 41 entries.
            assert_eq!(waiting.len(), 9);
            assert_eq!((charged(&lab.client), free(&lab.client)), (0, 0));
            assert!(!lab.client.is_retired());

            // Exactly the nine that hold entries reach the target and finish.
            relay.hold_to_client.store(false, Ordering::SeqCst);
            for (app, _) in &mut waiting {
                app.shutdown().await.unwrap();
            }
            for _ in 0..waiting.len() {
                let (mut target, _) = lab.listener.accept().await.unwrap();
                assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
                target.shutdown().await.unwrap();
            }
            for (mut app, open) in waiting {
                assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(open.await.unwrap(), Ok(()));
            }
            lab.expect_no_dial().await;
            eventually("the acknowledgements", || free(&lab.client) == 41).await;
            lab.open().await.finish().await;
            assert!(!lab.client.is_retired());
            lab.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn partial_request_from_before_retirement_cannot_delay_the_drain() {
        timeout(Duration::from_secs(20), async {
            let mut lab = Serving::start(stops(5, 1), StopLimits::PRODUCTION).await;
            let sibling = lab.open().await;
            let (mut partial_tx, _partial_rx) = lab.connection.open_bi().await.unwrap();
            partial_tx.write_all(&[2, 0]).await.unwrap();
            eventually("the partial request", || {
                lab.service.streams.available_permits() == PEER_FORWARDS - 2
            })
            .await;

            lab.charge_host().await;
            assert!(lab.host.is_retired());
            sibling.finish().await;
            // The partial request could otherwise wait for its CONTROL deadline.
            let server = timeout(Duration::from_secs(2), &mut lab.server);
            assert_eq!(
                server
                    .await
                    .expect("a partial request held the drain")
                    .unwrap(),
                Err(Error::SessionLimit)
            );
            lab.connection.closed().await;
            assert!(is_session_limit_close(&lab.connection));
            assert_eq!(lab.service.streams.available_permits(), PEER_FORWARDS);
            lab.client_ep.close().await;
            lab.host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn half_closed_transfer_drains_after_its_own_entry_returned() {
        timeout(Duration::from_secs(20), async {
            let mut lab = Serving::start(stops(2, 2), StopLimits::PRODUCTION).await;
            let mut sibling = lab.open().await;
            sibling.finish_reply().await;
            eventually("the reply's acknowledgement", || free(&lab.host) == 2).await;

            // Every entry is charged, so the sibling holds none and only the
            // transfer count keeps the connection open for its upload.
            lab.charge_host().await;
            lab.charge_host().await;
            assert_eq!((charged(&lab.host), free(&lab.host)), (2, 0));
            assert_eq!(lab.refusal().await, Error::SessionLimit);
            assert!(!lab.server.is_finished());
            let body = vec![0x5a; 256 * 1024];
            let mut received = Vec::new();
            let (sent, read) = tokio::join!(
                async {
                    sibling.app.write_all(&body).await?;
                    sibling.app.shutdown().await
                },
                sibling.target.read_to_end(&mut received)
            );
            sent.unwrap();
            assert_eq!(read.unwrap(), body.len());
            assert!(received == body);
            assert_eq!(sibling.forward.await.unwrap(), Ok(()));
            lab.expect_retired_close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retiring_boundary_preserves_sibling_races_one_slot_and_recovers_on_new_session() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(6, 5);
            let mut lab = Serving::start(LIMITS, StopLimits::PRODUCTION).await;
            let sibling = lab.open().await;
            for _ in 0..(LIMITS.retire_at - 1) {
                lab.charge_host().await;
            }
            assert_eq!((charged(&lab.host), free(&lab.host)), (4, 1));

            // One charge below the threshold, ten opens race for one entry.
            let race = async |lab: &Serving| {
                let barrier = Arc::new(tokio::sync::Barrier::new(10));
                let mut racers = Vec::new();
                for _ in 0..10 {
                    let (app, socket) = loopback_pair().await;
                    let (barrier, host_id) = (barrier.clone(), lab.host_id);
                    let connection = lab.connection.clone();
                    racers.push((
                        app,
                        tokio::spawn(async move {
                            barrier.wait().await;
                            forward(&connection, host_id, Serving::SELECTOR, socket).await
                        }),
                    ));
                }
                racers
            };
            let racers = race(&lab).await;
            let (mut target, _) = lab.listener.accept().await.unwrap();
            lab.expect_no_dial().await;
            target.shutdown().await.unwrap();
            let mut results = Vec::new();
            for (mut app, racer) in racers {
                let _ = app.shutdown().await;
                results.push(racer.await.unwrap());
            }
            let count = |wanted| results.iter().filter(|result| **result == wanted).count();
            assert_eq!(count(Ok(())), 1);
            assert_eq!(count(Err(Error::Busy)), 9);
            eventually("the winner's entry", || free(&lab.host) == 1).await;
            assert!(!lab.host.is_retired());

            // After the last charge, the same race has no winner.
            lab.charge_host().await;
            let mut results = Vec::new();
            for (_app, racer) in race(&lab).await {
                results.push(racer.await.unwrap());
            }
            assert_eq!(results, [Err(Error::SessionLimit); 10]);
            lab.expect_no_dial().await;
            sibling.finish().await;

            // An explicit new session starts with a fresh budget.
            timeout(Duration::from_secs(5), &mut lab.server)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            timeout(Duration::from_secs(5), lab.connection.closed())
                .await
                .unwrap();
            assert!(is_session_limit_close(&lab.connection));
            let (fresh, incoming) = tokio::join!(
                lab.client_ep.connect(lab.host_ep.address()),
                lab.host_ep.accept()
            );
            lab.connection = fresh.unwrap();
            let incoming = incoming.unwrap();
            lab.host = connection_budget_with_limits(&incoming, LIMITS).unwrap();
            let service = lab.service.clone();
            lab.server =
                tokio::spawn(async move { service.serve_with_limits(incoming, LIMITS).await });
            lab.open().await.finish().await;
            lab.leaked.clear();
            lab.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn zero_leak_saturation_at_small_limit_returns_busy_without_retiring() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(4, 1);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client_ep, host_ep, _service, host_id, selector, conn, server) =
                service_pair(listener.local_addr().unwrap(), LIMITS).await;

            // Hold every entry with healthy transfers (no charges).
            let mut active = Vec::new();
            for _ in 0..LIMITS.cap {
                let (mut app, sock) = loopback_pair().await;
                let fwd = tokio::spawn({
                    let conn = conn.clone();
                    async move { forward(&conn, host_id, selector, sock).await }
                });
                let (mut target, _) = listener.accept().await.unwrap();
                app.write_all(b"z").await.unwrap();
                assert_eq!(target.read_u8().await.unwrap(), b'z');
                active.push((app, target, fwd));
            }

            // One more Open must be refused as Busy without retiring.
            let (_app5, sock5) = loopback_pair().await;
            assert_eq!(
                forward(&conn, host_id, selector, sock5).await,
                Err(Error::Busy)
            );
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );

            // Finish every healthy transfer cleanly.
            for (mut app, mut target, fwd) in active {
                app.shutdown().await.unwrap();
                assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
                target.shutdown().await.unwrap();
                assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(fwd.await.unwrap(), Ok(()));
            }

            // Session must still be alive and accept a subsequent clean transfer.
            let (mut app6, sock6) = loopback_pair().await;
            let fwd6 = tokio::spawn({
                let conn = conn.clone();
                async move { forward(&conn, host_id, selector, sock6).await }
            });
            let (mut target6, _) = listener.accept().await.unwrap();
            app6.write_all(b"still-open").await.unwrap();
            app6.shutdown().await.unwrap();
            let mut b = Vec::new();
            target6.read_to_end(&mut b).await.unwrap();
            assert_eq!(b, b"still-open");
            target6.shutdown().await.unwrap();
            assert_eq!(app6.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(fwd6.await.unwrap(), Ok(()));

            conn.close(0u32.into(), b"");
            let _ = server.await;
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn non_session_errors_are_not_mislabeled_as_exhaustion() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(5, 3);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client_ep, host_ep, _service, host_id, selector, conn, server) =
                service_pair(listener.local_addr().unwrap(), LIMITS).await;
            let wrong_selector = Open {
                service: [0x99; 16],
                grant: [0x88; 16],
            };

            // 1. Denied opens never return SessionLimit and never consume stop budget.
            for _ in 0..8 {
                let (_app, sock) = loopback_pair().await;
                assert_eq!(
                    forward(&conn, host_id, wrong_selector, sock).await,
                    Err(Error::Denied)
                );
            }

            // 2. Ordinary target reset returns Interrupted (code 1), never SessionLimit.
            let (mut app, sock) = loopback_pair().await;
            let fwd = tokio::spawn({
                let conn = conn.clone();
                async move { forward(&conn, host_id, selector, sock).await }
            });
            let (mut target, _) = listener.accept().await.unwrap();
            app.write_all(b"m").await.unwrap();
            assert_eq!(target.read_u8().await.unwrap(), b'm');
            target.set_zero_linger().unwrap();
            drop(target);
            assert_eq!(fwd.await.unwrap(), Err(Error::Interrupted));
            drop(app);

            // 3. Hold one healthy sibling and reach the threshold beside it. The
            //    target reset above is the first charge.
            let (mut sib_app, sib_sock) = loopback_pair().await;
            let sib_fwd = tokio::spawn({
                let conn = conn.clone();
                async move { forward(&conn, host_id, selector, sib_sock).await }
            });
            let (mut sib_target, _) = listener.accept().await.unwrap();
            sib_app.write_all(b"s").await.unwrap();
            assert_eq!(sib_target.read_u8().await.unwrap(), b's');

            let mut held_rx = Vec::new();
            for _ in 0..(LIMITS.retire_at - 1) {
                let (mut tx, mut rx) = conn.open_bi().await.unwrap();
                tx.write_all(&selector.encode()).await.unwrap();
                assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
                let (mut t, _) = listener.accept().await.unwrap();
                tx.reset(1u32.into()).unwrap();
                assert!(t.read(&mut [0]).await.is_err());
                held_rx.push(rx);
            }

            // An authorized Open is refused as retired.
            let (_r_app, r_sock) = loopback_pair().await;
            assert_eq!(
                forward(&conn, host_id, selector, r_sock).await,
                Err(Error::SessionLimit)
            );

            // Even while retiring, an unauthorized raw Open must still receive Status::Denied!
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            tx.write_all(&wrong_selector.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Denied);

            // Finish healthy sibling cleanly.
            sib_app.shutdown().await.unwrap();
            assert_eq!(sib_target.read(&mut [0]).await.unwrap(), 0);
            sib_target.shutdown().await.unwrap();
            assert_eq!(sib_app.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(sib_fwd.await.unwrap(), Ok(()));

            assert_eq!(server.await.unwrap(), Err(Error::SessionLimit));
            drop(held_rx);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn new_requests_cannot_keep_a_drained_retiring_connection_alive() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(7, 3);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client_ep, host_ep, _service, host_id, selector, conn, server) =
                service_pair(listener.local_addr().unwrap(), LIMITS).await;

            // 1. Retire beside one healthy sibling.
            let (mut sib_app, sib_sock) = loopback_pair().await;
            let sib_fwd = tokio::spawn({
                let conn = conn.clone();
                async move { forward(&conn, host_id, selector, sib_sock).await }
            });
            let (mut sib_target, _) = listener.accept().await.unwrap();
            sib_app.write_all(b"h").await.unwrap();
            assert_eq!(sib_target.read_u8().await.unwrap(), b'h');

            let mut held_rx = Vec::new();
            for _ in 0..LIMITS.retire_at {
                let (mut tx, mut rx) = conn.open_bi().await.unwrap();
                tx.write_all(&selector.encode()).await.unwrap();
                assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
                let (mut t, _) = listener.accept().await.unwrap();
                tx.reset(1u32.into()).unwrap();
                assert!(t.read(&mut [0]).await.is_err());
                held_rx.push(rx);
            }
            let (_rej_app, rej_sock) = loopback_pair().await;
            assert_eq!(
                forward(&conn, host_id, selector, rej_sock).await,
                Err(Error::SessionLimit)
            );

            // 2. Flood the retiring connection with new slow-loris and Open streams
            //    that never finish sending frames while the healthy sibling completes.
            let flood_conn = conn.clone();
            let flood = tokio::spawn(async move {
                let mut streams = Vec::new();
                while let Ok((mut tx, rx)) = flood_conn.open_bi().await {
                    // Half-open silent stream that would otherwise wait 5 s on Request::read.
                    let _ = tx.write_all(&[2, 0]).await;
                    streams.push((tx, rx));
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });

            tokio::time::sleep(Duration::from_millis(40)).await;
            sib_app.shutdown().await.unwrap();
            assert_eq!(sib_target.read(&mut [0]).await.unwrap(), 0);
            sib_target.shutdown().await.unwrap();
            assert_eq!(sib_app.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(sib_fwd.await.unwrap(), Ok(()));

            // 3. The retiring connection MUST close promptly (well under CONTROL = 5 s)
            //    despite the continuous flood of new streams!
            let start = tokio::time::Instant::now();
            assert_eq!(
                timeout(Duration::from_secs(2), server)
                    .await
                    .expect("flood kept drained retiring connection alive")
                    .unwrap(),
                Err(Error::SessionLimit)
            );
            assert!(start.elapsed() < Duration::from_secs(2));
            timeout(Duration::from_secs(2), conn.closed())
                .await
                .unwrap();
            assert!(is_session_limit_close(&conn));
            let _ = flood.await;
            drop(held_rx);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_and_reentered_serve_shares_connection_stop_budget() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(6, 4);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host_key = SecretKey::generate();
            let client_key = SecretKey::generate();
            let host_id = host_key.public();
            let selector = Open {
                service: [0x33; 16],
                grant: [0x44; 16],
            };
            let service = Arc::new(
                Service::new(
                    client_key.public(),
                    selector,
                    &format!("services:\n  web: {}\n", listener.local_addr().unwrap()),
                )
                .unwrap(),
            );
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host_ep = Endpoint::bind(host_key, client_key.public(), route.clone())
                .await
                .unwrap();
            let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();
            let (client_conn, host_conn) =
                tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let client_conn = client_conn.unwrap();
            let host_conn = host_conn.unwrap();

            // Stop one charge short of the threshold in the first serve call.
            let first = tokio::spawn({
                let service = service.clone();
                let host_conn = host_conn.clone();
                async move { service.serve_with_limits(host_conn, LIMITS).await }
            });
            let mut held_rx = Vec::new();
            for _ in 0..(LIMITS.retire_at - 1) {
                let (mut tx, mut rx) = client_conn.open_bi().await.unwrap();
                tx.write_all(&selector.encode()).await.unwrap();
                assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
                let (mut t, _) = listener.accept().await.unwrap();
                tx.reset(1u32.into()).unwrap();
                assert!(t.read(&mut [0]).await.is_err());
                held_rx.push(rx);
            }
            // Cancel the first serve invocation and re-enter serve on the same Connection.
            first.abort();
            let _ = first.await;

            let second = tokio::spawn({
                let service = service.clone();
                let host_conn = host_conn.clone();
                async move { service.serve_with_limits(host_conn, LIMITS).await }
            });
            // The charges carry over, so one more reset must retire it.
            let (mut tx, mut rx) = client_conn.open_bi().await.unwrap();
            tx.write_all(&selector.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
            let (mut t, _) = listener.accept().await.unwrap();
            tx.reset(1u32.into()).unwrap();
            assert!(t.read(&mut [0]).await.is_err());
            held_rx.push(rx);

            assert_eq!(second.await.unwrap(), Err(Error::SessionLimit));
            timeout(Duration::from_secs(5), client_conn.closed())
                .await
                .unwrap();
            assert!(is_session_limit_close(&client_conn));
            drop((held_rx, host_conn, client_conn));
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn dropping_last_client_connection_handle_closes_connection_and_removes_budget() {
        timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host_key = SecretKey::generate();
            let client_key = SecretKey::generate();
            let host_id = host_key.public();
            let selector = Open {
                service: [0x55; 16],
                grant: [0x66; 16],
            };
            let service = Arc::new(
                Service::new(
                    client_key.public(),
                    selector,
                    &format!("services:\n  web: {}\n", listener.local_addr().unwrap()),
                )
                .unwrap(),
            );
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host_ep = Endpoint::bind(host_key, client_key.public(), route.clone())
                .await
                .unwrap();
            let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();
            let (client_conn, host_conn) =
                tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let client_conn = client_conn.unwrap();
            let host_conn = host_conn.unwrap();
            let client_id = client_conn.stable_id();
            let server = tokio::spawn({
                let service = service.clone();
                let host_conn = host_conn.clone();
                async move { service.serve(host_conn).await }
            });

            // Run one clean forward so that the client connection has a budget.
            let (mut app, sock) = loopback_pair().await;
            let fwd = tokio::spawn({
                let conn = client_conn.clone();
                async move { forward(&conn, host_id, selector, sock).await }
            });
            let (mut target, _) = listener.accept().await.unwrap();
            app.write_all(b"w").await.unwrap();
            app.shutdown().await.unwrap();
            assert_eq!(target.read_u8().await.unwrap(), b'w');
            assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
            target.shutdown().await.unwrap();
            assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(fwd.await.unwrap(), Ok(()));
            assert!(is_tracked(client_id));

            // Drop the caller's last handle without closing the connection. The
            // accounting holds only weak handles, so it closes and is released.
            drop(client_conn);
            timeout(Duration::from_secs(5), host_conn.closed())
                .await
                .expect("the accounting kept the connection open");
            let _ = server.await;
            eventually("the budget's removal", || !is_tracked(client_id)).await;

            drop(host_conn);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn explicit_stream_reset_code_one_is_not_mislabeled_during_budget_close() {
        struct SignalWaker(Notify);
        impl std::task::Wake for SignalWaker {
            fn wake(self: Arc<Self>) {
                self.0.notify_one();
            }
        }

        timeout(Duration::from_secs(15), async {
            let (client_ep, host_ep, client_conn, host_conn) = pair().await;
            host_conn.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
            let peer_host_id = client_conn.remote_id();
            let selector = Open {
                service: [0x77; 16],
                grant: [0x88; 16],
            };
            let (app, sock) = loopback_pair().await;
            let mut fwd = Box::pin(forward(&client_conn, peer_host_id, selector, sock));

            // Drive `fwd` only until the host reads the Open frame, then re-arm
            // `fwd` with a dedicated waker so we can prove the client received
            // `RESET_STREAM(1)` BEFORE the host sends `ApplicationClosed(2)`.
            let (mut send, mut recv) = tokio::select! {
                _ = &mut fwd => panic!("forward ended before host accepted Open"),
                pair = async {
                    let (send, mut recv) = host_conn.accept_bi().await.unwrap();
                    let _ = Open::read(&mut recv).await.unwrap();
                    (send, recv)
                } => pair,
            };

            let reset_arrived = Arc::new(SignalWaker(Notify::new()));
            let waker = std::task::Waker::from(Arc::clone(&reset_arrived));
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                fwd.as_mut().poll(&mut cx).is_pending(),
                "forward finished before host sent Status or reset"
            );

            let notified = reset_arrived.0.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            send.reset(1u32.into()).unwrap();
            recv.stop(1u32.into()).unwrap();

            // Wait until the client QUIC receiver actually wakes `Status::read`
            // for `RESET_STREAM(1)`, without polling `fwd` yet.
            timeout(Duration::from_secs(5), notified)
                .await
                .expect("client did not observe stream reset before connection close");
            assert!(
                client_conn.close_reason().is_none(),
                "connection closed unexpectedly before budget close"
            );

            host_conn.close(SESSION_BUDGET_CODE.into(), b"budget");
            let closed = timeout(Duration::from_secs(5), client_conn.closed())
                .await
                .unwrap();
            assert!(matches!(
                closed,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.error_code == SESSION_BUDGET_CODE.into()
            ));

            // Both stream reset (code 1) and connection close (code 2) are now
            // present simultaneously on `client_conn`; explicit code 1 must win.
            assert_eq!(fwd.await, Err(Error::Interrupted));
            drop(app);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_serve_on_same_connection_is_rejected_without_truncating_siblings() {
        timeout(Duration::from_secs(20), async {
            const LIMITS: StopLimits = stops(4, 2);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host_key = SecretKey::generate();
            let client_key = SecretKey::generate();
            let host_id = host_key.public();
            let selector = Open {
                service: [0x21; 16],
                grant: [0x22; 16],
            };
            let service = Arc::new(
                Service::new(
                    client_key.public(),
                    selector,
                    &format!("services:\n  web: {}\n", listener.local_addr().unwrap()),
                )
                .unwrap(),
            );
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host_ep = Endpoint::bind(host_key, client_key.public(), route.clone())
                .await
                .unwrap();
            let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();
            let (client_conn, host_conn) =
                tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let client_conn = client_conn.unwrap();
            let host_conn = host_conn.unwrap();

            let first = tokio::spawn({
                let service = service.clone();
                let host_conn = host_conn.clone();
                async move { service.serve_with_limits(host_conn, LIMITS).await }
            });

            // Establish a live healthy sibling on the first serve owner.
            let (mut app, sock) = loopback_pair().await;
            let fwd = tokio::spawn({
                let conn = client_conn.clone();
                async move { forward(&conn, host_id, selector, sock).await }
            });
            let (mut target, _) = listener.accept().await.unwrap();
            app.write_all(b"sib").await.unwrap();
            let mut buf = [0; 3];
            target.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"sib");

            // Fill all remaining connection slots (`CONNECTIONS = 4`) so
            // the service is at full capacity when the duplicate `serve` runs.
            let mut fillers = Vec::new();
            let mut filler_tasks = Vec::new();
            for _ in 1..CONNECTIONS {
                let (c, h) = tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
                let (c, h) = (c.unwrap(), h.unwrap());
                let task = tokio::spawn({
                    let service = service.clone();
                    let h = h.clone();
                    async move { service.serve_with_limits(h, LIMITS).await }
                });
                // Verify the filler connection is admitted and serving.
                let (mut f_app, f_sock) = loopback_pair().await;
                let f_fwd = tokio::spawn({
                    let c = c.clone();
                    async move { forward(&c, host_id, selector, f_sock).await }
                });
                let (mut f_target, _) = listener.accept().await.unwrap();
                f_app.shutdown().await.unwrap();
                assert_eq!(f_target.read(&mut [0]).await.unwrap(), 0);
                f_target.shutdown().await.unwrap();
                assert_eq!(f_app.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(f_fwd.await.unwrap(), Ok(()));
                fillers.push((c, h));
                filler_tasks.push(task);
            }

            // At full 4-slot capacity, a duplicate `serve` on the same active
            // `Connection` must fail with Busy WITHOUT closing `host_conn` or
            // interrupting its healthy sibling.
            assert_eq!(
                service.serve_with_limits(host_conn.clone(), LIMITS).await,
                Err(Error::Busy)
            );
            assert!(client_conn.close_reason().is_none());

            // Meanwhile, a distinct 5th connection at capacity must still be
            // rejected and closed with `Busy`.
            let (fifth_c, fifth_h) =
                tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let (fifth_c, fifth_h) = (fifth_c.unwrap(), fifth_h.unwrap());
            assert_eq!(
                service.serve_with_limits(fifth_h, LIMITS).await,
                Err(Error::Busy)
            );
            let fifth_closed = timeout(Duration::from_secs(5), fifth_c.closed())
                .await
                .unwrap();
            assert!(matches!(
                fifth_closed,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.error_code == 1u32.into()
            ));

            // Original sibling finishes cleanly after both rejected calls.
            app.shutdown().await.unwrap();
            assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
            target.write_all(b"done").await.unwrap();
            target.shutdown().await.unwrap();
            let mut rep = Vec::new();
            app.read_to_end(&mut rep).await.unwrap();
            assert_eq!(rep, b"done");
            assert_eq!(fwd.await.unwrap(), Ok(()));

            client_conn.close(0u32.into(), b"");
            for (c, h) in fillers {
                c.close(0u32.into(), b"");
                drop(h);
            }
            let _ = first.await;
            for task in filler_tasks {
                let _ = task.await;
            }
            drop(host_conn);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reentered_serve_wakes_and_closes_when_cancelled_worker_consumes_final_permit() {
        timeout(Duration::from_secs(15), async {
            const LIMITS: StopLimits = stops(3, 2);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host_key = SecretKey::generate();
            let client_key = SecretKey::generate();
            let host_id = host_key.public();
            let selector = Open {
                service: [0x25; 16],
                grant: [0x26; 16],
            };
            let service = Arc::new(
                Service::new(
                    client_key.public(),
                    selector,
                    &format!("services:\n  web: {}\n", listener.local_addr().unwrap()),
                )
                .unwrap(),
            );
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host_ep = Endpoint::bind(host_key, client_key.public(), route.clone())
                .await
                .unwrap();
            let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();
            let (client_conn, host_conn) =
                tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let client_conn = client_conn.unwrap();
            let host_conn = host_conn.unwrap();

            let first = tokio::spawn({
                let service = service.clone();
                let host_conn = host_conn.clone();
                async move { service.serve_with_limits(host_conn, LIMITS).await }
            });

            // Make the first charge with a real local reset without STOP_SENDING.
            let (mut tx, mut rx) = client_conn.open_bi().await.unwrap();
            tx.write_all(&selector.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
            let (mut target, _) = listener.accept().await.unwrap();
            tx.reset(1u32.into()).unwrap();
            assert!(target.read(&mut [0]).await.is_err());

            // Cancel the first serve owner and hold the permit of the final
            // charge, as a cancelled worker does until its Drop runs. The
            // replacement serve starts in between.
            first.abort();
            let _ = first.await;
            let budget = connection_budget_with_limits(&host_conn, LIMITS).unwrap();
            let final_permit = budget.try_reserve().unwrap();

            let before = budget.drain_waits.load(Ordering::SeqCst);
            let second = tokio::spawn({
                let service = service.clone();
                let host_conn = host_conn.clone();
                async move { service.serve_with_limits(host_conn, LIMITS).await }
            });

            // Wait until `second` has seen an unretired connection and is
            // waiting for that to change.
            timeout(Duration::from_secs(5), budget.wait_drain_wait(before))
                .await
                .expect("replacement serve did not reach accept loop");
            assert!(
                !second.is_finished(),
                "replacement serve exited before the final charge"
            );

            // Make the final charge with no further client request. It must
            // wake `second`, which closes the connection with code 2.
            budget.charge(final_permit);

            assert_eq!(
                timeout(Duration::from_secs(5), second)
                    .await
                    .expect("replacement serve stayed asleep in accept_bi after retirement")
                    .unwrap(),
                Err(Error::SessionLimit)
            );
            let closed = timeout(Duration::from_secs(5), client_conn.closed())
                .await
                .unwrap();
            assert!(matches!(
                closed,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.error_code == SESSION_BUDGET_CODE.into()
            ));

            drop((rx, host_conn));
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn budget_close_aborts_unfinished_upload_after_completed_download() {
        timeout(Duration::from_secs(15), async {
            let (client_ep, host_ep, client_conn, host_conn) = pair().await;
            host_conn.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
            let (mut app, sock) = loopback_pair().await;
            let (mut c_send, c_recv) = client_conn.open_bi().await.unwrap();
            c_send.write_all(b"x").await.unwrap();
            let (mut h_send, mut h_recv) = host_conn.accept_bi().await.unwrap();
            assert_eq!(h_recv.read_u8().await.unwrap(), b'x');

            let leg = TcpLeg::new(sock, None).unwrap();
            let mut stream = Stream::new(c_send, c_recv, connection_budget(&client_conn).unwrap());
            let copy = tokio::spawn(async move { stream.copy(leg).await });

            // Complete the download direction cleanly while `app` stays silent
            // (never sending EOF so `upload` remains blocked in `reader.read`).
            h_send.write_all(b"reply").await.unwrap();
            h_send.finish().unwrap();
            let mut rep = Vec::new();
            app.read_to_end(&mut rep).await.unwrap();
            assert_eq!(rep, b"reply");

            // Peer closes with SESSION_BUDGET_CODE (2) while upload is still unfinished.
            host_conn.close(SESSION_BUDGET_CODE.into(), b"budget");
            assert_eq!(
                timeout(Duration::from_secs(3), copy)
                    .await
                    .expect("unfinished upload hung after code-2 close")
                    .unwrap(),
                Err(Error::Interrupted)
            );
            drop(app);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[test]
    fn acknowledgements_progress_after_the_first_callers_runtime_stops() {
        let transport = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for dropped in [false, true] {
            let (client_ep, host_ep, outgoing, incoming) = transport.block_on(pair());
            incoming.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
            let (mut send, _recv) = transport.block_on(outgoing.open_bi()).unwrap();
            let id = outgoing.stable_id();

            // The budget starts on a runtime that stops running right after
            // the finish, either parked or dropped.
            let caller = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let budget = caller.block_on(async {
                let budget = connection_budget_with_limits(&outgoing, stops(2, 1)).unwrap();
                defer_finish(&budget, &mut send).await;
                budget
            });
            assert_eq!((charged(&budget), free(&budget)), (0, 1));
            let _parked = if dropped {
                drop(caller);
                None
            } else {
                Some(caller)
            };

            transport.block_on(async {
                eventually("the acknowledgement", || free(&budget) == 2).await;
                // The connection stays open with the same accounting.
                assert!(outgoing.close_reason().is_none());
                assert!(Arc::ptr_eq(&connection_budget(&outgoing).unwrap(), &budget));
                assert_eq!(charged(&budget), 0);
                outgoing.close(0u32.into(), b"");
                eventually("the budget's removal", || !is_tracked(id)).await;
                drop((send, outgoing, incoming));
                client_ep.close().await;
                host_ep.close().await;
            });
        }
    }

    /// Open a stream, finish it, and leave its acknowledgement to be awaited.
    /// Nothing here runs the transport, so the acknowledgement cannot arrive.
    async fn defer_finish(budget: &Arc<RegistrationBudget>, send: &mut SendStream) {
        let permit = budget.try_reserve().unwrap();
        let watch = StopWatch::register(send, permit, budget.clone())
            .await
            .unwrap();
        send.finish().unwrap();
        watch.hand_off_for_ack();
    }

    #[test]
    fn dropped_transport_releases_connections_with_unacknowledged_finishes() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        // Either the whole runtime goes away, or only the endpoint does. The
        // second depends on the order of iroh's tasks, so repeat it.
        for round in 0..11 {
            let drop_runtime = round == 0;
            let transport = runtime();
            let (client_ep, host_ep, outgoing, incoming) = transport.block_on(pair());
            incoming.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
            let mut sends = Vec::new();
            for _ in 0..2 {
                sends.push(transport.block_on(outgoing.open_bi()).unwrap().0);
            }
            let id = outgoing.stable_id();
            let weak = outgoing.weak_handle();
            let budget = connection_budget_with_limits(&outgoing, stops(3, 2)).unwrap();
            runtime().block_on(async {
                for send in &mut sends {
                    defer_finish(&budget, send).await;
                }
            });
            assert_eq!(budget.pending_acks.load(Ordering::SeqCst), 2);

            // Nobody closes the connection, and both finishes still hold it.
            drop((sends, outgoing));
            assert!(weak.upgrade().is_some());
            if drop_runtime {
                drop(transport);
            } else {
                // The finishes have already queued the connection's task. When
                // it runs before the endpoint's, it sees only iroh's
                // cancellation and ends without closing the connection.
                drop(client_ep);
                transport.block_on(async {
                    eventually("the connection's release", || weak.upgrade().is_none()).await;
                    incoming.close(0u32.into(), b"");
                    host_ep.close().await;
                });
            }
            assert!(weak.upgrade().is_none(), "drop_runtime={drop_runtime}");
            assert!(!is_tracked(id));
            assert_eq!(budget.pending_acks.load(Ordering::SeqCst), 0);
            assert!(!budget.is_retired());
        }
    }

    #[tokio::test]
    async fn new_connections_never_inherit_a_closed_budget_awaiting_removal() {
        timeout(Duration::from_secs(20), async {
            let (client_ep, host_ep, outgoing, incoming) = pair().await;
            let (id, peer_id) = (outgoing.stable_id(), incoming.stable_id());
            let held = gates::hold(gates::Gate::Untrack(id));
            let budget = connection_budget_with_limits(&outgoing, stops(2, 1)).unwrap();
            budget.charge(budget.try_reserve().unwrap());
            assert!(budget.is_retired());
            outgoing.close(0u32.into(), b"");
            incoming.closed().await;
            drop((outgoing, incoming));
            eventually("the other side's removal", || !is_tracked(peer_id)).await;

            // Removal is paused and every handle is gone. Later connections
            // must start fresh, and the late removal must not touch them. The
            // entry's weak handle is what rules out a reused ID, because this
            // cannot make an allocator return the same address.
            assert!(is_tracked(id));
            let mut later = Vec::new();
            for _ in 0..16 {
                let (outgoing, incoming) =
                    tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
                let pair = (outgoing.unwrap(), incoming.unwrap());
                for connection in [&pair.0, &pair.1] {
                    assert_ne!(connection.stable_id(), id);
                    assert!(!connection_budget(connection).unwrap().is_retired());
                }
                later.push(pair);
            }
            drop(held);
            eventually("the paused removal", || !is_tracked(id)).await;
            for (outgoing, _) in &later {
                assert!(is_tracked(outgoing.stable_id()));
                outgoing.close(0u32.into(), b"");
            }
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }

    #[test]
    fn moved_handshake_is_tracked_on_the_runtime_that_drives_it() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let (transport, caller) = (runtime(), runtime());
        let (host_key, client_key) = (SecretKey::generate(), SecretKey::generate());
        let route = Route::Direct("127.0.0.1:0".parse().unwrap());
        let (client_ep, host_ep) = transport.block_on(async {
            let (host_id, client_id) = (host_key.public(), client_key.public());
            let host = Endpoint::bind(host_key, client_id, route.clone()).await;
            let client = Endpoint::bind(client_key, host_id, route).await;
            (client.unwrap(), host.unwrap())
        });

        // The first poll starts the handshake on the transport's runtime, and
        // another runtime then finishes the same future and stops running.
        let mut connecting = Box::pin(client_ep.connect(host_ep.address()));
        transport.block_on(async {
            assert!(poll_now(connecting.as_mut()).await.is_pending());
        });
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        std::thread::scope(|scope| {
            let driver = scope.spawn(|| {
                transport.block_on(async {
                    let incoming = host_ep.accept().await.unwrap();
                    incoming.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
                    let _ = stopped.await;
                    incoming
                })
            });
            let (outgoing, _send, budget) = caller.block_on(async {
                let outgoing = connecting.await.unwrap();
                let (mut send, _recv) = outgoing.open_bi().await.unwrap();
                let budget = connection_budget_with_limits(&outgoing, stops(2, 1)).unwrap();
                defer_finish(&budget, &mut send).await;
                (outgoing, send, budget)
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while free(&budget) < 2 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            let returned = free(&budget);
            stop.send(()).unwrap();
            let incoming = driver.join().unwrap();
            assert_eq!(
                returned, 2,
                "the acknowledgement waited for a parked runtime"
            );
            drop(caller);
            assert!(outgoing.close_reason().is_none());
            outgoing.close(0u32.into(), b"");
            drop(incoming);
        });
        transport.block_on(async {
            client_ep.close().await;
            host_ep.close().await;
        });
    }

    #[test]
    fn cancelled_handshake_on_a_parked_runtime_cannot_keep_an_endpoint_alive() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        for accepting in [false, true] {
            let (transport, parked) = (runtime(), runtime());
            let (client_ep, host_ep, outgoing, incoming) = transport.block_on(pair());
            let address = host_ep.address();

            // Start another handshake from a runtime that never runs again,
            // cancel it, and drop its endpoint beside the first connection.
            let survivor = if accepting {
                transport.block_on(async {
                    let queued = client_ep.connect(address);
                    let _ = timeout(Duration::from_millis(100), queued).await;
                });
                let mut accept = Box::pin(host_ep.accept());
                parked.block_on(async {
                    assert!(poll_now(accept.as_mut()).await.is_pending());
                });
                drop(accept);
                drop(host_ep);
                transport.block_on(client_ep.close());
                incoming
            } else {
                let mut connect = Box::pin(client_ep.connect(address));
                parked.block_on(async {
                    assert!(poll_now(connect.as_mut()).await.is_pending());
                });
                drop(connect);
                drop(client_ep);
                outgoing
            };
            let id = survivor.stable_id();
            transport.block_on(eventually("the endpoint's teardown", || !is_tracked(id)));
            assert!(survivor.close_reason().is_some(), "accepting={accepting}");
            drop(parked);
        }
    }

    #[test]
    fn transport_shutdown_beside_surviving_handles_is_not_a_retirement() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let (transport, caller) = (runtime(), runtime());
        let (_client_ep, _host_ep, outgoing, incoming) = transport.block_on(pair());
        incoming.set_max_concurrent_bi_streams(SESSION_CREDIT.into());
        let (mut send, _recv) = transport.block_on(outgoing.open_bi()).unwrap();
        // One more charge would retire the connection.
        let budget = connection_budget_with_limits(&outgoing, stops(4, 2)).unwrap();
        budget.charge(budget.try_reserve().unwrap());

        // The shutdown can cancel an acknowledgement before it closes the
        // connection. Until the close, the permit is neither free nor charged.
        let cancelled = PendingPermit::new(budget.try_reserve().unwrap(), budget.clone());
        drop(cancelled);
        assert!(outgoing.close_reason().is_none());
        assert_eq!((charged(&budget), free(&budget)), (1, 2));
        assert!(!budget.is_retired());

        // The same through a real shutdown, with every handle still in use.
        caller.block_on(defer_finish(&budget, &mut send));
        assert_eq!(budget.pending_acks.load(Ordering::SeqCst), 1);
        drop(transport);
        assert!(outgoing.close_reason().is_some());
        assert_eq!(budget.pending_acks.load(Ordering::SeqCst), 0);
        assert_eq!(charged(&budget), 1);
        assert!(!budget.is_retired());
    }

    #[tokio::test]
    async fn ordinary_close_beside_held_entries_is_not_a_retirement() {
        timeout(Duration::from_secs(20), async {
            for live in [false, true] {
                // One more charge would retire either endpoint.
                let lab = Serving::start_by(stops(3, 1), stops(3, 1), true).await;
                let mut transfer = lab.open().await;
                let relay = lab.relay.as_ref().unwrap();
                relay.hold_to_host.store(true, Ordering::SeqCst);
                relay.hold_to_client.store(true, Ordering::SeqCst);
                if !live {
                    // Leave only a finish that cannot be acknowledged.
                    relay.hold_to_host.store(false, Ordering::SeqCst);
                    transfer.app.shutdown().await.unwrap();
                    assert_eq!(transfer.target.read(&mut [0]).await.unwrap(), 0);
                    relay.hold_to_host.store(true, Ordering::SeqCst);
                    transfer.target.shutdown().await.unwrap();
                    eventually("the host worker", || {
                        lab.host.admitted.load(Ordering::SeqCst) == 0
                    })
                    .await;
                    assert_eq!(lab.host.pending_acks.load(Ordering::SeqCst), 1);
                }
                let host = lab.host.connection.upgrade().unwrap();
                host.close(0u32.into(), b"");
                lab.connection.close(0u32.into(), b"");
                drop(host);
                assert_eq!(lab.server.await.unwrap(), Err(Error::Interrupted));
                assert_eq!(transfer.forward.await.unwrap(), Err(Error::Interrupted));
                for budget in [&lab.host, &lab.client] {
                    eventually("the pending finish", || {
                        budget.pending_acks.load(Ordering::SeqCst) == 0
                    })
                    .await;
                    assert_eq!((charged(budget), free(budget)), (0, 3), "live={live}");
                }
                lab.client_ep.close().await;
                lab.host_ep.close().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_entry_returned_during_retirement_cannot_admit_a_waiting_open() {
        // The last charge and a refund both land inside one reservation, first
        // with no entry free beforehand and then with one free.
        for spare in [0, 1] {
            let (_client, _host, outgoing, _incoming) = pair().await;
            let budget = connection_budget_with_limits(&outgoing, stops(3 + spare, 2)).unwrap();
            budget.charge(budget.try_reserve().unwrap());
            let last = budget.try_reserve().unwrap();
            let refund = budget.try_reserve().unwrap();
            assert_eq!(free(&budget), spare);
            *budget.during_reserve.lock().unwrap() = Some(Box::new({
                let budget = budget.clone();
                move || {
                    budget.charge(last);
                    drop(refund);
                }
            }));
            assert_eq!(budget.try_reserve().unwrap_err(), Refused::Retired);
            assert_eq!((charged(&budget), free(&budget)), (2, 1 + spare));
        }
    }

    #[tokio::test]
    async fn retired_host_answers_until_the_last_finish_is_acknowledged() {
        timeout(Duration::from_secs(20), async {
            let mut lab = Serving::start(stops(3, 1), StopLimits::PRODUCTION).await;
            let held = gates::hold(gates::Gate::Acknowledgements(lab.service.peer));
            let sibling = lab.open().await;
            lab.charge_host().await;
            sibling.finish().await;
            eventually("the host worker", || {
                lab.host.admitted.load(Ordering::SeqCst) == 0
            })
            .await;
            assert_eq!(lab.host.pending_acks.load(Ordering::SeqCst), 1);

            // Only an acknowledgement is missing. Refusals still arrive, and a
            // partial request still cannot delay the close that follows.
            let (mut partial_tx, _partial_rx) = lab.connection.open_bi().await.unwrap();
            partial_tx.write_all(&[2, 0]).await.unwrap();
            for _ in 0..2 {
                assert_eq!(lab.refusal().await, Error::SessionLimit);
                let wrong = Open {
                    service: [0x61; 16],
                    grant: [0x62; 16],
                };
                let (mut tx, mut rx) = lab.connection.open_bi().await.unwrap();
                tx.write_all(&wrong.encode()).await.unwrap();
                assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Denied);
            }
            assert!(!lab.server.is_finished());
            assert!(lab.connection.close_reason().is_none());

            drop(held);
            let closed = timeout(Duration::from_secs(2), lab.connection.closed()).await;
            closed.expect("the acknowledged connection stayed open");
            lab.expect_retired_close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn service_retired_connection_reports_session_limit_at_full_stream_capacity() {
        timeout(Duration::from_secs(30), async {
            const RETIRING: StopLimits = stops(5, 3);
            const MIXED: StopLimits = stops(3, 3);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host_key = SecretKey::generate();
            let client_key = SecretKey::generate();
            let host_id = host_key.public();
            let selector = Open {
                service: [0x31; 16],
                grant: [0x32; 16],
            };
            let wrong = Open {
                service: [0x39; 16],
                grant: [0x39; 16],
            };
            let service = Arc::new(
                Service::new(
                    client_key.public(),
                    selector,
                    &format!("services:\n  web: {}\n", listener.local_addr().unwrap()),
                )
                .unwrap(),
            );
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host_ep = Endpoint::bind(host_key, client_key.public(), route.clone())
                .await
                .unwrap();
            let client_ep = Endpoint::bind(client_key, host_id, route).await.unwrap();

            // Connection 1 retires, connection 2 holds 30 streams, connection 3
            // runs out of entries below its threshold, and connection 4 is idle.
            let (c1, h1) = tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let (c1, h1) = (c1.unwrap(), h1.unwrap());
            let s1 = tokio::spawn({
                let service = service.clone();
                async move { service.serve_with_limits(h1, RETIRING).await }
            });
            let (c2, h2) = tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let (c2, h2) = (c2.unwrap(), h2.unwrap());
            let s2 = tokio::spawn({
                let service = service.clone();
                async move {
                    service
                        .serve_with_limits(h2, stops(PEER_FORWARDS, 20))
                        .await
                }
            });
            let (c3, h3) = tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let (c3, h3) = (c3.unwrap(), h3.unwrap());
            let s3 = tokio::spawn({
                let service = service.clone();
                async move { service.serve_with_limits(h3, MIXED).await }
            });
            let (c4, h4) = tokio::join!(client_ep.connect(host_ep.address()), host_ep.accept());
            let (c4, h4) = (c4.unwrap(), h4.unwrap());
            let s4 = tokio::spawn({
                let service = service.clone();
                async move { service.serve(h4).await }
            });

            // Establish 1 healthy sibling on c1 (slot 1 of 32).
            let (mut sib_app, sib_sock) = loopback_pair().await;
            let sib_fwd = tokio::spawn({
                let c1 = c1.clone();
                async move { forward(&c1, host_id, selector, sib_sock).await }
            });
            let (mut sib_target, _) = listener.accept().await.unwrap();
            sib_app.write_all(b"sib").await.unwrap();
            let mut buf = [0; 3];
            sib_target.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"sib");

            // Retire c1, and charge c3 to one below its threshold.
            let mut held_rx = Vec::new();
            for connection in [&c1, &c1, &c1, &c3, &c3] {
                let (mut tx, mut rx) = connection.open_bi().await.unwrap();
                tx.write_all(&selector.encode()).await.unwrap();
                assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
                let (mut t, _) = listener.accept().await.unwrap();
                tx.reset(1u32.into()).unwrap();
                assert!(t.read(&mut [0]).await.is_err());
                held_rx.push(rx);
            }

            // Fill the other 31 forwarding slots. The first holds c3's last entry.
            let mut fillers = Vec::new();
            for index in 1..PEER_FORWARDS {
                let (mut app, sock) = loopback_pair().await;
                let fwd = tokio::spawn({
                    let connection = if index == 1 { c3.clone() } else { c2.clone() };
                    async move { forward(&connection, host_id, selector, sock).await }
                });
                let (mut t, _) = listener.accept().await.unwrap();
                app.write_all(b"f").await.unwrap();
                assert_eq!(t.read_u8().await.unwrap(), b'f');
                fillers.push((app, t, fwd));
            }

            // At 32/32 stream capacity:
            // 1. Authorized Open on retiring c1 from an updated client that still
            //    has local credit must return SessionLimit (NOT Busy), with zero dial.
            let (_r_app, r_sock) = loopback_pair().await;
            assert_eq!(
                forward(&c1, host_id, selector, r_sock).await,
                Err(Error::SessionLimit)
            );
            // A second authorized Open after retirement is already set also returns SessionLimit.
            let (_r2_app, r2_sock) = loopback_pair().await;
            assert_eq!(
                forward(&c1, host_id, selector, r2_sock).await,
                Err(Error::SessionLimit)
            );

            // 2. Unauthorized Open on retiring c1 must still return Denied.
            let (_u_app, u_sock) = loopback_pair().await;
            assert_eq!(
                forward(&c1, host_id, wrong, u_sock).await,
                Err(Error::Denied)
            );

            // 3. Opens on c3 (no entry left below its threshold) and on idle c4
            //    still return ordinary Busy at 32/32.
            for connection in [&c3, &c3, &c4] {
                let (_b_app, b_sock) = loopback_pair().await;
                assert_eq!(
                    forward(connection, host_id, selector, b_sock).await,
                    Err(Error::Busy)
                );
            }

            // Verify zero unexpected target accepts occurred during all refusals.
            assert!(
                timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err(),
                "refused opens unexpectedly dialed target"
            );

            // Original healthy sibling on c1 completes cleanly and c1 closes with code 2.
            sib_app.shutdown().await.unwrap();
            assert_eq!(sib_target.read(&mut [0]).await.unwrap(), 0);
            sib_target.write_all(b"ok").await.unwrap();
            sib_target.shutdown().await.unwrap();
            let mut rep = Vec::new();
            sib_app.read_to_end(&mut rep).await.unwrap();
            assert_eq!(rep, b"ok");
            assert_eq!(sib_fwd.await.unwrap(), Ok(()));
            assert_eq!(
                timeout(Duration::from_secs(5), s1).await.unwrap().unwrap(),
                Err(Error::SessionLimit)
            );
            let closed = timeout(Duration::from_secs(5), c1.closed()).await.unwrap();
            assert!(matches!(
                closed,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.error_code == SESSION_BUDGET_CODE.into()
            ));

            // Once c3's own transfer returns its entry, c3 accepts work again.
            fillers.reverse();
            let mut recovered = false;
            while let Some((mut app, mut t, fwd)) = fillers.pop() {
                app.shutdown().await.unwrap();
                assert_eq!(t.read(&mut [0]).await.unwrap(), 0);
                t.shutdown().await.unwrap();
                assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(fwd.await.unwrap(), Ok(()));
                if !recovered {
                    recovered = true;
                    let (mut app, mut sock) = loopback_pair().await;
                    let connection = c3.clone();
                    let retry = timeout(Duration::from_secs(5), async {
                        loop {
                            let (next_app, next_sock) = loopback_pair().await;
                            let open = forward(&connection, host_id, selector, sock);
                            tokio::select! {
                                result = open => assert_eq!(result, Err(Error::Busy)),
                                accepted = listener.accept() => break accepted.unwrap(),
                            }
                            (app, sock) = (next_app, next_sock);
                        }
                    });
                    let (mut t, _) = retry.await.expect("c3 did not recover after its refund");
                    drop(app);
                    assert!(t.read(&mut [0]).await.is_err());
                }
            }
            c2.close(0u32.into(), b"");
            c3.close(0u32.into(), b"");
            c4.close(0u32.into(), b"");
            let _ = s2.await;
            let _ = s3.await;
            let _ = s4.await;
            drop(held_rx);
            client_ep.close().await;
            host_ep.close().await;
        })
        .await
        .unwrap();
    }
}
