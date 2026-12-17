//! Loopback TCP forwarding over admitted sessions. The unpublished lab's
//! single in-memory Service is independent of the desktop policy owner.

#[cfg(feature = "desktop")]
pub(crate) mod desktop;

use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream, Side};
use rustls::NamedGroup;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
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

/// Only admitted forwarding sessions receive this many QUIC streams. noq 1.7
/// can withhold five of 40 freed credits until a sixth stream is released.
/// Even then, 32 forwards and a request for a Busy reply must fit.
pub const SESSION_CREDIT: u32 = 40;
const _: () = assert!((SESSION_CREDIT - SESSION_CREDIT / 8) as usize > PEER_FORWARDS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Invalid,
    Denied,
    Unavailable,
    Busy,
    Interrupted,
    TimedOut,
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
        if !admitted(&connection, Side::Server, self.peer) {
            connection.close(1u32.into(), b"denied");
            return Err(Error::Denied);
        }
        let Ok(_connection) = self.connections.try_acquire() else {
            connection.close(1u32.into(), b"busy");
            return Err(Error::Busy);
        };
        let service = self.clone();
        let peer = connection.remote_id();
        serve_connection(connection, move |mut stream| {
            let service = service.clone();
            async move {
                let Ok(_slot) = service.streams.try_acquire() else {
                    stream.reject(Status::Busy).await;
                    return Err(Error::Busy);
                };
                stream.handle(peer, &service).await
            }
        })
        .await
    }
}

async fn serve_connection<F>(
    connection: Connection,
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
    loop {
        tokio::select! {
            biased;
            result = workers.join_next(), if !workers.is_empty() => {
                match result {
                    Some(Ok(Err(Error::Invalid))) => {
                        violations += 1;
                        if violations >= 3 {
                            connection.close(1u32.into(), b"invalid");
                            return Err(Error::Invalid);
                        }
                    }
                    Some(Err(_)) => return Err(Error::Interrupted),
                    _ => {}
                }
            }
            incoming = connection.accept_bi(), if workers.len() < SESSION_CREDIT as usize => {
                let (send, recv) = incoming.map_err(|_| Error::Interrupted)?;
                workers.spawn(dispatch(Stream::new(send, recv)));
            }
            _ = connection.closed() => return Err(Error::Interrupted),
        }
    }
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
        let mut stream = timeout(CONTROL, async {
            let (send, recv) = connection.open_bi().await.map_err(|_| Error::Interrupted)?;
            let mut stream = Stream::new(send, recv);
            stream
                .send
                .write_all(&selector.encode())
                .await
                .map_err(|_| Error::Interrupted)?;
            Ok::<_, Error>(stream)
        })
        .await
        .map_err(|_| Error::TimedOut)??;
        // The host must have time for both the request and an authorized dial.
        match timeout(CONTROL + DIAL, Status::read(&mut stream.recv)).await {
            Err(_) => Err(Error::TimedOut),
            Ok(Err(FrameError::Interrupted)) => Err(Error::Interrupted),
            Ok(Err(FrameError::Invalid | FrameError::Unsupported)) | Ok(Ok(Status::Invalid)) => {
                Err(Error::Invalid)
            }
            Ok(Ok(Status::Denied)) => Err(Error::Denied),
            Ok(Ok(Status::Unavailable)) => Err(Error::Unavailable),
            Ok(Ok(Status::Busy)) => Err(Error::Busy),
            Ok(Ok(Status::Ok)) => stream.copy(socket).await,
        }
    }
}

// Poll once without waiting, for a check that must not delay its caller.
async fn poll_now<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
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
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, LazyLock, Mutex};
    use tokio::sync::Notify;

    pub(crate) type LegKey = (SocketAddr, SocketAddr);

    pub(crate) struct LegRecord {
        open: AtomicBool,
        blocked: AtomicBool,
        epipe: AtomicBool,
        cancelled: AtomicBool,
    }

    impl LegRecord {
        fn new() -> Self {
            Self {
                open: AtomicBool::new(true),
                blocked: AtomicBool::new(false),
                epipe: AtomicBool::new(false),
                cancelled: AtomicBool::new(false),
            }
        }

        pub(crate) fn on_write_blocked(&self) {
            if !self.blocked.swap(true, Ordering::SeqCst) {
                NOTIFY.notify_waiters();
            }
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
    static NOTIFY: Notify = Notify::const_new();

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

        pub(crate) async fn wait_write_blocked(&self) {
            loop {
                let notified = NOTIFY.notified();
                if self.record.blocked.load(Ordering::SeqCst) {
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

// Dropping a bare QUIC sender implies FIN, which would turn a cancelled or
// partially copied transfer into apparent success at the other end.
struct Stream {
    send: SendStream,
    recv: RecvStream,
    complete: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.send.reset(1u32.into());
            let _ = self.recv.stop(1u32.into());
        }
    }
}

impl Stream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            complete: false,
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

    async fn handle(&mut self, peer: EndpointId, service: &Service) -> Result<(), Error> {
        let request = match timeout(CONTROL, Open::read(&mut self.recv)).await {
            Ok(Ok(request)) => request,
            Ok(Err(FrameError::Interrupted)) => return Err(Error::Interrupted),
            Err(_) => {
                self.reject(Status::Invalid).await;
                return Err(Error::TimedOut);
            }
            Ok(Err(FrameError::Unsupported)) => {
                self.reject(Status::Invalid).await;
                return Ok(());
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

        self.connect(service.target, dial(service.target)).await
    }

    async fn connect(
        &mut self,
        target: SocketAddr,
        dial: impl Future<Output = std::io::Result<TcpStream>>,
    ) -> Result<(), Error> {
        self.connect_checked(target, dial, || true).await
    }

    async fn connect_checked(
        &mut self,
        target: SocketAddr,
        dial: impl Future<Output = std::io::Result<TcpStream>>,
        promote: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        let socket = tokio::select! {
            biased;
            _ = self.send.stopped() => return Err(Error::Interrupted),
            Ok(Some(_)) | Err(_) = self.recv.received_reset() => return Err(Error::Interrupted),
            result = timeout(DIAL, dial) => result,
        };
        let Ok(Ok(socket)) = socket else {
            self.reject(Status::Unavailable).await;
            return Err(Error::Unavailable);
        };
        let Ok(socket) = TcpLeg::new(socket, Some(target)) else {
            self.reject(Status::Unavailable).await;
            return Err(Error::Unavailable);
        };
        if !promote() {
            drop(socket);
            self.reject(Status::Denied).await;
            return Err(Error::Denied);
        }
        timeout(CONTROL, self.send.write_all(&Status::Ok.encode()))
            .await
            .map_err(|_| Error::TimedOut)?
            .map_err(|_| Error::Interrupted)?;
        self.copy(socket).await
    }

    async fn copy(&mut self, mut leg: TcpLeg) -> Result<(), Error> {
        #[cfg(all(test, feature = "desktop"))]
        let leg_record = leg._guard.record();
        let (mut reader, mut writer) = leg.socket.split();
        // This one registration serves the stop check and the later wait for
        // the acknowledgement. noq removes a registration only when the peer
        // stops the stream or acknowledges its finish. One made after that
        // would last as long as the connection, as does the registration of
        // any stream that ends in a local reset.
        let mut stopped = pin!(self.send.stopped());
        let mut acknowledged = false;
        let upload = async {
            let mut bytes = vec![0; BUFFER];
            let mut gone = false;
            loop {
                let count = reader.read(&mut bytes).await?;
                if count == 0 {
                    self.send.finish()?;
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
            while let Some(count) = self.recv.read(&mut bytes).await? {
                // A blocked TCP writer must still notice a remote reset.
                tokio::select! {
                    biased;
                    result = writer.write_all(&bytes[..count]) => result?,
                    Ok(Some(_)) | Err(_) = self.recv.received_reset() => {
                        return Err(std::io::ErrorKind::ConnectionReset.into());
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
        let complete = loop {
            tokio::select! {
                // noq can return Ok from finish() after STOP_SENDING. Give a
                // queued stop priority over simultaneous clean EOFs in both legs.
                biased;
                result = &mut stopped, if !acknowledged => match result {
                    // The peer acknowledged the finished upload, so no stop
                    // can follow.
                    Ok(None) => acknowledged = true,
                    Ok(Some(_)) | Err(_) => return Err(Error::Interrupted),
                },
                result = &mut transfer => break result,
            }
        }
        .map_err(|_| Error::Interrupted)?;
        if !complete {
            // The local peer reset after its clean FIN, so only the reverse
            // half is unfinished. Dropping the stream at once would withdraw
            // a finished upload that the remote endpoint has not yet
            // acknowledged. Allow a bounded interval for that acknowledgement.
            // This is best effort. A remote worker that has not yet copied
            // the payload still discards it when the stop arrives.
            if !acknowledged {
                let _ = timeout(CONTROL, stopped).await;
            }
            return Err(Error::Interrupted);
        }
        // finish() also returns Ok for a stopped sender, and a stop can be
        // processed after the select last polled the registration. Check it
        // once more without waiting for an acknowledgement.
        if !acknowledged
            && matches!(
                poll_now(stopped.as_mut()).await,
                Poll::Ready(Ok(Some(_)) | Err(_))
            )
        {
            return Err(Error::Interrupted);
        }
        self.complete = true;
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
                let mut stream = Stream::new(send, recv);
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
                let mut stream = Stream::new(send, recv);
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
                let mut local = Stream::new(tx, rx);
                let mut remote = Stream::new(remote_tx, remote_rx);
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
    async fn failed_or_misdirected_dial_returns_only_unavailable() {
        timeout(Duration::from_secs(10), async {
            let (_client, _host, outgoing, incoming) = pair().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            for stall in [false, true] {
                let (mut request, mut response) = outgoing.open_bi().await.unwrap();
                request.finish().unwrap();
                let (send, recv) = incoming.accept_bi().await.unwrap();
                let mut stream = Stream::new(send, recv);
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
}
