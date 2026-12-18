use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Once};
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, WeakConnectionHandle};
use iroh::{EndpointId, SecretKey};
use portchime::forward::{Error, Open, Service, forward};
use portchime::transport::{Endpoint, Route};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

const OPEN: Open = Open {
    service: [17; 16],
    grant: [23; 16],
};
const OK: [u8; 5] = [0; 5];
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const DEADLINE: Duration = Duration::from_secs(12);

fn request() -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 32];
    frame.extend(OPEN.service);
    frame.extend(OPEN.grant);
    frame
}

struct Pair {
    host: Endpoint,
    client: Endpoint,
    host_id: EndpointId,
    client_id: EndpointId,
}

impl Pair {
    async fn new() -> Self {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let (host_id, client_id) = (a.public(), b.public());
        let route = Route::Direct((LOCAL, 0).into());
        let host = Endpoint::bind(a, client_id, route.clone()).await.unwrap();
        let client = Endpoint::bind(b, host_id, route).await.unwrap();
        Self {
            host,
            client,
            host_id,
            client_id,
        }
    }

    async fn connect(&self) -> (Connection, Connection) {
        let (client, host) =
            tokio::join!(self.client.connect(self.host.address()), self.host.accept());
        (client.unwrap(), host.unwrap())
    }

    async fn serve(&self, service: Arc<Service>) -> Connection {
        let (client, host) = self.connect().await;
        tokio::spawn(async move { service.serve(host).await });
        client
    }

    fn service(&self, target: SocketAddr) -> Arc<Service> {
        let catalog = format!("services:\n  web: \"{target}\"\n");
        Arc::new(Service::new(self.client_id, OPEN, &catalog).unwrap())
    }
}

async fn sockets(ip: IpAddr) -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (socket, listener.accept().await.unwrap().0)
}

async fn reply(connection: &Connection, frame: &[u8], expected: u8) {
    let (mut tx, mut rx) = connection.open_bi().await.unwrap();
    tx.write_all(frame).await.unwrap();
    tx.finish().unwrap();
    assert_eq!(rx.read_to_end(5).await.unwrap(), [expected, 0, 0, 0, 0]);
}

async fn open(
    connection: &Connection,
    listener: &TcpListener,
) -> (SendStream, RecvStream, TcpStream) {
    open_frame(connection, listener, &request()).await
}

async fn open_frame(
    connection: &Connection,
    listener: &TcpListener,
    frame: &[u8],
) -> (SendStream, RecvStream, TcpStream) {
    let (mut tx, mut rx) = connection.open_bi().await.unwrap();
    tx.write_all(frame).await.unwrap();
    let mut status = [9; 5];
    rx.read_exact(&mut status).await.unwrap();
    assert_eq!(status, OK);
    // A dial queued by a previous denial cannot carry this stream's marker.
    let (mut target, _) = listener.accept().await.unwrap();
    tx.write_all(b"x").await.unwrap();
    assert_eq!(target.read_u8().await.unwrap(), b'x');
    (tx, rx, target)
}

async fn exchange_prefix(app: &mut TcpStream, target: &mut TcpStream) {
    let mut bytes = [0; 7];
    app.write_all(b"partial").await.unwrap();
    target.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"partial");
    target.write_all(b"ongoing").await.unwrap();
    app.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"ongoing");
}

async fn expect_reset(socket: &mut TcpStream) {
    let error = socket
        .read(&mut [0])
        .await
        .expect_err("abort became clean EOF");
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

async fn no_accept(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

type Control = (SendStream, RecvStream, TcpStream);

// Transport credit, host admission, and the local accept can each delay a
// control. Include the unfinished wait when the overall deadline interrupts it.
#[derive(Clone, Copy, Debug)]
enum Phase {
    Open,
    Write,
    Status,
    Accept,
    Retry,
}

struct RecoveryTrace {
    phase: Phase,
    since: Instant,
    elapsed: [Duration; 5],
    longest: (Phase, Duration),
}

impl RecoveryTrace {
    fn enter(&mut self, phase: Phase) {
        let now = Instant::now();
        let wait = now - self.since;
        self.elapsed[self.phase as usize] += wait;
        if wait > self.longest.1 {
            self.longest = (self.phase, wait);
        }
        self.phase = phase;
        self.since = now;
    }
}

fn test_case(sender: &str) -> String {
    let thread = std::thread::current();
    format!(
        "test={} sender={sender}",
        thread.name().unwrap_or("forward")
    )
}

// Connection errors can include peer-supplied reasons. Keep only the error
// kind and counters from the loopback connection.
fn transport(connection: &Connection) -> String {
    let closed = connection.close_reason().map(|error| match error {
        ConnectionError::ApplicationClosed(close) => format!("application/{}", close.error_code),
        ConnectionError::ConnectionClosed(close) => {
            format!("peer_transport/{}", u64::from(close.error_code))
        }
        ConnectionError::TransportError(error) => format!("transport/{}", u64::from(error.code)),
        ConnectionError::TimedOut => "timeout".into(),
        ConnectionError::Reset => "reset".into(),
        ConnectionError::LocallyClosed => "local".into(),
        ConnectionError::VersionMismatch => "version".into(),
        ConnectionError::CidsExhausted => "connection_ids".into(),
    });
    let stats = connection.stats();
    format!(
        "closed={closed:?} lost={}/{} resets_sent={} resets_received={}",
        stats.lost_packets,
        stats.sent_packets,
        stats.frame_tx.reset_stream,
        stats.frame_rx.reset_stream
    )
}

/// Hold every control until the caller has verified simultaneous capacity.
/// The same deadline covers all opens, including retries after `Busy`.
async fn recover(
    connection: &Connection,
    listener: &TcpListener,
    count: usize,
    sender: &str,
    host: Option<&WeakConnectionHandle>,
) -> Vec<Control> {
    let start = Instant::now();
    let mut trace = RecoveryTrace {
        phase: Phase::Open,
        since: start,
        elapsed: [Duration::ZERO; 5],
        longest: (Phase::Open, Duration::ZERO),
    };
    let mut controls = Vec::new();
    let mut first = None;
    let mut busy = 0;
    let mut consecutive_busy = 0;
    let opened = timeout(Duration::from_secs(5), async {
        while controls.len() < count {
            trace.enter(Phase::Open);
            let (mut tx, mut rx) = connection.open_bi().await.map_err(|_| "open failed")?;
            trace.enter(Phase::Write);
            tx.write_all(&request()).await.map_err(|_| "write failed")?;
            trace.enter(Phase::Status);
            let mut status = [9; 5];
            rx.read_exact(&mut status)
                .await
                .map_err(|_| "status failed")?;
            if status == [4, 0, 0, 0, 0] {
                busy += 1;
                consecutive_busy += 1;
                drop((tx, rx));
                trace.enter(Phase::Retry);
                sleep(Duration::from_millis(20)).await;
                continue;
            }
            if status != OK {
                return Err("unexpected status");
            }
            trace.enter(Phase::Accept);
            let (target, _) = listener.accept().await.map_err(|_| "accept failed")?;
            first.get_or_insert((start.elapsed(), busy));
            consecutive_busy = 0;
            controls.push((tx, rx, target));
        }
        Ok(())
    })
    .await
    .unwrap_or(Err("timeout"));
    let pending = opened
        .err()
        .map(|reason| (trace.phase, trace.since.elapsed(), reason));
    trace.enter(Phase::Open);
    let [open, write, status, accept, retry] = trace.elapsed;
    let host = host
        .and_then(WeakConnectionHandle::upgrade)
        .as_ref()
        .map(transport);
    eprintln!(
        "{} held={}/{count} elapsed={:?} first_and_refusals={first:?} busy={busy} \
         consecutive_busy={consecutive_busy} pending={pending:?} open={open:?} write={write:?} \
         status={status:?} accept={accept:?} retry={retry:?} longest={:?} client=({}) host={host:?}",
        test_case(sender),
        controls.len(),
        start.elapsed(),
        trace.longest,
        transport(connection)
    );
    assert!(
        opened.is_ok(),
        "only {} of {count} slots recovered",
        controls.len()
    );
    controls
}

/// The 33rd request on the full session and a request on a second connection
/// must both receive `Busy` before any dial.
async fn expect_full(session: &Connection, second: &Connection, listener: &TcpListener) {
    timeout(Duration::from_secs(2), reply(session, &request(), 4))
        .await
        .expect("same-session overflow must reply Busy");
    reply(second, &request(), 4).await;
    no_accept(listener).await;
}

async fn exchange_markers(controls: Vec<Control>) {
    for (index, (mut tx, mut rx, mut target)) in controls.into_iter().enumerate() {
        let marker = [index as u8];
        tx.write_all(&marker).await.unwrap();
        tx.finish().unwrap();
        let mut body = Vec::new();
        target.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, marker);
        let answer = [255 - index as u8];
        target.write_all(&answer).await.unwrap();
        target.shutdown().await.unwrap();
        assert_eq!(rx.read_to_end(1).await.unwrap(), answer);
    }
}

/// A full session in which every `first` peer has sent one marked byte and
/// FIN. Every `second` peer has read both and stays open without writing.
struct HalfClosed {
    // Dropping the endpoints would close both connections.
    _pair: Pair,
    session: Connection,
    second_connection: Connection,
    listener: TcpListener,
    first: Vec<TcpStream>,
    second: Vec<TcpStream>,
    forwards: JoinSet<Result<(), Error>>,
}

impl HalfClosed {
    async fn fill(client_first: bool) -> Self {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let session = pair.serve(service.clone()).await;
        let second_connection = pair.serve(service).await;
        let (mut first, mut second) = (Vec::new(), Vec::new());
        let mut forwards = JoinSet::new();
        for index in 0..32 {
            let (app, socket) = sockets(LOCAL).await;
            let (client, host) = (session.clone(), pair.host_id);
            forwards.spawn(async move { forward(&client, host, OPEN, socket).await });
            let (target, _) = listener.accept().await.unwrap();
            let (mut sender, mut reader) = if client_first {
                (app, target)
            } else {
                (target, app)
            };
            sender.write_all(&[index]).await.unwrap();
            sender.shutdown().await.unwrap();
            let mut body = Vec::new();
            reader.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, [index]);
            first.push(sender);
            second.push(reader);
        }
        let held = Self {
            _pair: pair,
            session,
            second_connection,
            listener,
            first,
            second,
            forwards,
        };
        held.expect_full().await;
        held
    }

    async fn expect_full(&self) {
        expect_full(&self.session, &self.second_connection, &self.listener).await;
    }

    async fn recover(&self, count: usize) -> Vec<Control> {
        recover(&self.session, &self.listener, count, "half-closed", None).await
    }

    /// Joins the next `count` client forwards on their own, within a bound,
    /// and returns how many ended with an interruption.
    async fn join(&mut self, count: usize) -> usize {
        let mut interrupted = 0;
        for _ in 0..count {
            let joined = timeout(Duration::from_secs(5), self.forwards.join_next()).await;
            match joined
                .expect("a client forward stayed open")
                .unwrap()
                .unwrap()
            {
                Ok(()) => {}
                Err(Error::Interrupted) => interrupted += 1,
                Err(error) => panic!("unexpected forward result: {error}"),
            }
        }
        interrupted
    }
}

/// Writes on every socket until none has accepted a byte for a full second,
/// and returns the bytes that each one accepted. A paused reader alone does
/// not establish backpressure.
async fn stall(
    senders: &mut [&mut TcpStream],
    direction: &str,
    stats: impl Fn() -> String,
) -> Vec<usize> {
    let start = Instant::now();
    let mut last = start;
    let mut longest_gap = Duration::ZERO;
    let mut sent = vec![0; senders.len()];
    let mut progress = Instant::now();
    while progress.elapsed() < Duration::from_secs(1) {
        let now = Instant::now();
        longest_gap = longest_gap.max(now - last);
        last = now;
        for (index, (sender, sent)) in senders.iter_mut().zip(&mut sent).enumerate() {
            loop {
                match sender.try_write(&[42; 64 * 1024]) {
                    Ok(count) => {
                        assert_ne!(count, 0);
                        *sent += count;
                        assert!(*sent < 64 << 20, "the upload never stalled");
                        progress = Instant::now();
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => {
                        eprintln!(
                            "{} index={index} bytes={sent} stall_elapsed={:?} longest_gap={longest_gap:?} \
                             socket={:?} os_error={:?} {}",
                            test_case(direction),
                            start.elapsed(),
                            error.kind(),
                            error.raw_os_error(),
                            stats()
                        );
                        // A target can see the abort before the client task runs.
                        // Preserve the failure and let the runtime deliver that exit.
                        sleep(Duration::from_millis(250)).await;
                        panic!(
                            "{} index={index} upload ended instead of stalling, after 250 ms {}",
                            test_case(direction),
                            stats()
                        );
                    }
                }
            }
        }
        sleep(Duration::from_millis(5)).await;
    }
    eprintln!(
        "{} stall_elapsed={:?} longest_gap={:?} bytes_by_index={sent:?} {}",
        test_case(direction),
        start.elapsed(),
        longest_gap.max(last.elapsed()),
        stats()
    );
    sent
}

// Each fixture saturates 32 TCP senders and leaves 32 readers paused.
// Sharing the guard limits peak network buffer use on macOS without
// reducing the number of simultaneous transfers in any one fixture.
#[cfg(target_os = "macos")]
static STALLED_UPLOADS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A full session in which every upload from one side is blocked behind a
/// reader that has never read.
struct Stalled {
    host_task: tokio::task::JoinHandle<()>,
    observer: WeakConnectionHandle,
    direction: &'static str,
    // Dropping the endpoints would close the connection.
    _pair: Pair,
    session: Connection,
    second_connection: Connection,
    listener: TcpListener,
    senders: Vec<TcpStream>,
    readers: Vec<TcpStream>,
    /// Bytes that each sender wrote before it stopped making progress.
    sent: Vec<usize>,
    forwards: JoinSet<Result<(), Error>>,
}

impl Stalled {
    async fn fill(client_sends: bool) -> Self {
        let direction = if client_sends { "app" } else { "target" };
        let start = Instant::now();
        // Only setup exits are unexpected. After fill, cancellation and
        // resets deliberately end the same workers.
        let first_exit = Arc::new(Once::new());
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let (session, host) = pair.connect().await;
        let observer = host.weak_handle();
        let primary = service.clone();
        let setup = Arc::downgrade(&first_exit);
        let host_task = tokio::spawn(async move {
            let result = primary.serve(host).await;
            if setup.upgrade().is_some() {
                eprintln!(
                    "{} setup_elapsed={:?} host_session={result:?}",
                    test_case(direction),
                    start.elapsed()
                );
            }
        });
        let second_connection = pair.serve(service).await;
        let (mut senders, mut readers) = (Vec::new(), Vec::new());
        let mut forwards = JoinSet::new();
        for index in 0..32 {
            let (app, socket) = sockets(LOCAL).await;
            let (client, host) = (session.clone(), pair.host_id);
            let setup = Arc::downgrade(&first_exit);
            forwards.spawn(async move {
                let result = forward(&client, host, OPEN, socket).await;
                if let Some(first) = setup.upgrade() {
                    first.call_once(|| {
                        eprintln!(
                            "{} index={index} setup_elapsed={:?} first_client_exit={result:?} {}",
                            test_case(direction),
                            start.elapsed(),
                            transport(&client)
                        )
                    });
                }
                result
            });
            let (target, _) = listener.accept().await.unwrap();
            let (sender, reader) = if client_sends {
                (app, target)
            } else {
                (target, app)
            };
            // Bound queued data at the synthetic sender. The reader and the
            // forwarding sockets must retain their normal flow control.
            #[cfg(target_os = "macos")]
            SockRef::from(&sender)
                .set_send_buffer_size(32 * 1024)
                .unwrap();
            // macOS can lose a reset behind a closed receive window. Probe
            // from the reader so that this separate limitation stays out.
            probe(&reader);
            senders.push(sender);
            readers.push(reader);
        }
        let sent = stall(
            &mut senders.iter_mut().collect::<Vec<_>>(),
            direction,
            || {
                let host = observer.upgrade().as_ref().map(transport);
                format!("client=({}) host={host:?}", transport(&session))
            },
        )
        .await;
        assert!(sent.iter().all(|sent| *sent > 0));
        let held = Self {
            _pair: pair,
            session,
            second_connection,
            listener,
            host_task,
            observer,
            direction,
            senders,
            readers,
            sent,
            forwards,
        };
        held.expect_full().await;
        held
    }

    async fn expect_full(&self) {
        expect_full(&self.session, &self.second_connection, &self.listener).await;
    }

    async fn recover(&self, count: usize) -> Vec<Control> {
        recover(
            &self.session,
            &self.listener,
            count,
            self.direction,
            Some(&self.observer),
        )
        .await
    }

    async fn verify_controls(&self, controls: Vec<Control>) {
        exchange_markers(controls).await;
        no_accept(&self.listener).await;
        // A host worker can panic after delivering the last byte. Service::serve
        // then exits even though the session should still be usable.
        assert!(!self.host_task.is_finished(), "host session ended early");
    }

    /// Only now do the paused readers drain what was queued for them. An
    /// interrupted upload must never end in a clean EOF.
    async fn expect_resets(&mut self) {
        let mut pending = vec![0; 64 * 1024];
        for reader in &mut self.readers {
            loop {
                match timeout(Duration::from_secs(10), reader.read(&mut pending))
                    .await
                    .expect("a paused reader never saw the abort")
                {
                    Ok(0) => panic!("an interrupted upload ended in a clean EOF"),
                    Ok(_) => continue,
                    Err(error) => {
                        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
                        break;
                    }
                }
            }
        }
    }
}

fn probe(socket: &TcpStream) {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(1))
        .with_interval(Duration::from_secs(1));
    SockRef::from(socket).set_tcp_keepalive(&keepalive).unwrap();
}

/// A survivor has already read a clean EOF, so the abort of the reverse
/// direction reaches it when the kernel refuses a later write.
async fn expect_refused_write(socket: &mut TcpStream) {
    let start = Instant::now();
    while let Ok(()) = socket.write_all(b"z").await {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "the survivor's socket stayed open"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn requires_one_advertisable_numeric_loopback_service() {
    let peer = SecretKey::generate().public();
    for entry in [
        "a: 0.0.0.0:1234",
        "a: localhost:1234",
        "a: 127.0.0.1:0",
        "a: '[::1%1]:80'",
        "a: 127.0.0.1:1\n  b: 127.0.0.1:2",
        &format!("{}: 127.0.0.1:1", "x".repeat(256)),
    ] {
        assert!(matches!(
            Service::new(peer, OPEN, &format!("services:\n  {entry}")),
            Err(Error::Invalid)
        ));
    }
}

#[tokio::test]
async fn denials_are_identical_and_never_reach_the_target() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pair = Pair::new().await;
        let wrong = Pair::new().await;
        let service = pair.service(addr);
        // The transport pin and the service grant are independent checks.
        let (rejected, incoming) = wrong.connect().await;
        assert_eq!(service.serve(incoming).await, Err(Error::Denied));
        assert!(matches!(
            rejected.closed().await,
            iroh::endpoint::ConnectionError::ApplicationClosed(_)
        ));
        let conn = pair.serve(service).await;
        for index in [5, 20, 21, 36] {
            let mut frame = request();
            frame[index] ^= 1;
            reply(&conn, &frame, 1).await;
        }
        let mut address = request();
        address[5..21].copy_from_slice(b"127.0.0.123:1234");
        reply(&conn, &address, 1).await;
        no_accept(&listener).await;
        let (_tx, _rx, _target) = open(&conn, &listener).await;
        no_accept(&listener).await;
        drop(listener);
        reply(&conn, &request(), 3).await;
        reply(&conn, &address, 1).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn three_malformed_requests_close_the_session() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let conn = pair.serve(service.clone()).await;
        reply(&conn, &[2, 255, 255, 255, 255], 2).await;
        let mut extra = request();
        extra[4] = 33;
        extra.push(0);
        reply(&conn, &extra, 2).await;
        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        tx.write_all(&request()[..36]).await.unwrap();
        tx.finish().unwrap();
        assert!(matches!(
            conn.closed().await,
            iroh::endpoint::ConnectionError::ApplicationClosed(_)
        ));
        no_accept(&listener).await;
        let next = pair.serve(service).await;
        open(&next, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unsupported_operations_leave_open_available() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        for _ in 0..4 {
            reply(&conn, &[1, 0, 0, 0, 0], 2).await;
        }
        no_accept(&listener).await;
        open(&conn, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn timed_out_opens_release_every_slot_without_closing_a_sibling() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let conn = pair.serve(service.clone()).await;
        let other = pair.serve(service).await;
        let (mut send, _recv, mut target) = open(&conn, &listener).await;
        let start = tokio::time::Instant::now();
        let mut stalled = Vec::new();
        for size in [1, 5, 36] {
            let (mut tx, rx) = conn.open_bi().await.unwrap();
            tx.write_all(&request()[..size]).await.unwrap();
            stalled.push((tx, rx));
        }
        // Keep every other slot occupied so that any leaked permit prevents recovery.
        let mut active = Vec::new();
        for _ in 0..28 {
            active.push(open(&conn, &listener).await);
        }
        reply(&other, &request(), 4).await;
        for (_tx, mut rx) in stalled {
            assert_eq!(rx.read_to_end(5).await.unwrap(), [2, 0, 0, 0, 0]);
        }
        assert!(start.elapsed() >= Duration::from_secs(5));
        send.write_all(b"alive").await.unwrap();
        let mut bytes = [0; 5];
        target.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"alive");
        no_accept(&listener).await;
        for _ in 0..3 {
            active.push(open(&other, &listener).await);
        }
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_waits_for_the_entire_success_frame() {
    timeout(DEADLINE, async {
        let pair = Pair::new().await;
        let (client, host) = pair.connect().await;
        for (status, result) in [
            ([1, 0, 0, 0, 0], Err(Error::Denied)),
            ([0, 0, 0, 0, 1], Err(Error::Invalid)),
            ([9, 0, 0, 0, 0], Err(Error::Invalid)),
            ([3, 0, 0, 0, 0], Err(Error::Unavailable)),
            ([4, 0, 0, 0, 0], Err(Error::Busy)),
            (OK, Ok(())),
        ] {
            let (mut app, accepted) = sockets(LOCAL).await;
            let socket = accepted.into_std().unwrap();
            let inspect = TcpStream::from_std(socket.try_clone().unwrap()).unwrap();
            let accepted = TcpStream::from_std(socket).unwrap();
            app.write_all(b"private").await.unwrap();
            app.shutdown().await.unwrap();
            let proxy = forward(&client, pair.host_id, OPEN, accepted);
            assert_eq!(inspect.linger().unwrap(), Some(Duration::ZERO));
            let remote = async {
                let (mut tx, mut rx) = host.accept_bi().await.unwrap();
                let mut frame = [0; 37];
                rx.read_exact(&mut frame).await.unwrap();
                assert_eq!(&frame[..], request());
                tx.write_all(&status[..4]).await.unwrap();
                let mut byte = [0];
                assert!(
                    timeout(Duration::from_millis(30), rx.read(&mut byte))
                        .await
                        .is_err()
                );
                assert_eq!(inspect.peek(&mut byte).await.unwrap(), 1);
                tx.write_all(&status[4..]).await.unwrap();
                if status == OK {
                    assert_eq!(rx.read_to_end(7).await.unwrap(), b"private");
                    tx.write_all(b"answer").await.unwrap();
                    tx.finish().unwrap();
                    let mut bytes = [0; 6];
                    app.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"answer");
                } else {
                    assert!(rx.read(&mut byte).await.is_err());
                    assert_eq!(inspect.peek(&mut byte).await.unwrap(), 1);
                }
            };
            assert_eq!(tokio::join!(proxy, remote).0, result);
            assert_eq!(
                inspect.linger().unwrap(),
                result.err().map(|_| Duration::ZERO)
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incomplete_status_times_out_without_sending_application_bytes() {
    timeout(Duration::from_secs(15), async {
        let pair = Pair::new().await;
        let (client, host) = pair.connect().await;
        let (mut app, socket) = sockets(LOCAL).await;
        app.write_all(b"private").await.unwrap();
        let proxy = forward(&client, pair.host_id, OPEN, socket);
        let remote = async {
            let (mut tx, mut rx) = host.accept_bi().await.unwrap();
            rx.read_exact(&mut [0; 37]).await.unwrap();
            tx.write_all(&OK[..4]).await.unwrap();
            assert!(rx.read(&mut [0]).await.is_err());
        };
        assert_eq!(tokio::join!(proxy, remote).0, Err(Error::TimedOut));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_half_closes_preserve_the_reverse_direction() {
    timeout(DEADLINE, async {
        let pair = Pair::new().await;
        for ip in [LOCAL, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let listener = TcpListener::bind((ip, 0)).await.unwrap();
            let conn = pair
                .serve(pair.service(listener.local_addr().unwrap()))
                .await;
            for client_first in [false, true] {
                let (mut app, socket) = sockets(ip).await;
                let proxy = forward(&conn, pair.host_id, OPEN, socket);
                let exchange = async {
                    let (mut target, _) = listener.accept().await.unwrap();
                    let (first, second) = if client_first {
                        (&mut app, &mut target)
                    } else {
                        (&mut target, &mut app)
                    };
                    first.write_all(b"one").await.unwrap();
                    first.shutdown().await.unwrap();
                    let mut data = Vec::new();
                    second.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"one");
                    second.write_all(b"two").await.unwrap();
                    second.shutdown().await.unwrap();
                    data.clear();
                    first.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"two");
                };
                tokio::join!(proxy, exchange).0.unwrap();
            }
            conn.close(0u32.into(), b"");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_and_stop_abort_idle_sockets_without_interrupting_a_sibling() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        let (mut tx, mut rx, mut target) = open(&conn, &listener).await;
        for reset in [true, false] {
            let (mut send, mut recv, mut socket) = open(&conn, &listener).await;
            if reset {
                send.reset(1u32.into()).unwrap();
                assert!(recv.read(&mut [0]).await.is_err());
            } else {
                recv.stop(1u32.into()).unwrap();
                assert!(send.stopped().await.unwrap().is_some());
            }
            expect_reset(&mut socket).await;
        }
        tx.write_all(b"x").await.unwrap();
        assert_eq!(target.read_u8().await.unwrap(), b'x');
        target.write_all(b"y").await.unwrap();
        let mut byte = [0];
        rx.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"y");
        conn.close(0u32.into(), b"");
        expect_reset(&mut target).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capacity_is_shared_across_connections_and_recovered_after_reset() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let a = pair.serve(service.clone()).await;
        let b = pair.serve(service).await;
        let mut live = Vec::new();
        for _ in 0..32 {
            live.push(open(&a, &listener).await);
        }
        timeout(Duration::from_secs(2), reply(&a, &request(), 4))
            .await
            .expect("same-session overflow must reply Busy");
        reply(&b, &request(), 4).await;
        no_accept(&listener).await;
        let (mut tx, _rx, mut target) = live.pop().unwrap();
        tx.reset(1u32.into()).unwrap();
        expect_reset(&mut target).await;
        open(&b, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fifth_connection_is_refused_and_dropping_serve_releases_its_slot() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let (client, host) = pair.connect().await;
        let first = service.clone();
        let task = tokio::spawn(async move { first.serve(host).await });
        let (_tx, _rx, mut socket) = open(&client, &listener).await;

        let mut live = Vec::new();
        for _ in 1..4 {
            let conn = pair.serve(service.clone()).await;
            let stream = open(&conn, &listener).await;
            live.push((conn, stream));
        }
        let (rejected, fifth) = pair.connect().await;
        assert_eq!(service.serve(fifth).await, Err(Error::Busy));
        assert!(matches!(
            rejected.closed().await,
            iroh::endpoint::ConnectionError::ApplicationClosed(_)
        ));
        no_accept(&listener).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        expect_reset(&mut socket).await;
        let replacement = pair.serve(service).await;
        open(&replacement, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_resets_propagate_after_partial_data_in_both_directions() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        for client_first in [true, false] {
            let (mut app, socket) = sockets(LOCAL).await;
            let proxy = forward(&conn, pair.host_id, OPEN, socket);
            let exchange = async {
                let (mut target, _) = listener.accept().await.unwrap();
                exchange_prefix(&mut app, &mut target).await;
                let (abort, mut survivor) = if client_first {
                    (app, target)
                } else {
                    (target, app)
                };
                abort.set_zero_linger().unwrap();
                drop(abort);
                expect_reset(&mut survivor).await;
            };
            assert_eq!(tokio::join!(proxy, exchange).0, Err(Error::Interrupted));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_closes_both_tcp_legs_and_allows_a_fresh_open() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        // A reset is an interruption, not a malformed protocol request.
        for _ in 0..4 {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&[2]).await.unwrap();
            send.reset(1u32.into()).unwrap();
            assert!(recv.read(&mut [0]).await.is_err());
        }
        no_accept(&listener).await;
        let (mut app, socket) = sockets(LOCAL).await;
        let client = conn.clone();
        let task = tokio::spawn(async move { forward(&client, pair.host_id, OPEN, socket).await });
        let (mut target, _) = listener.accept().await.unwrap();
        exchange_prefix(&mut app, &mut target).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        expect_reset(&mut app).await;
        expect_reset(&mut target).await;
        open(&conn, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_releases_a_stream_blocked_on_a_slow_tcp_reader() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        let (mut send, mut recv, mut target) = open(&conn, &listener).await;
        let chunk = [42; 16 * 1024];
        // Keep the target open without draining it until flow control stalls the sender.
        for _ in 0..4096 {
            if let Ok(written) = timeout(Duration::from_millis(150), send.write_all(&chunk)).await {
                written.unwrap();
            } else {
                send.reset(1u32.into()).unwrap();
                assert!(recv.read(&mut [0]).await.is_err());
                // The kernel may still deliver queued data before reporting the reset.
                let mut pending = [0; 16 * 1024];
                loop {
                    match target.read(&mut pending).await {
                        Ok(0) => panic!("blocked transfer ended in clean EOF"),
                        Ok(_) => continue,
                        Err(error) => {
                            assert_eq!(error.kind(), ErrorKind::ConnectionReset);
                            break;
                        }
                    }
                }
                open(&conn, &listener).await;
                return;
            }
        }
        panic!("the slow reader did not apply backpressure");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_releases_a_stream_blocked_on_a_slow_quic_reader() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        let (_send, mut recv, mut target) = open(&conn, &listener).await;
        // Never read the reply. Flow control then blocks the host's QUIC
        // writer, and the host stops reading the socket that will be reset.
        assert!(stall(&mut [&mut target], "target", || transport(&conn)).await[0] > 0);
        let early = timeout(Duration::from_millis(50), recv.received_reset()).await;
        assert!(early.is_err(), "the upload ended before its sender reset");
        target.set_zero_linger().unwrap();
        drop(target);
        // Reading any of the reply here would unblock the writer under test.
        let reset = timeout(Duration::from_secs(5), recv.received_reset())
            .await
            .expect("the blocked upload hid the reset")
            .unwrap();
        assert!(reset.is_some());
        open(&conn, &listener).await;
    })
    .await
    .unwrap();
}

/// What happens to a stalled payload whose sender finished and then reset.
#[derive(Clone, Copy, Debug)]
enum Outcome {
    Drained,
    Stopped,
    Cancelled,
}

/// A payload is finished once its FIN has reached the forward, even if flow
/// control keeps the forward from reading that far. Linux still returns the
/// FIN after a later reset, so the payload must arrive whole. An ordinary
/// close raises the same error about a minute later. macOS reports the reset
/// in place of the FIN, so a finished payload looks like a partial one there.
#[tokio::test]
async fn a_finished_payload_outlives_a_reset_behind_a_paused_reader() {
    // This fills the pinned transport's stream window (1_250_000 bytes, minus
    // the 37-byte open frame that rx reads). The tail must fit in the
    // forward's own socket beside the FIN.
    const STREAM_WINDOW: usize = 1_250_000;
    const OPEN_FRAME: usize = 37;
    const PAYLOAD: usize = STREAM_WINDOW + 48 * 1024;
    let mut phase = "connect";
    let mut current = None;
    timeout(DEADLINE, async {
        let pair = Pair::new().await;
        let (client, host) = pair.connect().await;
        // Non-repeating deterministic stream so a partial peek cannot match an
        // earlier occurrence of the payload suffix.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let payload: Vec<u8> = (0..PAYLOAD)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        for outcome in [Outcome::Drained, Outcome::Stopped, Outcome::Cancelled] {
            current = Some(outcome);
            phase = "socket setup";
            let (mut app, accepted) = sockets(LOCAL).await;
            // A small Linux receive window can leave the tail and FIN queued
            // at the sender forever once the forward blocks on QUIC. Allow
            // space for the 48 KiB tail and kernel accounting overhead.
            #[cfg(target_os = "linux")]
            SockRef::from(&accepted)
                .set_recv_buffer_size(256 * 1024)
                .unwrap();
            let socket = accepted.into_std().unwrap();
            let inspect = TcpStream::from_std(socket.try_clone().unwrap()).unwrap();
            let accepted = TcpStream::from_std(socket).unwrap();
            let (conn, peer) = (client.clone(), pair.host_id);
            let mut forwarder = Box::pin(async move { forward(&conn, peer, OPEN, accepted).await });
            let setup = async {
                phase = "stream open";
                let (mut tx, mut rx) = host.accept_bi().await.unwrap();
                rx.read_exact(&mut [0; OPEN_FRAME]).await.unwrap();
                tx.write_all(&OK).await.unwrap();

                phase = "payload write";
                app.write_all(&payload).await.unwrap();
                app.shutdown().await.unwrap();
                // Wait until the kernel has the FIN in the forward's socket.
                phase = "FIN";
                while !inspect
                    .ready(Interest::READABLE)
                    .await
                    .unwrap()
                    .is_read_closed()
                {
                    sleep(Duration::from_millis(5)).await;
                }
                // Wait until the forward has read strictly past the stream receive
                // window (so its current write_all cannot finish while rx pauses),
                // leaving a nonempty suffix unread in front of the FIN.
                phase = "stalled suffix";
                let mut unread = vec![0; PAYLOAD];
                let queued = loop {
                    let queued = inspect.peek(&mut unread).await.unwrap();
                    assert!(queued > 0, "the forward drained the whole payload");
                    if queued >= 16
                        && PAYLOAD - queued > STREAM_WINDOW - OPEN_FRAME
                        && payload.ends_with(&unread[..queued])
                    {
                        sleep(Duration::from_millis(50)).await;
                        if inspect.peek(&mut unread).await.unwrap() == queued {
                            break queued;
                        }
                    } else {
                        sleep(Duration::from_millis(5)).await;
                    }
                };
                assert!(payload.ends_with(&unread[..queued]));

                (tx, rx)
            };
            let (tx, mut rx) = tokio::select! {
                streams = setup => streams,
                result = &mut forwarder => panic!("forward ended before the reset: {result:?}"),
            };
            app.set_zero_linger().unwrap();
            drop(app);
            // Both descriptors share SO_ERROR. On Linux, observe the reset
            // before polling the forward again so it cannot clear the error
            // before the inspector has received the readiness event.
            #[cfg(target_os = "linux")]
            {
                phase = "reset readiness";
                assert!(inspect.ready(Interest::ERROR).await.unwrap().is_error());
            }
            phase = "reset handling";
            let mut proxy = tokio::spawn(forwarder);
            let ended = timeout(Duration::from_millis(500), &mut proxy).await;
            if cfg!(not(target_os = "linux")) {
                let ended = ended.expect("the forward hid the reset").unwrap();
                assert_eq!(ended, Err(Error::Interrupted));
                assert!(rx.received_reset().await.unwrap().is_some());
                continue;
            }
            assert!(ended.is_err(), "a finished payload was withdrawn");
            // Readiness was observed without taking the pending error. Only
            // the blocked forward could have consumed it in the meantime.
            assert!(inspect.take_error().unwrap().is_none());
            // Either end must still be able to interrupt the pending write.
            phase = "drain, stop, or cancel";
            match outcome {
                Outcome::Drained => {
                    assert_eq!(rx.read_to_end(PAYLOAD).await.unwrap(), payload);
                }
                Outcome::Stopped => rx.stop(1u32.into()).unwrap(),
                Outcome::Cancelled => {
                    proxy.abort();
                    assert!(proxy.await.unwrap_err().is_cancelled());
                    assert!(rx.received_reset().await.unwrap().is_some());
                    continue;
                }
            }
            // The reverse half cannot finish once the application has gone.
            let ended = timeout(Duration::from_secs(1), proxy).await;
            let ended = ended.expect("the forward stayed open").unwrap();
            assert_eq!(ended, Err(Error::Interrupted));
            phase = "reverse stop";
            assert!(tx.stopped().await.unwrap().is_some());
        }
    })
    .await
    .unwrap_or_else(|_| panic!("finished payload timed out: outcome={current:?} phase={phase}"));
}

#[tokio::test]
async fn a_previously_working_handle_cannot_open_a_replacement_grant() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let target = listener.local_addr().unwrap();
        let pair = Pair::new().await;
        let first = pair.serve(pair.service(target)).await;
        let (_send, _recv, mut socket) = open(&first, &listener).await;
        first.close(0u32.into(), b"");
        expect_reset(&mut socket).await;

        // Keep the authenticated peer, service ID, and destination unchanged.
        let replacement = Open {
            grant: [24; 16],
            ..OPEN
        };
        let catalog = format!("services:\n  web: {target}");
        let service = Service::new(pair.client_id, replacement, &catalog).unwrap();
        let next = pair.serve(Arc::new(service)).await;
        reply(&next, &request(), 1).await;
        no_accept(&listener).await;
        let mut current = request();
        current[21..].copy_from_slice(&replacement.grant);
        open_frame(&next, &listener, &current).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_after_one_clean_half_close_resets_the_remaining_reader() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        for client_first in [true, false] {
            let (app, socket) = sockets(LOCAL).await;
            let client = conn.clone();
            let task =
                tokio::spawn(async move { forward(&client, pair.host_id, OPEN, socket).await });
            let (target, _) = listener.accept().await.unwrap();
            let (mut first, mut second) = if client_first {
                (app, target)
            } else {
                (target, app)
            };
            first.write_all(b"complete").await.unwrap();
            first.shutdown().await.unwrap();
            let mut body = Vec::new();
            second.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"complete");
            second.write_all(b"partial").await.unwrap();
            let mut prefix = [0; 7];
            first.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"partial");
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            expect_reset(&mut first).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn abandoned_dials_reset_and_release_all_slots() {
    const ROUNDS: usize = 600;
    timeout(DEADLINE, async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let conn = pair.serve(service.clone()).await;
        let client = async {
            for round in 0..ROUNDS {
                let (mut tx, mut rx) = conn.open_bi().await.unwrap();
                tx.write_all(&request()).await.unwrap();
                // Vary when cancellation reaches the host, including after
                // at least one confirmed dial so zero accepts cannot pass.
                if round == 0 {
                    let mut status = [9; 5];
                    rx.read_exact(&mut status).await.unwrap();
                    assert_eq!(status, OK);
                } else if round % 7 == 0 {
                    tokio::time::sleep(Duration::from_micros(300)).await;
                } else {
                    for _ in 0..round % 6 {
                        tokio::task::yield_now().await;
                    }
                }
                // Dropping a live sender implies a legitimate FIN. Abandon
                // the upload explicitly even when also stopping the response.
                if round % 2 == 0 {
                    let _ = rx.stop(1u32.into());
                }
                tx.reset(1u32.into()).unwrap();
            }
            // Keep all controls on the reused session. A fresh connection
            // would hide stream credit withheld after the aborted requests.
            let mut controls = Vec::new();
            for index in 0..32 {
                let (mut tx, mut rx) = timeout(Duration::from_secs(2), conn.open_bi())
                    .await
                    .unwrap_or_else(|_| panic!("no stream credit after {index} opens"))
                    .unwrap();
                tx.write_all(&request()).await.unwrap();
                let mut status = [9; 5];
                rx.read_exact(&mut status).await.unwrap();
                assert_eq!(status, OK);
                controls.push((tx, rx));
            }
            timeout(Duration::from_secs(2), reply(&conn, &request(), 4))
                .await
                .expect("a full session must reply Busy");
            let second = pair.serve(service).await;
            reply(&second, &request(), 4).await;
            for (index, (mut tx, mut rx)) in controls.into_iter().enumerate() {
                let marker = [index as u8];
                tx.write_all(&marker).await.unwrap();
                tx.finish().unwrap();
                assert_eq!(rx.read_to_end(1).await.unwrap(), marker);
            }
        };
        let target = async {
            let (mut resets, mut clean, mut controls) = (0, 0, 0);
            while controls < 32 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut body = Vec::new();
                match socket.read_to_end(&mut body).await {
                    Err(error) => {
                        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
                        assert!(body.is_empty());
                        resets += 1;
                    }
                    Ok(0) => clean += 1,
                    Ok(_) => {
                        assert_eq!(body, [controls]);
                        socket.write_all(&body).await.unwrap();
                        socket.shutdown().await.unwrap();
                        controls += 1;
                    }
                }
            }
            no_accept(&listener).await;
            println!(
                "{ROUNDS} abandoned requests, {resets} target resets, \
                 {clean} empty EOFs, {controls} marked controls"
            );
            assert_eq!(clean, 0);
            assert!((1..=ROUNDS).contains(&resets));
        };
        tokio::join!(client, target);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_after_half_close_frees_every_slot_while_the_other_peer_stays_silent() {
    timeout(Duration::from_secs(40), async {
        for client_first in [true, false] {
            let mut held = HalfClosed::fill(client_first).await;
            // One sibling stays half-closed and keeps waiting for its reply.
            let mut waiting = held.first.pop().unwrap();
            for socket in held.first.drain(..) {
                socket.set_zero_linger().unwrap();
                drop(socket);
            }
            // The silent peers stay open. Closing or writing to them would
            // free the very slots under test.
            let mut controls = held.recover(31).await;
            held.expect_full().await;
            // Every client forward must end on its own. A later write from a
            // survivor could otherwise wake a worker that was still stuck.
            assert_eq!(held.join(31).await, 31);

            let mut late = held.second.pop().unwrap();
            late.write_all(b"late").await.unwrap();
            late.shutdown().await.unwrap();
            let mut body = Vec::new();
            waiting.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"late");
            assert_eq!(held.join(1).await, 0);
            controls.extend(held.recover(1).await);
            held.expect_full().await;
            exchange_markers(controls).await;

            for socket in &mut held.second {
                expect_refused_write(socket).await;
            }
            no_accept(&held.listener).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_frees_every_stalled_upload_while_the_readers_stay_paused() {
    #[cfg(target_os = "macos")]
    let _guard = STALLED_UPLOADS.lock().await;
    timeout(Duration::from_secs(60), async {
        for client_sends in [true, false] {
            let mut held = Stalled::fill(client_sends).await;
            for sender in held.senders.drain(..) {
                sender.set_zero_linger().unwrap();
                drop(sender);
            }
            // Hold all 32 fresh controls at once before any reader drains. A
            // single returned slot could otherwise be reused for each of them.
            let controls = held.recover(32).await;
            held.expect_full().await;
            while let Some(result) = held.forwards.join_next().await {
                assert_eq!(result.unwrap(), Err(Error::Interrupted));
            }
            held.expect_resets().await;
            held.verify_controls(controls).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_healthy_stalled_upload_outlives_the_resets_around_it() {
    #[cfg(target_os = "macos")]
    let _guard = STALLED_UPLOADS.lock().await;
    timeout(Duration::from_secs(60), async {
        for client_sends in [true, false] {
            let mut held = Stalled::fill(client_sends).await;
            let (mut sender, mut reader) =
                (held.senders.pop().unwrap(), held.readers.pop().unwrap());
            let sent = held.sent.pop().unwrap();
            for sender in held.senders.drain(..) {
                sender.set_zero_linger().unwrap();
                drop(sender);
            }
            let controls = held.recover(31).await;
            held.expect_full().await;
            held.expect_resets().await;

            // The paused transfer kept its slot and every byte. It can still
            // finish, half-close, and carry the reply.
            sender.shutdown().await.unwrap();
            let mut body = Vec::new();
            reader.read_to_end(&mut body).await.unwrap();
            assert!(body.len() == sent && body.iter().all(|byte| *byte == 42));
            reader.write_all(b"reply").await.unwrap();
            reader.shutdown().await.unwrap();
            body.clear();
            sender.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"reply");
            let mut clean = 0;
            let mut interrupted = 0;
            while let Some(result) = held.forwards.join_next().await {
                match result.unwrap() {
                    Ok(()) => clean += 1,
                    Err(Error::Interrupted) => interrupted += 1,
                    Err(error) => panic!("unexpected forward result: {error}"),
                }
            }
            assert_eq!((clean, interrupted), (1, 31));
            held.verify_controls(controls).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_resets_every_stalled_upload() {
    #[cfg(target_os = "macos")]
    let _guard = STALLED_UPLOADS.lock().await;
    timeout(Duration::from_secs(60), async {
        for client_sends in [true, false] {
            let mut held = Stalled::fill(client_sends).await;
            let start = Instant::now();
            held.forwards.shutdown().await;
            assert!(start.elapsed() < Duration::from_secs(1));
            // The senders are still open and the readers are still paused, so
            // only the cancellation can return these slots.
            let controls = held.recover(32).await;
            held.expect_full().await;
            for sender in &mut held.senders {
                expect_reset(sender).await;
            }
            held.expect_resets().await;
            held.verify_controls(controls).await;
        }
    })
    .await
    .unwrap();
}

async fn late_replies_reach_silent_half_closed_peers(client_first: bool) {
    let mut held = HalfClosed::fill(client_first).await;
    // Portchime probes each TCP leg after five idle seconds. Wait past the
    // first probes so that an idle but healthy reader is exercised.
    sleep(Duration::from_secs(8)).await;
    held.expect_full().await;
    for (index, (reader, writer)) in held.first.iter_mut().zip(&mut held.second).enumerate() {
        let answer = [index as u8; 3];
        writer.write_all(&answer).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut body = Vec::new();
        reader.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, answer);
    }
    assert_eq!(held.join(32).await, 0);
    no_accept(&held.listener).await;
}

#[tokio::test]
async fn silent_half_closed_peers_keep_their_slots_and_receive_late_replies() {
    timeout(Duration::from_secs(40), async {
        tokio::join!(
            late_replies_reach_silent_half_closed_peers(true),
            late_replies_reach_silent_half_closed_peers(false)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_close_after_half_close_holds_its_slot_until_a_late_write_is_refused() {
    timeout(Duration::from_secs(40), async {
        for client_first in [true, false] {
            let mut held = HalfClosed::fill(client_first).await;
            // An ordinary close after FIN puts nothing more on the wire, so it
            // looks like a peer that still waits. Silence must not free a slot.
            held.first.clear();
            sleep(Duration::from_secs(2)).await;
            held.expect_full().await;

            // The closed peer's kernel answers the first late byte with a
            // reset. These bytes are test data, never a liveness probe.
            for socket in &mut held.second {
                socket.write_all(b"r").await.unwrap();
            }
            let controls = held.recover(32).await;
            held.expect_full().await;
            assert_eq!(held.join(32).await, 32);
            exchange_markers(controls).await;
            no_accept(&held.listener).await;
        }
    })
    .await
    .unwrap();
}

// The next two tests end many streams on one session by a reset. They pass
// on their own, and the lab's registration check runs them against an
// instrumented transport to count what each stream leaves behind.
#[tokio::test]
async fn repeated_local_resets_leave_the_session_usable() {
    timeout(Duration::from_secs(40), async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        for client_first in [true, false] {
            for _ in 0..100 {
                let (mut app, socket) = sockets(LOCAL).await;
                let proxy = forward(&conn, pair.host_id, OPEN, socket);
                let exchange = async {
                    let (mut target, _) = listener.accept().await.unwrap();
                    exchange_prefix(&mut app, &mut target).await;
                    let (abort, mut survivor) = if client_first {
                        (app, target)
                    } else {
                        (target, app)
                    };
                    abort.set_zero_linger().unwrap();
                    drop(abort);
                    expect_reset(&mut survivor).await;
                };
                assert_eq!(tokio::join!(proxy, exchange).0, Err(Error::Interrupted));
            }
        }
        open(&conn, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_resets_without_a_stop_reset_every_target() {
    timeout(Duration::from_secs(40), async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let conn = pair
            .serve(pair.service(listener.local_addr().unwrap()))
            .await;
        // Keep each receiver so that the client never stops the host's sender.
        let mut receivers = Vec::new();
        for _ in 0..100 {
            let (mut tx, mut rx, mut target) = open(&conn, &listener).await;
            tx.reset(1u32.into()).unwrap();
            assert!(rx.read(&mut [0]).await.is_err());
            expect_reset(&mut target).await;
            receivers.push(rx);
        }
        open(&conn, &listener).await;
        no_accept(&listener).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ten_thousand_local_resets_in_either_direction_retire_at_the_stop_budget() {
    use portchime::forward::STOP_RETIRE;

    timeout(Duration::from_secs(120), async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());

        for app_resets in [true, false] {
            let conn = pair.serve(service.clone()).await;
            let mut count = 0usize;
            let mut retired = false;
            for _ in 0..10_000 {
                let (mut app, sock) = sockets(LOCAL).await;
                let fwd = tokio::spawn({
                    let conn = conn.clone();
                    let host_id = pair.host_id;
                    async move { forward(&conn, host_id, OPEN, sock).await }
                });
                // Whichever comes first decides. A slow dial is not a refusal.
                let mut fwd = fwd;
                let (mut target, _) = tokio::select! {
                    accepted = listener.accept() => accepted.unwrap(),
                    refused = &mut fwd => {
                        assert_eq!(refused.unwrap(), Err(Error::SessionLimit));
                        retired = true;
                        break;
                    }
                };
                app.write_all(b"r").await.unwrap();
                assert_eq!(target.read_u8().await.unwrap(), b'r');
                let (reset, kept) = if app_resets {
                    (app, target)
                } else {
                    (target, app)
                };
                reset.set_zero_linger().unwrap();
                drop(reset);
                assert_eq!(fwd.await.unwrap(), Err(Error::Interrupted));
                drop(kept);
                count += 1;
            }
            assert!(
                retired,
                "app_resets={app_resets} did not retire within 10,000 resets"
            );
            assert_eq!(count, STOP_RETIRE, "app_resets={app_resets}");
            if !app_resets {
                let closed = timeout(Duration::from_secs(5), conn.closed())
                    .await
                    .expect("host did not close retiring session after target resets");
                assert!(matches!(
                    closed,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                        if c.error_code == 2u32.into() && c.reason.as_ref() == b"budget"
                ));
            } else {
                conn.close(0u32.into(), b"");
            }

            // Explicit new session recovers cleanly.
            let fresh = pair.serve(service.clone()).await;
            let (mut app, sock) = sockets(LOCAL).await;
            let fwd = tokio::spawn({
                let fresh = fresh.clone();
                let host_id = pair.host_id;
                async move { forward(&fresh, host_id, OPEN, sock).await }
            });
            let (mut target, _) = listener.accept().await.unwrap();
            app.write_all(b"ok").await.unwrap();
            app.shutdown().await.unwrap();
            let mut body = Vec::new();
            target.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"ok");
            target.write_all(b"hi").await.unwrap();
            target.shutdown().await.unwrap();
            body.clear();
            app.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"hi");
            assert_eq!(fwd.await.unwrap(), Ok(()));
            fresh.close(0u32.into(), b"");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_without_stop_retires_host_session_at_the_stop_budget() {
    use portchime::forward::STOP_RETIRE;

    timeout(Duration::from_secs(120), async {
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let pair = Pair::new().await;
        let service = pair.service(listener.local_addr().unwrap());
        let conn = pair.serve(service.clone()).await;

        let mut receivers = Vec::new();
        let mut completed = 0usize;
        for _ in 0..10_000 {
            let Ok((mut tx, mut rx)) = conn.open_bi().await else {
                break;
            };
            if tx.write_all(&request()).await.is_err() {
                break;
            }
            let mut status = [0; 5];
            if rx.read_exact(&mut status).await.is_err() || status != [0; 5] {
                break;
            }
            let (mut target, _) = listener.accept().await.unwrap();
            tx.reset(1u32.into()).unwrap();
            expect_reset(&mut target).await;
            receivers.push(rx);
            completed += 1;
        }
        assert_eq!(completed, STOP_RETIRE);
        let closed = timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("host did not close retiring connection");
        assert!(matches!(
            closed,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                if c.error_code == 2u32.into() && c.reason.as_ref() == b"budget"
        ));
        drop(receivers);

        // Explicit new session works cleanly after retirement.
        let fresh = pair.serve(service).await;
        let (mut tx, mut rx, mut target) = open(&fresh, &listener).await;
        tx.write_all(b"z").await.unwrap();
        tx.finish().unwrap();
        assert_eq!(target.read_u8().await.unwrap(), b'z');
        assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
        target.write_all(b"y").await.unwrap();
        target.shutdown().await.unwrap();
        assert_eq!(rx.read_to_end(16).await.unwrap(), b"y");
        fresh.close(0u32.into(), b"");
    })
    .await
    .unwrap();
}
