//! Release probe with a real administration socket, synthetic keys, and loopback targets.

use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::task::Poll;
use std::thread;
use std::time::Instant;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{SecretKey, TransportAddr};
use nix::sys::socket::{AddressFamily, SockaddrLike, SockaddrStorage, getsockname};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};

use super::*;
use crate::forward::{Open, test_hooks};
use crate::protocol::session::{self, ListReply, Status};
use crate::transport::{Endpoint, Route};

const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const BUDGET: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
fn proc_tcp_endpoint(addr: SocketAddr) -> String {
    let SocketAddr::V4(v4) = addr else {
        panic!("expected IPv4 loopback address");
    };
    let octets = v4.ip().octets();
    let ip = u32::from_ne_bytes(octets);
    format!("{ip:08X}:{:04X}", v4.port())
}

#[cfg(target_os = "linux")]
fn proc_tcp_state_and_rx(
    local: SocketAddr,
    remote: SocketAddr,
) -> std::io::Result<Option<(u8, usize)>> {
    let expected_local = proc_tcp_endpoint(local);
    let expected_remote = proc_tcp_endpoint(remote);
    let text = fs::read_to_string("/proc/net/tcp")?;
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let Some(_slot) = fields.next() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing /proc/net/tcp slot",
            ));
        };
        let (Some(local_hex), Some(remote_hex), Some(state_hex), Some(queues_hex)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated /proc/net/tcp row",
            ));
        };
        if local_hex == expected_local && remote_hex == expected_remote {
            let state = u8::from_str_radix(state_hex, 16).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid TCP state")
            })?;
            let rx_hex = queues_hex.split(':').nth(1).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "missing rx_queue")
            })?;
            let rx = usize::from_str_radix(rx_hex, 16).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid rx_queue")
            })?;
            return Ok(Some((state, rx)));
        }
    }
    Ok(None)
}

// Only the test process is inspected. The administration socket is AF_UNIX
// and may still be closing when the owner receives an acknowledgment.
fn ip_sockets() -> usize {
    #[cfg(target_os = "macos")]
    let directory = "/dev/fd";
    #[cfg(target_os = "linux")]
    let directory = "/proc/self/fd";
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter_map(|name| name.to_str()?.parse().ok())
        .filter_map(|fd| getsockname::<SockaddrStorage>(fd).ok())
        .filter(|addr| {
            matches!(
                addr.family(),
                Some(AddressFamily::Inet | AddressFamily::Inet6)
            )
        })
        .count()
}

struct Lab {
    directory: PathBuf,
    worker: Option<thread::JoinHandle<Result<()>>>,
    listener: TcpListener,
    endpoint: Endpoint,
    route: SocketAddr,
    peer: [u8; 32],
    _root: tempfile::TempDir,
}

impl Lab {
    async fn start() -> Self {
        Self::start_with(crate::forward::StopLimits::PRODUCTION).await
    }

    async fn start_with(limits: crate::forward::StopLimits) -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = paths::directory(&root.path().join("h"), true).unwrap();
        let config = directory.join("services.yaml");
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(8192).unwrap();
        socket.bind(LOCAL).unwrap();
        let listener = socket.listen(64).unwrap();
        fs::write(
            &config,
            format!("services:\n  code: {}\n", listener.local_addr().unwrap()),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        let key = SecretKey::generate();
        let client = SecretKey::generate();
        let peer = *client.public().as_bytes();
        let path = paths::database(&directory, true).unwrap();
        paths::create_database(&path).unwrap();
        let mut state = State::open(&path).unwrap();
        state
            .initialize(
                &directory,
                &config,
                &Profile {
                    id: "b".repeat(32),
                    public_key: *key.public().as_bytes(),
                },
            )
            .unwrap();
        state.activate(&catalog(&config).unwrap()).unwrap();
        state.save_peer(&peer, "phone").unwrap();
        drop(state);

        let mut host = Host::open(
            &directory,
            &config,
            |_| identity::Identity::from_bytes(&key.to_bytes()),
            catalog,
        )
        .unwrap();
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        host.enable_sessions_with_limits(route, limits).unwrap();
        let worker = thread::spawn(move || host.serve());
        let endpoint = Endpoint::bind(client, key.public(), Route::Direct(LOCAL))
            .await
            .unwrap();
        Self {
            directory,
            worker: Some(worker),
            listener,
            endpoint,
            route,
            peer,
            _root: root,
        }
    }

    async fn finish(&mut self) {
        self.endpoint.close().await;
        stop(&self.directory).unwrap();
        self.worker.take().unwrap().join().unwrap().unwrap();
    }

    async fn grant(&self, connection: &Connection) -> Open {
        let (token, target, _) = desktop::preview(&self.directory, "phone", "code").unwrap();
        assert!(target == self.listener.local_addr().unwrap());
        desktop::grant(&self.directory, "phone", "code", token, self.peer).unwrap();
        advertised(connection).await.expect("missing grant")
    }

    async fn open(&self, connection: &Connection, selector: Open, marker: u8) -> Active {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&selector.encode()).await.unwrap();
        assert_eq!(Status::read(&mut recv).await.unwrap(), Status::Ok);
        let (mut target, _) = self.listener.accept().await.unwrap();
        send.write_all(&[marker]).await.unwrap();
        assert_eq!(target.read_u8().await.unwrap(), marker);
        target.write_all(&[!marker]).await.unwrap();
        let mut response = [0];
        recv.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [!marker]);
        Active {
            send,
            recv,
            target,
            uploaded: 0,
        }
    }

    async fn cycles(&self, connection: &Connection) {
        let selector = self.grant(connection).await;
        let before = ip_sockets();
        for marker in 0..100 {
            let mut stream = self.open(connection, selector, marker).await;
            assert_eq!(ip_sockets(), before + 2);
            stream.send.finish().unwrap();
            assert_eq!(stream.target.read(&mut [0]).await.unwrap(), 0);
            stream.target.shutdown().await.unwrap();
            assert!(stream.recv.read_to_end(0).await.unwrap().is_empty());
            drop(stream);
            // An ordinary FIN can still be waiting for its transport ACK.
            // A successful owner revoke below allows no such grace period.
            timeout(BUDGET, async {
                while ip_sockets() != before {
                    sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("socket count did not recover after a clean close");
        }
        println!(
            "100 clean cycles, IP sockets {before} before, {} after",
            ip_sockets()
        );
        assert!(desktop::revoke(&self.directory, "phone", "code").unwrap());
    }

    async fn measure(&self, connection: &Connection, count: usize, stall: Stall) -> Duration {
        let selector = self.grant(connection).await;
        let baseline = ip_sockets();
        let mut streams = Vec::with_capacity(count);
        for marker in 0..count {
            streams.push(self.open(connection, selector, marker as u8).await);
        }
        match stall {
            Stall::None => {}
            Stall::Uploads => stall_uploads(&mut streams).await,
            Stall::Downloads => stall_downloads(&mut streams).await,
        }
        timeout(BUDGET, async {
            assert!(advertised(connection).await == Some(selector));
            if count == 32 {
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&selector.encode()).await.unwrap();
                send.finish().unwrap();
                assert_eq!(recv.read_to_end(5).await.unwrap(), Status::Busy.encode());
            }
        })
        .await
        .expect("control capacity unavailable");
        assert_eq!(ip_sockets(), baseline + 2 * count);

        let start = Instant::now();
        let revoked = desktop::revoke(&self.directory, "phone", "code");
        let elapsed = start.elapsed();
        let at_ack = ip_sockets();
        assert_eq!(revoked, Ok(true));
        assert!(elapsed <= BUDGET, "revoke took {elapsed:?}");
        // No fixture socket was closed or drained. Only the host half of
        // each connection may have disappeared before this observation.
        assert_eq!(
            at_ack,
            baseline + count,
            "host socket survived acknowledgment"
        );
        for stream in &mut streams {
            assert!(stream.recv.received_reset().await.unwrap().is_some());
        }
        assert!(advertised(connection).await.is_none());
        drop(streams);
        assert_eq!(ip_sockets(), baseline);
        elapsed
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = stop(&self.directory);
        }
    }
}

async fn advertised(connection: &Connection) -> Option<Open> {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(&session::list(None)).await.unwrap();
    send.finish().unwrap();
    let ListReply::Entries(entries, false) = ListReply::read(recv).await.unwrap() else {
        panic!("unexpected List response");
    };
    match entries.as_slice() {
        [] => None,
        [(selector, name)] if name == "code" => Some(*selector),
        _ => panic!("unexpected catalog"),
    }
}

struct Active {
    send: SendStream,
    recv: RecvStream,
    target: TcpStream,
    uploaded: usize,
}

/// The host blocks on TCP while an upload is stalled and on QUIC while a
/// download is. A revocation must interrupt either write.
#[derive(Clone, Copy, Debug)]
enum Stall {
    None,
    Uploads,
    Downloads,
}

async fn stall_downloads(streams: &mut [Active]) {
    const CHUNK: &[u8] = &[0xAA; 64 * 1024];
    let mut written = vec![0; streams.len()];
    let mut last_write = Instant::now();
    while last_write.elapsed() < Duration::from_secs(1) {
        for (stream, written) in streams.iter().zip(&mut written) {
            loop {
                match stream.target.try_write(CHUNK) {
                    Ok(count) => {
                        assert_ne!(count, 0);
                        *written += count;
                        last_write = Instant::now();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("the download ended instead of stalling: {error}"),
                }
            }
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(written.iter().all(|written| *written > 0));
}

async fn stall_uploads(streams: &mut [Active]) {
    // A paused reader alone does not establish backpressure. Keep every
    // sender trying until no stream can write a byte for a full second.
    const CHUNK: &[u8] = &[0x55; 64 * 1024];
    let mut last_write = Instant::now();
    loop {
        let progress = poll_fn(|cx| {
            let mut progress = false;
            for stream in &mut *streams {
                if let Poll::Ready(result) = Pin::new(&mut stream.send).poll_write(cx, CHUNK) {
                    let written = result.unwrap();
                    assert_ne!(written, 0);
                    stream.uploaded += written;
                    progress = true;
                }
            }
            Poll::Ready(progress)
        })
        .await;
        if progress {
            last_write = Instant::now();
            tokio::task::yield_now().await;
        } else if last_write.elapsed() >= Duration::from_secs(1) {
            assert!(streams.iter().all(|stream| stream.uploaded > 0));
            return;
        } else {
            sleep(Duration::from_millis(5)).await;
        }
    }
}

#[tokio::test]
#[ignore = "run alone in release mode on an idle machine to count process sockets"]
async fn revoke_under_load() {
    let mut lab = Lab::start().await;
    let cases = [
        (1, Stall::None),
        (32, Stall::None),
        (32, Stall::Uploads),
        (32, Stall::Downloads),
    ];
    let mut samples = cases.map(|_| Vec::new());
    for round in 0..30 {
        let connection = lab
            .endpoint
            .connect(TransportAddr::Ip(lab.route))
            .await
            .unwrap();
        if round == 0 {
            timeout(Duration::from_secs(30), lab.cycles(&connection))
                .await
                .unwrap();
        }
        for offset in 0..cases.len() {
            let i = (round + offset) % cases.len();
            let (count, stall) = cases[i];
            let elapsed = timeout(
                Duration::from_secs(30),
                lab.measure(&connection, count, stall),
            )
            .await
            .unwrap();
            samples[i].push(elapsed);
        }
        connection.close(0_u32.into(), b"");
    }
    for ((count, stall), mut times) in cases.into_iter().zip(samples) {
        times.sort();
        let median = (times[14] + times[15]) / 2;
        println!(
            "{count} active, stalled {stall:?}, 30 revokes, median {median:?}, slowest {:?}",
            times[29]
        );
    }
    lab.endpoint.close().await;
    stop(&lab.directory).unwrap();
    lab.worker.take().unwrap().join().unwrap().unwrap();
}

#[tokio::test]
async fn revocation_interrupts_a_stalled_download() {
    timeout(Duration::from_secs(30), async {
        let mut lab = Lab::start().await;
        let connection = lab
            .endpoint
            .connect(TransportAddr::Ip(lab.route))
            .await
            .unwrap();
        let selector = lab.grant(&connection).await;
        let stream = lab.open(&connection, selector, 1).await;
        let target_addr = stream.target.local_addr().unwrap();
        let host_addr = stream.target.peer_addr().unwrap();
        let watch = test_hooks::LegWatch::bind(host_addr, target_addr);

        let mut streams = [stream];
        stall_downloads(&mut streams).await;
        let mut stream = streams.into_iter().next().unwrap();
        timeout(BUDGET, watch.wait_write_blocked())
            .await
            .expect("host never blocked on QUIC write");
        assert!(watch.is_open());
        assert!(!watch.was_cancelled());

        let start = Instant::now();
        let revoked = desktop::revoke(&lab.directory, "phone", "code");
        let elapsed = start.elapsed();
        assert_eq!(revoked, Ok(true));
        assert!(elapsed <= BUDGET, "revoke took {elapsed:?}");
        assert!(
            watch.was_cancelled(),
            "revocation did not interrupt this host leg"
        );
        assert!(!watch.is_open(), "host socket survived acknowledgment");
        assert!(
            timeout(BUDGET, stream.recv.received_reset())
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert!(advertised(&connection).await.is_none());

        drop(stream);
        drop(watch);
        connection.close(0_u32.into(), b"");
        lab.endpoint.close().await;
        stop(&lab.directory).unwrap();
        lab.worker.take().unwrap().join().unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn revocation_interrupts_a_blocked_download_after_linux_epipe() {
    // Fill the pinned transport's 1_250_000-byte stream window (minus the
    // 5-byte Status::Ok and 1-byte probe marker already read by Lab::open) so
    // the host blocks in write_all with an unread tail and FIN in CLOSE_WAIT.
    const STREAM_WINDOW: usize = 1_250_000;
    const PREFIX: usize = 6;
    const TAIL: usize = 48 * 1024;
    const PAYLOAD: usize = STREAM_WINDOW + TAIL;
    const TCP_CLOSE_WAIT: u8 = 0x08;

    timeout(Duration::from_secs(30), async {
        let mut lab = Lab::start().await;
        let connection = lab
            .endpoint
            .connect(TransportAddr::Ip(lab.route))
            .await
            .unwrap();
        let selector = lab.grant(&connection).await;
        // The paused QUIC reader stops the host from reading TCP. Reserve
        // space on that leg for the 48 KiB tail, FIN, and kernel overhead.
        // The listener's receive buffer controls the opposite direction.
        let mut stream = {
            let _buffer =
                test_hooks::reserve_receive_buffer(lab.listener.local_addr().unwrap(), 256 * 1024);
            lab.open(&connection, selector, 1).await
        };
        let target_addr = stream.target.local_addr().unwrap();
        let host_addr = stream.target.peer_addr().unwrap();
        let watch = test_hooks::LegWatch::bind(host_addr, target_addr);

        let payload: Vec<u8> = (0..PAYLOAD).map(|i| (i / 251) as u8).collect();
        stream.target.write_all(&payload).await.unwrap();
        stream.target.shutdown().await.unwrap();

        // Wait until the host's TCP socket is in CLOSE_WAIT with unread bytes
        // behind the saturated QUIC stream window, and the host's upload loop
        // is blocked on write_all.
        let mut blocked = false;
        let mut last = None;
        timeout(Duration::from_secs(10), async {
            watch.wait_write_blocked().await;
            blocked = true;
            loop {
                last = proc_tcp_state_and_rx(host_addr, target_addr).unwrap();
                if let Some((TCP_CLOSE_WAIT, rx)) = last {
                    // Linux counts the unread FIN as one byte in rx_queue.
                    assert!(rx > 1, "host drained the whole payload");
                    if rx <= TAIL + PREFIX {
                        sleep(Duration::from_millis(50)).await;
                        last = proc_tcp_state_and_rx(host_addr, target_addr).unwrap();
                        if last == Some((TCP_CLOSE_WAIT, rx)) {
                            break;
                        }
                    }
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "host did not block in CLOSE_WAIT: write_blocked={blocked} state_and_rx={last:?}"
            )
        });

        // Reset the target after FIN and require positive proof that the host
        // consumed EPIPE while blocked in write_all and kept the stream alive.
        stream.target.set_zero_linger().unwrap();
        let Active {
            mut recv,
            send: _send,
            target,
            ..
        } = stream;
        drop(target);
        timeout(Duration::from_secs(5), watch.wait_epipe_consumed())
            .await
            .expect("host did not consume EPIPE while blocked");
        assert!(
            timeout(Duration::from_millis(200), recv.received_reset())
                .await
                .is_err(),
            "EPIPE withdrew the finished download"
        );
        assert!(advertised(&connection).await == Some(selector));
        // Confirm the leg is still live immediately before revocation so an
        // independent exit cannot satisfy the assertions below.
        assert!(watch.is_open(), "EPIPE dropped the host socket");
        assert!(!watch.was_cancelled());

        // Revoke live before the client drains a single byte.
        let start = Instant::now();
        let revoked = desktop::revoke(&lab.directory, "phone", "code");
        let elapsed = start.elapsed();
        assert_eq!(revoked, Ok(true));
        assert!(elapsed <= BUDGET, "revoke took {elapsed:?}");
        assert!(
            watch.was_cancelled(),
            "revocation did not interrupt the post-EPIPE host leg"
        );
        assert!(!watch.is_open(), "host socket survived acknowledgment");
        assert!(
            timeout(BUDGET, recv.received_reset())
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert!(advertised(&connection).await.is_none());

        drop(recv);
        drop(watch);
        connection.close(0_u32.into(), b"");
        lab.endpoint.close().await;
        stop(&lab.directory).unwrap();
        lab.worker.take().unwrap().join().unwrap().unwrap();
    })
    .await
    .unwrap();
}

async fn loopback_sockets() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind(LOCAL).await.unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    (a, l.accept().await.unwrap().0)
}

async fn list_all(connection: &Connection) -> Vec<(Open, String)> {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(&session::list(None)).await.unwrap();
    send.finish().unwrap();
    match ListReply::read(recv).await.unwrap() {
        ListReply::Entries(entries, false) => entries,
        _ => panic!("unexpected list reply"),
    }
}

#[tokio::test]
async fn retiring_session_preserves_healthy_sibling_live_revoke_and_fifth_control() {
    use crate::forward::{Error, StopLimits, forward, set_connection_limits_for_test, stops};
    use iroh::endpoint::ConnectionError;

    const LIMITS: StopLimits = stops(5, 2);
    timeout(Duration::from_secs(30), async {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = paths::directory(&root.path().join("h"), true).unwrap();
        let config = directory.join("services.yaml");
        let web_listener = TcpListener::bind(LOCAL).await.unwrap();
        let code_listener = TcpListener::bind(LOCAL).await.unwrap();
        fs::write(
            &config,
            format!(
                "services:\n  web: {}\n  code: {}\n",
                web_listener.local_addr().unwrap(),
                code_listener.local_addr().unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        let key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let host_id = key.public();
        let client_id = client_key.public();
        let peer = *client_id.as_bytes();
        let db = paths::database(&directory, true).unwrap();
        paths::create_database(&db).unwrap();
        let mut state = State::open(&db).unwrap();
        state
            .initialize(
                &directory,
                &config,
                &Profile {
                    id: "c".repeat(32),
                    public_key: *host_id.as_bytes(),
                },
            )
            .unwrap();
        state.activate(&catalog(&config).unwrap()).unwrap();
        state.save_peer(&peer, "phone").unwrap();
        drop(state);

        let mut host = Host::open(
            &directory,
            &config,
            |_| identity::Identity::from_bytes(&key.to_bytes()),
            catalog,
        )
        .unwrap();
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        host.enable_sessions_with_limits(route, LIMITS).unwrap();
        let worker = thread::spawn(move || host.serve());

        let endpoint = Endpoint::bind(client_key, host_id, Route::Direct(LOCAL))
            .await
            .unwrap();

        for name in ["web", "code"] {
            let (token, _, _) = desktop::preview(&directory, "phone", name).unwrap();
            desktop::grant(&directory, "phone", name, token, peer).unwrap();
        }

        let mut conns = Vec::new();
        for _ in 0..4 {
            let conn = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
            set_connection_limits_for_test(&conn, LIMITS);
            conns.push(conn);
        }
        let entries = list_all(&conns[0]).await;
        let web = entries.iter().find(|(_, n)| n == "web").unwrap().0;
        let code = entries.iter().find(|(_, n)| n == "code").unwrap().0;

        // 1. Healthy half-closed `web` sibling on conn[0] (1 permit held).
        let (mut web_app, web_sock) = loopback_sockets().await;
        let c0 = conns[0].clone();
        let web_fwd = tokio::spawn(async move { forward(&c0, host_id, web, web_sock).await });
        let (mut web_target, _) = web_listener.accept().await.unwrap();
        web_app.write_all(b"half-closed-req").await.unwrap();
        web_app.shutdown().await.unwrap();
        let mut req_buf = Vec::new();
        web_target.read_to_end(&mut req_buf).await.unwrap();
        assert_eq!(req_buf, b"half-closed-req");

        // 2. Active `code` stream on conn[0] (2nd permit held).
        let (mut code_app, code_sock) = loopback_sockets().await;
        let c0 = conns[0].clone();
        let code_fwd = tokio::spawn(async move { forward(&c0, host_id, code, code_sock).await });
        let (mut code_target, _) = code_listener.accept().await.unwrap();
        code_app.write_all(b"x").await.unwrap();
        assert_eq!(code_target.read_u8().await.unwrap(), b'x');

        // 3. Reach the threshold on conn[0] with client resets that never stop the host.
        let mut held_rx = Vec::new();
        for _ in 0..LIMITS.retire_at {
            let (mut tx, mut rx) = conns[0].open_bi().await.unwrap();
            tx.write_all(&web.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
            let (mut t, _) = web_listener.accept().await.unwrap();
            tx.reset(1u32.into()).unwrap();
            assert!(t.read(&mut [0]).await.is_err());
            held_rx.push(rx);
        }

        // New Open on retiring conn[0] returns SessionLimit with zero target accepts.
        let (rej_app, rej_sock) = loopback_sockets().await;
        assert_eq!(
            forward(&conns[0], host_id, web, rej_sock).await,
            Err(Error::SessionLimit)
        );
        drop(rej_app);
        assert!(
            timeout(Duration::from_millis(100), web_listener.accept())
                .await
                .is_err()
        );

        // 4. Live owner revoke of unrelated `code` succeeds while `web` stays alive.
        assert_eq!(desktop::revoke(&directory, "phone", "code"), Ok(true));
        assert_eq!(code_fwd.await.unwrap(), Err(Error::Interrupted));
        assert!(code_app.read(&mut [0]).await.is_err());
        assert!(code_target.read(&mut [0]).await.is_err());

        // Control List still works on retiring conn[0] and is not mislabeled.
        let after_revoke = list_all(&conns[0]).await;
        assert_eq!(after_revoke.len(), 1);
        assert_eq!(after_revoke[0].1, "web");

        // 5. Hold active `web` siblings on conns[1..4] so all 4 forwarding slots stay charged.
        let mut other_sibs = Vec::new();
        for conn in &conns[1..4] {
            let (mut a, s) = loopback_sockets().await;
            let c = conn.clone();
            let f = tokio::spawn(async move { forward(&c, host_id, web, s).await });
            let (mut t, _) = web_listener.accept().await.unwrap();
            a.write_all(b"k").await.unwrap();
            assert_eq!(t.read_u8().await.unwrap(), b'k');
            other_sibs.push((a, t, f));
        }

        // 6. 5th connection: control-only List succeeds, Open returns Busy with 0 target accepts.
        let fifth = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        let fifth_list = list_all(&fifth).await;
        assert_eq!(fifth_list.len(), 1);
        assert_eq!(fifth_list[0].1, "web");
        let (f_app, f_sock) = loopback_sockets().await;
        assert_eq!(
            forward(&fifth, host_id, web, f_sock).await,
            Err(Error::Busy)
        );
        drop(f_app);
        assert!(
            timeout(Duration::from_millis(100), web_listener.accept())
                .await
                .is_err()
        );

        // 7. Complete half-closed `web` reply on retiring conn[0] -> clean EOF.
        web_target.write_all(b"late-reply-ok").await.unwrap();
        web_target.shutdown().await.unwrap();
        let mut rep = Vec::new();
        web_app.read_to_end(&mut rep).await.unwrap();
        assert_eq!(rep, b"late-reply-ok");
        assert_eq!(web_fwd.await.unwrap(), Ok(()));

        // 8. Retiring conn[0] closes with ApplicationClosed(2, b"budget") after drain.
        let closed = timeout(Duration::from_secs(5), conns[0].closed())
            .await
            .expect("retiring connection did not close after last sibling finished");
        assert!(
            matches!(
                closed,
                ConnectionError::ApplicationClosed(ref c)
                    if c.error_code == 2u32.into() && c.reason.as_ref() == b"budget"
            ),
            "got {closed:?}"
        );

        for (a, t, f) in other_sibs {
            drop((a, t));
            let _ = f.await;
        }
        drop(held_rx);
        fifth.close(0u32.into(), b"");
        for c in conns {
            c.close(0u32.into(), b"");
        }
        endpoint.close().await;
        stop(&directory).unwrap();
        worker.join().unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_dial_stop_refunds_and_local_revoke_consumes_stop_budget() {
    use crate::forward::desktop as fwd_desktop;
    use crate::policy::Policy;
    use crate::transport::Sessions;
    use std::sync::Arc;
    use tokio::sync::oneshot;

    const LIMITS: crate::forward::StopLimits = crate::forward::stops(4, 3);
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let db = root.join("db");
        fs::File::create_new(&db).unwrap();
        let target_listener = TcpListener::bind(LOCAL).await.unwrap();
        let config_text = format!(
            "services:\n  code: {}\n",
            target_listener.local_addr().unwrap()
        );

        let key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let host_id = key.public();
        let client_id = client_key.public();
        let peer = *client_id.as_bytes();

        let mut state = State::open(&db).unwrap();
        state
            .initialize(
                &root,
                &root.join("services.yaml"),
                &Profile {
                    id: "d".repeat(32),
                    public_key: *host_id.as_bytes(),
                },
            )
            .unwrap();
        let cat = crate::parse_services(&config_text).unwrap();
        state.activate(&cat).unwrap();
        state.save_peer(&peer, "phone").unwrap();
        let policy = Arc::new(Policy::new(state));
        let (token, _, _) = policy.preview("phone", "code").unwrap();
        let mut selector = policy.grant("phone", "code", token, peer).unwrap();

        let route_addr = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        let sessions = Sessions::bind(key, route_addr, None).await.unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let server = tokio::spawn(fwd_desktop::run(sessions, policy.clone(), stop_rx, LIMITS));

        let client_ep = Endpoint::bind(client_key, host_id, Route::Direct(LOCAL))
            .await
            .unwrap();
        let conn = client_ep
            .connect(TransportAddr::Ip(route_addr))
            .await
            .unwrap();

        // Five pending dials cancelled by peer STOP_SENDING after registration
        // exceed both limits, proving post-registration dial stops refund cleanly.
        for _ in 0..5 {
            let (ready, _resume) = policy.hold_next_dial();
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            tx.write_all(&selector.encode()).await.unwrap();
            let (mut target, _) = target_listener.accept().await.unwrap();
            ready.await.unwrap();
            rx.stop(1u32.into()).unwrap();
            assert!(target.read(&mut [0]).await.is_err());
            drop((tx, rx, target));
        }

        // Pending dials cancelled locally by owner revoke (while the
        // client holds its receivers so it never sends STOP_SENDING) retain
        // their entries, charge the budget, and retire at the threshold.
        let mut held_rx = Vec::new();
        for i in 0..LIMITS.retire_at {
            let (ready, _resume) = policy.hold_next_dial();
            let (mut tx, rx) = conn.open_bi().await.unwrap();
            tx.write_all(&selector.encode()).await.unwrap();
            let (mut target, _) = target_listener.accept().await.unwrap();
            ready.await.unwrap();
            let p = policy.clone();
            let rev = tokio::task::spawn_blocking(move || p.revoke("phone", "code"))
                .await
                .unwrap();
            assert_eq!(rev, Ok(true));
            assert!(target.read(&mut [0]).await.is_err());
            drop((tx, target));
            held_rx.push(rx);
            if i + 1 < LIMITS.retire_at {
                let (token, _, _) = policy.preview("phone", "code").unwrap();
                selector = policy.grant("phone", "code", token, peer).unwrap();
            }
        }

        let closed = timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("connection did not retire after pending-dial local cancels");
        assert!(
            matches!(
                closed,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.error_code == 2u32.into()
            ),
            "got {closed:?}"
        );
        drop(held_rx);

        let _ = stop_tx.send(());
        server.await.unwrap();
        client_ep.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_forward_run_drains_healthy_sibling_frees_fixed_port_and_keeps_second_service() {
    use crate::client::{Forward, fixed_listener};
    use crate::forward::{Error, StopLimits, set_connection_limits_for_test, stops};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    const LIMITS: StopLimits = stops(4, 3);
    timeout(Duration::from_secs(30), async {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = paths::directory(&root.path().join("h"), true).unwrap();
        let config = directory.join("services.yaml");
        let web_target_listener = TcpListener::bind(LOCAL).await.unwrap();
        let code_target_listener = TcpListener::bind(LOCAL).await.unwrap();
        fs::write(
            &config,
            format!(
                "services:\n  web: {}\n  code: {}\n",
                web_target_listener.local_addr().unwrap(),
                code_target_listener.local_addr().unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        let key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let host_id = key.public();
        let client_id = client_key.public();
        let peer = *client_id.as_bytes();
        let db = paths::database(&directory, true).unwrap();
        paths::create_database(&db).unwrap();
        let mut state = State::open(&db).unwrap();
        state
            .initialize(
                &directory,
                &config,
                &Profile {
                    id: "e".repeat(32),
                    public_key: *host_id.as_bytes(),
                },
            )
            .unwrap();
        state.activate(&catalog(&config).unwrap()).unwrap();
        state.save_peer(&peer, "phone").unwrap();
        drop(state);

        let mut host = Host::open(
            &directory,
            &config,
            |_| identity::Identity::from_bytes(&key.to_bytes()),
            catalog,
        )
        .unwrap();
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        host.enable_sessions_with_limits(route, LIMITS).unwrap();
        let worker = thread::spawn(move || host.serve());

        let endpoint = Endpoint::bind(client_key, host_id, Route::Direct(LOCAL))
            .await
            .unwrap();
        for name in ["web", "code"] {
            let (token, _, _) = desktop::preview(&directory, "phone", name).unwrap();
            desktop::grant(&directory, "phone", name, token, peer).unwrap();
        }

        let conn_web = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        let conn_code = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        set_connection_limits_for_test(&conn_web, LIMITS);
        set_connection_limits_for_test(&conn_code, LIMITS);
        let entries = list_all(&conn_web).await;
        let web = entries.iter().find(|(_, n)| n == "web").unwrap().0;
        let code = entries.iter().find(|(_, n)| n == "code").unwrap().0;

        let web_probe = TcpListener::bind(LOCAL).await.unwrap();
        let web_port = web_probe.local_addr().unwrap();
        drop(web_probe);
        let code_probe = TcpListener::bind(LOCAL).await.unwrap();
        let code_port = code_probe.local_addr().unwrap();
        drop(code_probe);

        let web_listener = fixed_listener(web_port).unwrap();
        let code_listener = fixed_listener(code_port).unwrap();

        let web_fwd = Forward::prepare(conn_web.clone(), host_id, web)
            .await
            .unwrap();
        let code_fwd = Forward::prepare(conn_code.clone(), host_id, code)
            .await
            .unwrap();

        let limit_reports = Arc::new(AtomicUsize::new(0));
        let lr = limit_reports.clone();
        let (_web_stop_tx, web_stop_rx) = oneshot::channel::<()>();
        let web_task = tokio::spawn(async move {
            web_fwd
                .run(
                    web_listener,
                    async {
                        let _ = web_stop_rx.await;
                    },
                    move |err| {
                        if err == Error::SessionLimit {
                            lr.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                )
                .await
        });

        let (code_stop_tx, code_stop_rx) = oneshot::channel::<()>();
        let code_task = tokio::spawn(async move {
            code_fwd
                .run(
                    code_listener,
                    async {
                        let _ = code_stop_rx.await;
                    },
                    |_| {},
                )
                .await
        });

        // 1. Open healthy half-closed `web` transfer through web_port.
        let mut web_app = TcpStream::connect(web_port).await.unwrap();
        let (mut web_target, _) = web_target_listener.accept().await.unwrap();
        web_app.write_all(b"healthy-web").await.unwrap();
        web_app.shutdown().await.unwrap();
        let mut req = Vec::new();
        web_target.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"healthy-web");

        // 2. Reach the threshold on conn_web with raw resets that never stop the host.
        let mut held = Vec::new();
        for _ in 0..LIMITS.retire_at {
            let (mut tx, mut rx) = conn_web.open_bi().await.unwrap();
            tx.write_all(&web.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
            let (mut t, _) = web_target_listener.accept().await.unwrap();
            tx.reset(1u32.into()).unwrap();
            assert!(t.read(&mut [0]).await.is_err());
            held.push(rx);
        }

        // 3. One more connect hits SessionLimit -> listener drops immediately,
        //    report fires once, healthy sibling stays alive.
        let mut rej = TcpStream::connect(web_port).await.unwrap();
        assert!(rej.read(&mut [0]).await.is_err());
        timeout(Duration::from_secs(3), async {
            while limit_reports.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Forward::run did not report SessionLimit");
        assert_eq!(limit_reports.load(Ordering::SeqCst), 1);
        assert!(
            !web_task.is_finished(),
            "Forward::run exited before healthy sibling finished"
        );

        // 4. Explicit new session can bind web_port while old sibling drains
        //    (with a forwarding session slot still free).
        let conn_web2 = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        let web_listener2 = timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(l) = fixed_listener(web_port) {
                    return l;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("retiring Forward::run did not release fixed web_port");
        let web_fwd2 = Forward::prepare(conn_web2.clone(), host_id, web)
            .await
            .unwrap();
        let (web2_stop_tx, web2_stop_rx) = oneshot::channel::<()>();
        let web2_task = tokio::spawn(async move {
            web_fwd2
                .run(
                    web_listener2,
                    async {
                        let _ = web2_stop_rx.await;
                    },
                    |_| {},
                )
                .await
        });

        let mut new_app = TcpStream::connect(web_port).await.unwrap();
        let (mut new_target, _) = web_target_listener.accept().await.unwrap();
        new_app.write_all(b"fresh").await.unwrap();
        new_app.shutdown().await.unwrap();
        let mut buf = Vec::new();
        new_target.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"fresh");
        new_target.write_all(b"fresh-reply").await.unwrap();
        new_target.shutdown().await.unwrap();
        buf.clear();
        new_app.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"fresh-reply");

        // 5. Second service `code` remains usable on its original code_port socket.
        let mut code_app = TcpStream::connect(code_port).await.unwrap();
        let (mut code_target, _) = code_target_listener.accept().await.unwrap();
        code_app.write_all(b"code-ok").await.unwrap();
        code_app.shutdown().await.unwrap();
        buf.clear();
        code_target.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"code-ok");
        code_target.write_all(b"code-reply").await.unwrap();
        code_target.shutdown().await.unwrap();
        buf.clear();
        code_app.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"code-reply");

        // 6. Complete old healthy half-closed `web_app` transfer -> clean EOF.
        web_target.write_all(b"old-healthy-reply").await.unwrap();
        web_target.shutdown().await.unwrap();
        buf.clear();
        web_app.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"old-healthy-reply");

        // 7. Old Forward::run exits with short drained error (restart
        //    instructions were already printed once via the callback).
        let old_res = timeout(Duration::from_secs(5), web_task)
            .await
            .expect("old Forward::run did not exit after draining")
            .unwrap();
        let err = old_res.unwrap_err();
        assert_eq!(err, "session limit reached");

        drop(held);
        let _ = web2_stop_tx.send(());
        let _ = code_stop_tx.send(());
        web2_task.await.unwrap().unwrap();
        code_task.await.unwrap().unwrap();
        conn_web.close(0u32.into(), b"");
        conn_web2.close(0u32.into(), b"");
        conn_code.close(0u32.into(), b"");
        endpoint.close().await;
        stop(&directory).unwrap();
        worker.join().unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retiring_preserves_final_transfer_behind_paused_tcp_reader_in_both_directions() {
    use crate::client::{Forward, fixed_listener};
    use crate::forward::{Error, StopLimits, set_connection_limits_for_test, stops};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    const LIMITS: StopLimits = stops(4, 3);
    // 1,024 KiB fits inside noq's 1.25 MiB stream window (so the retiring peer
    // receives FIN ACK and sends ApplicationClosed(2)) while exceeding loopback
    // TCP send and 8 KiB receive buffers on both macOS and Linux. We also
    // assert `wait_tcp_write_blocked()` positively in both directions.
    const PAYLOAD_LEN: usize = 1024 * 1024;
    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();

    timeout(Duration::from_secs(40), async {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = paths::directory(&root.path().join("h"), true).unwrap();
        let config = directory.join("services.yaml");
        let target_sock = TcpSocket::new_v4().unwrap();
        target_sock.set_recv_buffer_size(8192).unwrap();
        target_sock.bind(LOCAL).unwrap();
        let target_listener = target_sock.listen(64).unwrap();
        fs::write(
            &config,
            format!(
                "services:\n  web: {}\n",
                target_listener.local_addr().unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        let key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let host_id = key.public();
        let client_id = client_key.public();
        let peer = *client_id.as_bytes();
        let db = paths::database(&directory, true).unwrap();
        paths::create_database(&db).unwrap();
        let mut state = State::open(&db).unwrap();
        state
            .initialize(
                &directory,
                &config,
                &Profile {
                    id: "f".repeat(32),
                    public_key: *host_id.as_bytes(),
                },
            )
            .unwrap();
        state.activate(&catalog(&config).unwrap()).unwrap();
        state.save_peer(&peer, "phone").unwrap();
        drop(state);

        let mut host = Host::open(
            &directory,
            &config,
            |_| identity::Identity::from_bytes(&key.to_bytes()),
            catalog,
        )
        .unwrap();
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        host.enable_sessions_with_limits(route, LIMITS).unwrap();
        let worker = thread::spawn(move || host.serve());

        let endpoint = Endpoint::bind(client_key, host_id, Route::Direct(LOCAL))
            .await
            .unwrap();
        let (token, _, _) = desktop::preview(&directory, "phone", "web").unwrap();
        desktop::grant(&directory, "phone", "web", token, peer).unwrap();

        // Direction 1: Host retires and sends ApplicationClosed(2) while the
        // client's local TCP application is PAUSED reading a 1 MiB reply.
        {
            let conn = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
            let closes_before = test_hooks::client_budget_closes(conn.stable_id());
            let web = list_all(&conn).await[0].0;
            let probe = TcpListener::bind(LOCAL).await.unwrap();
            let port = probe.local_addr().unwrap();
            drop(probe);
            let listener = fixed_listener(port).unwrap();
            let fwd = Forward::prepare(conn.clone(), host_id, web).await.unwrap();
            let reports = Arc::new(AtomicUsize::new(0));
            let r = reports.clone();
            let (_stop_tx, stop_rx) = oneshot::channel::<()>();
            let run_task = tokio::spawn(async move {
                fwd.run(
                    listener,
                    async {
                        let _ = stop_rx.await;
                    },
                    move |err| {
                        if err == Error::SessionLimit {
                            r.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                )
                .await
            });

            // Open final healthy transfer with small TCP receive and forwarding
            // send buffers so the client worker genuinely blocks in
            // `writer.write_all` on both macOS and Linux while `app` is paused.
            let app_sock = TcpSocket::new_v4().unwrap();
            app_sock.set_recv_buffer_size(8192).unwrap();
            app_sock.bind(LOCAL).unwrap();
            let app_addr = app_sock.local_addr().unwrap();
            let _client_sndbuf = test_hooks::constrain_send_buffer(app_addr, 8192);
            let mut app = app_sock.connect(port).await.unwrap();
            let (mut target, _) = target_listener.accept().await.unwrap();
            app.write_all(b"req").await.unwrap();
            app.shutdown().await.unwrap();
            let mut req = Vec::new();
            target.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"req");
            let client_leg_watch =
                test_hooks::LegWatch::bind(app.peer_addr().unwrap(), app.local_addr().unwrap());

            // Retire the host side of this connection.
            let mut held = Vec::new();
            for _ in 0..LIMITS.retire_at {
                let (mut tx, mut rx) = conn.open_bi().await.unwrap();
                tx.write_all(&web.encode()).await.unwrap();
                assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
                let (mut t, _) = target_listener.accept().await.unwrap();
                tx.reset(1u32.into()).unwrap();
                assert!(t.read(&mut [0]).await.is_err());
                held.push(rx);
            }
            // One refused connect tells the client that the host has retired.
            let mut rej = TcpStream::connect(port).await.unwrap();
            assert!(rej.read(&mut [0]).await.is_err());

            // Target sends 1 MiB + FIN while `app` is STILL PAUSED.
            target.write_all(&payload).await.unwrap();
            target.shutdown().await.unwrap();

            // Wait directly until `Forward::run` has observed the host's
            // ApplicationClosed(2) on this exact connection, and prove the
            // client worker's TCP write remains genuinely blocked with unread
            // payload still pending.
            timeout(
                Duration::from_secs(5),
                test_hooks::wait_client_budget_close(conn.stable_id(), closes_before),
            )
            .await
            .expect("client Forward::run did not observe host ApplicationClosed(2)");
            timeout(
                Duration::from_secs(5),
                client_leg_watch.wait_tcp_write_blocked(),
            )
            .await
            .expect("client TCP writer did not block behind paused app");
            let closed = timeout(Duration::from_secs(5), conn.closed())
                .await
                .expect("host did not close retiring connection after FIN ACK");
            assert!(
                matches!(
                    closed,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                        if c.error_code == 2u32.into()
                ),
                "unexpected close reason: {closed:?}"
            );
            assert!(
                !run_task.is_finished(),
                "Forward::run aborted before paused TCP app resumed"
            );
            assert!(
                client_leg_watch.is_open(),
                "client worker closed before paused TCP app resumed"
            );
            assert!(
                client_leg_watch.tcp_bytes_written() < PAYLOAD_LEN,
                "client TCP write finished before paused app resumed (wrote {} of {})",
                client_leg_watch.tcp_bytes_written(),
                PAYLOAD_LEN
            );

            // Now resume `app`: all 1 MiB and clean EOF MUST arrive intact.
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), payload.len());
            assert_eq!(got, payload);
            assert_eq!(client_leg_watch.tcp_bytes_written(), PAYLOAD_LEN);
            let res = timeout(Duration::from_secs(5), run_task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(res, Err("session limit reached"));
            assert_eq!(reports.load(Ordering::SeqCst), 1);
            drop((client_leg_watch, _client_sndbuf, held));
        }

        // Direction 2: Client Forward::run retires locally (at its first
        // charge, while the host has made none) and closes with ApplicationClosed(2) while the host
        // target is PAUSED reading a 1 MiB upload.
        {
            let conn = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
            set_connection_limits_for_test(&conn, stops(2, 1));
            let web = list_all(&conn).await[0].0;
            let probe = TcpListener::bind(LOCAL).await.unwrap();
            let port = probe.local_addr().unwrap();
            drop(probe);
            let listener = fixed_listener(port).unwrap();
            let fwd = Forward::prepare(conn.clone(), host_id, web).await.unwrap();
            let reports = Arc::new(AtomicUsize::new(0));
            let r = reports.clone();
            let (_stop_tx, stop_rx) = oneshot::channel::<()>();
            let run_task = tokio::spawn(async move {
                fwd.run(
                    listener,
                    async {
                        let _ = stop_rx.await;
                    },
                    move |err| {
                        if err == Error::SessionLimit {
                            r.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                )
                .await
            });

            // 1. Constrain the host forwarding leg's TCP send buffer to match
            // target_listener's 8 KiB receive buffer, then open healthy
            // transfer where target sends reply + FIN and PAUSES reading upload.
            let _host_sndbuf =
                test_hooks::constrain_send_buffer(target_listener.local_addr().unwrap(), 8192);
            let mut app = TcpStream::connect(port).await.unwrap();
            let (mut target, _) = target_listener.accept().await.unwrap();
            target.write_all(b"rep").await.unwrap();
            target.shutdown().await.unwrap();
            let mut rep = Vec::new();
            app.read_to_end(&mut rep).await.unwrap();
            assert_eq!(rep, b"rep");
            let host_leg_watch = test_hooks::LegWatch::bind(
                target.peer_addr().unwrap(),
                target.local_addr().unwrap(),
            );

            // 2. Reset one local application. That charge retires the client.
            let mut burner = TcpStream::connect(port).await.unwrap();
            let (mut burn_t, _) = target_listener.accept().await.unwrap();
            burner.write_all(b"b").await.unwrap();
            assert_eq!(burn_t.read_u8().await.unwrap(), b'b');
            burner.set_zero_linger().unwrap();
            drop(burner);
            assert!(burn_t.read(&mut [0]).await.is_err());

            // The client retires without another connection while `app` is open.
            timeout(Duration::from_secs(3), async {
                while reports.load(Ordering::SeqCst) == 0 {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();

            let host_retired_before = test_hooks::host_peer_retired_count(client_id);
            // 3. `app` sends 1 MiB + FIN while `target` is STILL PAUSED.
            app.write_all(&payload).await.unwrap();
            app.shutdown().await.unwrap();

            // Wait directly until `Forward::run` exits after sending
            // ApplicationClosed(2) AND the host serve loop has observed that
            // close for this exact client peer, while the host worker's TCP
            // write remains blocked with unread payload still pending.
            let res = timeout(Duration::from_secs(5), run_task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(res, Err("session limit reached"));
            assert_eq!(reports.load(Ordering::SeqCst), 1);
            timeout(
                Duration::from_secs(5),
                test_hooks::wait_host_peer_retired(client_id, host_retired_before),
            )
            .await
            .expect("host serve loop did not observe client ApplicationClosed(2)");
            timeout(
                Duration::from_secs(5),
                host_leg_watch.wait_tcp_write_blocked(),
            )
            .await
            .expect("host TCP writer did not block behind paused target");
            assert!(
                host_leg_watch.was_tcp_write_blocked(),
                "host TCP writer did not record blocked write"
            );
            assert!(
                host_leg_watch.is_open(),
                "host worker closed before paused TCP target resumed"
            );
            assert!(
                host_leg_watch.tcp_bytes_written() < PAYLOAD_LEN,
                "host TCP write finished before paused target resumed (wrote {} of {})",
                host_leg_watch.tcp_bytes_written(),
                PAYLOAD_LEN
            );

            // Now resume `target`: all 1 MiB and clean EOF MUST arrive intact.
            let mut got = Vec::new();
            target.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), payload.len());
            assert_eq!(got, payload);
            assert_eq!(host_leg_watch.tcp_bytes_written(), PAYLOAD_LEN);
            drop((host_leg_watch, _host_sndbuf));
        }

        endpoint.close().await;
        stop(&directory).unwrap();
        worker.join().unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retired_session_reports_session_limit_at_full_peer_capacity_while_preserving_denied_busy_control_and_list()
 {
    use crate::client::{Forward, fixed_listener};
    use crate::forward::{Error, StopLimits, forward, stops};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Notify, oneshot};

    const LIMITS: StopLimits = stops(40, 5);
    timeout(Duration::from_secs(40), async {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = paths::directory(&root.path().join("h"), true).unwrap();
        let config = directory.join("services.yaml");
        let target_listener = TcpListener::bind(LOCAL).await.unwrap();
        fs::write(
            &config,
            format!(
                "services:\n  web: {}\n",
                target_listener.local_addr().unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        let key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let host_id = key.public();
        let client_id = client_key.public();
        let peer = *client_id.as_bytes();
        let db = paths::database(&directory, true).unwrap();
        paths::create_database(&db).unwrap();
        let mut state = State::open(&db).unwrap();
        state
            .initialize(
                &directory,
                &config,
                &Profile {
                    id: "a".repeat(32),
                    public_key: *host_id.as_bytes(),
                },
            )
            .unwrap();
        state.activate(&catalog(&config).unwrap()).unwrap();
        state.save_peer(&peer, "phone").unwrap();
        drop(state);

        let mut host = Host::open(
            &directory,
            &config,
            |_| identity::Identity::from_bytes(&key.to_bytes()),
            catalog,
        )
        .unwrap();
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        host.enable_sessions_with_limits(route, LIMITS).unwrap();
        let worker = thread::spawn(move || host.serve());

        let endpoint = Endpoint::bind(client_key, host_id, Route::Direct(LOCAL))
            .await
            .unwrap();
        let (token, _, _) = desktop::preview(&directory, "phone", "web").unwrap();
        desktop::grant(&directory, "phone", "web", token, peer).unwrap();

        // Session 1: retiring forwarding session served by client Forward::run.
        // The client keeps the production limits, so only the host retires.
        let conn1 = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        let web = list_all(&conn1).await[0].0;
        let wrong = Open {
            service: [0xEE; 16],
            grant: [0xEE; 16],
        };
        let probe = TcpListener::bind(LOCAL).await.unwrap();
        let port = probe.local_addr().unwrap();
        drop(probe);
        let listener = fixed_listener(port).unwrap();
        let fwd = Forward::prepare(conn1.clone(), host_id, web).await.unwrap();
        let reports = Arc::new(AtomicUsize::new(0));
        let busy_reports = Arc::new(AtomicUsize::new(0));
        let reported = Arc::new(Notify::new());
        let r = reports.clone();
        let b = busy_reports.clone();
        let rn = reported.clone();
        let (_stop_tx, stop_rx) = oneshot::channel::<()>();
        let run_task = tokio::spawn(async move {
            fwd.run(
                listener,
                async {
                    let _ = stop_rx.await;
                },
                move |err| match err {
                    Error::SessionLimit => {
                        r.fetch_add(1, Ordering::SeqCst);
                        rn.notify_waiters();
                    }
                    Error::Busy => {
                        b.fetch_add(1, Ordering::SeqCst);
                        rn.notify_waiters();
                    }
                    _ => {}
                },
            )
            .await
        });

        // 1. Open 1 healthy sibling on Session 1 (slot 1 of 32).
        let mut sib_app = TcpStream::connect(port).await.unwrap();
        let (mut sib_target, _) = target_listener.accept().await.unwrap();
        sib_app.write_all(b"sib").await.unwrap();
        let mut buf = [0; 3];
        sib_target.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"sib");

        // 2. Reach the host threshold on Session 1 with local resets that
        //    never send STOP_SENDING.
        let mut held_rx = Vec::new();
        for _ in 0..LIMITS.retire_at {
            let (mut tx, mut rx) = conn1.open_bi().await.unwrap();
            tx.write_all(&web.encode()).await.unwrap();
            assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Ok);
            let (mut t, _) = target_listener.accept().await.unwrap();
            tx.reset(1u32.into()).unwrap();
            assert!(t.read(&mut [0]).await.is_err());
            held_rx.push(rx);
        }

        // 3. Fill the remaining 31 peer forwarding slots on Session 2 (32/32 full),
        //    plus occupy Sessions 3 and 4 so Session 5 is control-only.
        let conn2 = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        let filler_listener = TcpListener::bind(LOCAL).await.unwrap();
        let filler_addr = filler_listener.local_addr().unwrap();
        let mut fillers = Vec::new();
        for _ in 1..32 {
            let (app, sock) =
                tokio::join!(TcpStream::connect(filler_addr), filler_listener.accept());
            let (mut app, (sock, _)) = (app.unwrap(), sock.unwrap());
            let f = tokio::spawn({
                let conn2 = conn2.clone();
                async move { forward(&conn2, host_id, web, sock).await }
            });
            let (mut t, _) = target_listener.accept().await.unwrap();
            app.write_all(b"f").await.unwrap();
            assert_eq!(t.read_u8().await.unwrap(), b'f');
            fillers.push((app, t, f));
        }
        let conn3 = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        assert_eq!(list_all(&conn3).await.len(), 1);
        let conn4 = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();
        assert_eq!(list_all(&conn4).await.len(), 1);
        let conn5 = endpoint.connect(TransportAddr::Ip(route)).await.unwrap();

        // At full 32/32 peer forwarding capacity:
        // A. List on retiring Session 1 still succeeds.
        assert_eq!(list_all(&conn1).await.len(), 1);

        // B. Unauthorized Open on retiring Session 1 still returns Denied.
        let (mut tx, mut rx) = conn1.open_bi().await.unwrap();
        tx.write_all(&wrong.encode()).await.unwrap();
        assert_eq!(Status::read(&mut rx).await.unwrap(), Status::Denied);

        // C. Control-only 5th session still serves List and returns Busy on Open.
        assert_eq!(list_all(&conn5).await.len(), 1);
        let (mut tx5, mut rx5) = conn5.open_bi().await.unwrap();
        tx5.write_all(&web.encode()).await.unwrap();
        assert_eq!(Status::read(&mut rx5).await.unwrap(), Status::Busy);

        // D. Unretired Session 3 at 32/32 slots still returns ordinary Busy.
        let (mut tx3, mut rx3) = conn3.open_bi().await.unwrap();
        tx3.write_all(&web.encode()).await.unwrap();
        assert_eq!(Status::read(&mut rx3).await.unwrap(), Status::Busy);

        // E. Authorized Open on retiring Session 1 through Forward::run (client
        //    still has local credit) MUST return SessionLimit (NOT Busy), print
        //    the restart notice once, and immediately release the fixed port!
        let notified = reported.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut rej = TcpStream::connect(port).await.unwrap();
        assert!(rej.read(&mut [0]).await.is_err());
        if reports.load(Ordering::SeqCst) == 0 && busy_reports.load(Ordering::SeqCst) == 0 {
            timeout(Duration::from_secs(3), notified).await.expect(
                "Forward::run did not report outcome for authorized Open on retired session",
            );
        }
        assert_eq!(
            busy_reports.load(Ordering::SeqCst),
            0,
            "Busy masked SessionLimit on retired session at 32/32 slots"
        );
        assert_eq!(reports.load(Ordering::SeqCst), 1);

        // A second direct authorized Open on the already-retired Session 1 at
        // 32/32 slots also returns SessionLimit (QUIC code 2), not Busy.
        let (_app2, sock2) = {
            let (a, s) = tokio::join!(TcpStream::connect(filler_addr), filler_listener.accept());
            (a.unwrap(), s.unwrap().0)
        };
        assert_eq!(
            forward(&conn1, host_id, web, sock2).await,
            Err(Error::SessionLimit)
        );

        // Fixed port is released immediately while healthy sibling still runs.
        let rebound = fixed_listener(port).expect("fixed port was not released on retirement");
        drop(rebound);

        // Verify zero unexpected target accepts occurred during all refusals.
        assert!(
            timeout(Duration::from_millis(50), target_listener.accept())
                .await
                .is_err(),
            "refused opens unexpectedly dialed target"
        );

        // Healthy sibling on retiring Session 1 finishes cleanly and Session 1 closes with code 2.
        sib_app.write_all(b"end").await.unwrap();
        sib_app.shutdown().await.unwrap();
        let mut got = Vec::new();
        sib_target.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"end");
        sib_target.write_all(b"rep").await.unwrap();
        sib_target.shutdown().await.unwrap();
        let mut rep = Vec::new();
        sib_app.read_to_end(&mut rep).await.unwrap();
        assert_eq!(rep, b"rep");

        let res = timeout(Duration::from_secs(5), run_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res, Err("session limit reached"));
        assert_eq!(reports.load(Ordering::SeqCst), 1);
        // Either the host closes first (`ApplicationClosed(2)`) or client
        // `Forward::run` closes first with `SESSION_BUDGET_CODE` (`LocallyClosed`)
        // once the last healthy sibling finishes draining.
        let closed = timeout(Duration::from_secs(5), conn1.closed())
            .await
            .unwrap();
        assert!(
            matches!(closed, iroh::endpoint::ConnectionError::LocallyClosed)
                || matches!(
                    closed,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                        if c.error_code == 2u32.into()
                ),
            "unexpected close reason on retired session: {closed:?}"
        );

        for (mut app, mut t, f) in fillers {
            app.shutdown().await.unwrap();
            assert_eq!(t.read(&mut [0]).await.unwrap(), 0);
            t.shutdown().await.unwrap();
            assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(f.await.unwrap(), Ok(()));
        }
        conn2.close(0u32.into(), b"");
        conn3.close(0u32.into(), b"");
        conn4.close(0u32.into(), b"");
        conn5.close(0u32.into(), b"");
        drop(held_rx);
        endpoint.close().await;
        stop(&directory).unwrap();
        worker.join().unwrap().unwrap();
    })
    .await
    .unwrap();
}

/// One local listener served by the same client loop as `portchime forward`.
struct ClientRun {
    port: SocketAddr,
    reports: std::sync::Arc<std::sync::Mutex<Vec<crate::forward::Error>>>,
    task: tokio::task::JoinHandle<Result<()>>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

struct TwoWay {
    app: TcpStream,
    target: TcpStream,
}

impl TwoWay {
    async fn exchange(&mut self) {
        self.app.write_all(b"ask").await.unwrap();
        let mut bytes = [0; 3];
        self.target.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ask");
        self.target.write_all(b"say").await.unwrap();
        self.app.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"say");
    }

    async fn finish(mut self) {
        self.exchange().await;
        self.app.shutdown().await.unwrap();
        assert_eq!(self.target.read(&mut [0]).await.unwrap(), 0);
        self.target.shutdown().await.unwrap();
        assert_eq!(self.app.read(&mut [0]).await.unwrap(), 0);
    }
}

impl ClientRun {
    async fn start(connection: &Connection, selector: Open) -> Self {
        let probe = TcpListener::bind(LOCAL).await.unwrap();
        let port = probe.local_addr().unwrap();
        drop(probe);
        let listener = crate::client::fixed_listener(port).unwrap();
        let host = connection.remote_id();
        let run = crate::client::Forward::prepare(connection.clone(), host, selector)
            .await
            .unwrap();
        let reports = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn({
            let reports = reports.clone();
            async move {
                let report = move |error| reports.lock().unwrap().push(error);
                run.run(listener, stopped, report).await
            }
        });
        Self {
            port,
            reports,
            task,
            _stop: stop,
        }
    }

    /// Connect once and wait for whichever comes first, the dial or the
    /// refusal, so that a slow dial is never taken for a refusal.
    async fn attempt(
        &self,
        targets: &TcpListener,
    ) -> std::result::Result<TwoWay, crate::forward::Error> {
        let before = self.reports.lock().unwrap().len();
        let app = TcpStream::connect(self.port).await.unwrap();
        let refused = async {
            loop {
                if let Some(error) = self.reports.lock().unwrap().get(before) {
                    return *error;
                }
                sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(Duration::from_secs(10), async {
            tokio::select! {
                accepted = targets.accept() => {
                    Ok(TwoWay { app, target: accepted.unwrap().0 })
                }
                error = refused => Err(error),
            }
        })
        .await
        .expect("the open was neither dialed nor refused")
    }

    async fn open(&self, targets: &TcpListener) -> TwoWay {
        let mut transfer = self.attempt(targets).await.expect("refused");
        transfer.exchange().await;
        transfer
    }

    async fn refusal(&self, targets: &TcpListener) -> crate::forward::Error {
        let error = self.attempt(targets).await.err().expect("dialed");
        expect_no_dial(targets).await;
        error
    }

    /// Reset one local application and wait until its failure is reported, so
    /// that no later attempt can mistake that report for its own refusal.
    async fn reset(&self, transfer: TwoWay) {
        let before = self.reports.lock().unwrap().len();
        let TwoWay { app, mut target } = transfer;
        app.set_zero_linger().unwrap();
        drop(app);
        assert!(target.read(&mut [0]).await.is_err());
        timeout(BUDGET, async {
            while self.reports.lock().unwrap().len() == before {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the failed transfer was not reported");
        let reported = self.reports.lock().unwrap()[before];
        assert_eq!(reported, crate::forward::Error::Interrupted);
    }

    /// Wait for the restart notice without opening another connection.
    async fn expect_notice(&self) {
        timeout(BUDGET, async {
            while self.restart_notices() == 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the client did not report its retirement");
    }

    fn restart_notices(&self) -> usize {
        let reports = self.reports.lock().unwrap();
        let limit = crate::forward::Error::SessionLimit;
        reports.iter().filter(|error| **error == limit).count()
    }

    async fn expect_port_released(&self) {
        timeout(BUDGET, async {
            while crate::client::fixed_listener(self.port).is_err() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the retired client kept its port");
    }

    async fn expect_drained(self) {
        let result = timeout(Duration::from_secs(5), self.task).await;
        let result = result.expect("the retired client did not exit").unwrap();
        assert_eq!(result, Err("session limit reached"));
        let limit = crate::forward::Error::SessionLimit;
        let reports = self.reports.lock().unwrap();
        let notices = reports.iter().filter(|error| **error == limit).count();
        assert_eq!(notices, 1, "{reports:?}");
    }
}

async fn expect_no_dial(targets: &TcpListener) {
    let dial = timeout(Duration::from_millis(100), targets.accept()).await;
    assert!(dial.is_err(), "a refused open reached the target");
}

/// Charge host entries without giving noq an event that removes them.
async fn charge_host(
    connection: &Connection,
    selector: Open,
    targets: &TcpListener,
    count: usize,
) -> Vec<RecvStream> {
    let mut held = Vec::new();
    for _ in 0..count {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&selector.encode()).await.unwrap();
        assert_eq!(Status::read(&mut recv).await.unwrap(), Status::Ok);
        let (mut target, _) = targets.accept().await.unwrap();
        send.reset(1_u32.into()).unwrap();
        assert!(target.read(&mut [0]).await.is_err());
        held.push(recv);
    }
    held
}

async fn expect_budget_close(connection: &Connection) {
    use iroh::endpoint::ConnectionError;
    let closed = timeout(Duration::from_secs(5), connection.closed())
        .await
        .expect("the drained connection stayed open");
    // The client closes with the same code when it observes the drain first.
    assert!(
        matches!(closed, ConnectionError::LocallyClosed)
            || matches!(closed, ConnectionError::ApplicationClosed(ref close)
                if close.error_code == 2_u32.into()),
        "unexpected close: {closed:?}"
    );
}

#[tokio::test]
async fn client_run_reports_busy_until_an_entry_returns_then_restarts_once() {
    use crate::forward::{Error, stops};

    timeout(Duration::from_secs(30), async {
        // Two charges and two live transfers fill the cap below the threshold.
        let mut lab = Lab::start_with(stops(4, 3)).await;
        let connection = lab
            .endpoint
            .connect(TransportAddr::Ip(lab.route))
            .await
            .unwrap();
        let selector = lab.grant(&connection).await;
        let mut held = charge_host(&connection, selector, &lab.listener, 2).await;
        let run = ClientRun::start(&connection, selector).await;
        let mut sibling = run.open(&lab.listener).await;
        let returning = run.open(&lab.listener).await;
        for _ in 0..3 {
            assert_eq!(run.refusal(&lab.listener).await, Error::Busy);
        }
        assert!(advertised(&connection).await == Some(selector));

        // The same session and listener recover when the entry returns.
        returning.finish().await;
        let recovered = timeout(Duration::from_secs(10), async {
            loop {
                match run.attempt(&lab.listener).await {
                    Ok(transfer) => break transfer,
                    Err(error) => assert_eq!(error, Error::Busy),
                }
            }
        })
        .await
        .expect("the session did not recover after a refund");
        recovered.finish().await;
        assert_eq!(run.restart_notices(), 0);

        // One more permanent charge retires the host beside the same sibling.
        // The refund above can still be in flight, so retry a Busy reply.
        let charge = timeout(BUDGET, async {
            loop {
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                send.write_all(&selector.encode()).await.unwrap();
                match Status::read(&mut recv).await.unwrap() {
                    Status::Ok => break (send, recv),
                    status => assert_eq!(status, Status::Busy),
                }
            }
        });
        let (mut send, recv) = charge.await.expect("the last entry did not return");
        let (mut target, _) = lab.listener.accept().await.unwrap();
        send.reset(1_u32.into()).unwrap();
        assert!(target.read(&mut [0]).await.is_err());
        held.push(recv);
        assert_eq!(run.refusal(&lab.listener).await, Error::SessionLimit);
        run.expect_port_released().await;
        assert!(advertised(&connection).await == Some(selector));
        sibling.exchange().await;
        sibling.finish().await;
        run.expect_drained().await;
        expect_budget_close(&connection).await;
        drop(held);
        lab.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn four_draining_sessions_keep_control_access_and_return_one_session_slot() {
    use crate::forward::{Error, forward, stops};

    timeout(Duration::from_secs(30), async {
        const LIMITS: crate::forward::StopLimits = stops(6, 2);
        let mut lab = Lab::start_with(LIMITS).await;
        let connect = async || {
            let route = TransportAddr::Ip(lab.route);
            lab.endpoint.connect(route).await.unwrap()
        };
        let first = connect().await;
        let selector = lab.grant(&first).await;
        let mut sessions = Vec::new();
        for index in 0..4 {
            let connection = if index == 0 {
                first.clone()
            } else {
                connect().await
            };
            let run = ClientRun::start(&connection, selector).await;
            let sibling = run.open(&lab.listener).await;
            let count = LIMITS.retire_at;
            let held = charge_host(&connection, selector, &lab.listener, count).await;
            assert_eq!(run.refusal(&lab.listener).await, Error::SessionLimit);
            sessions.push((connection, run, sibling, held));
        }

        // All four forwarding sessions drain at once, each beside a healthy
        // transfer. A fifth session still serves control and refuses an open.
        let fifth = connect().await;
        assert!(advertised(&fifth).await == Some(selector));
        let (_app, socket) = loopback_sockets().await;
        let host_id = fifth.remote_id();
        let refused = forward(&fifth, host_id, selector, socket).await;
        assert_eq!(refused, Err(Error::Busy));
        expect_no_dial(&lab.listener).await;
        fifth.close(0_u32.into(), b"");
        for (connection, _, sibling, _) in &mut sessions {
            assert!(connection.close_reason().is_none());
            assert!(advertised(connection).await == Some(selector));
            sibling.exchange().await;
        }

        // The last transfer of one session returns its slot to a new session.
        let (connection, run, sibling, held) = sessions.remove(0);
        sibling.finish().await;
        run.expect_drained().await;
        expect_budget_close(&connection).await;
        drop(held);
        let recovered = timeout(Duration::from_secs(5), async {
            loop {
                let fresh = connect().await;
                let (app, socket) = loopback_sockets().await;
                let mut task = tokio::spawn({
                    let fresh = fresh.clone();
                    async move { forward(&fresh, host_id, selector, socket).await }
                });
                tokio::select! {
                    accepted = lab.listener.accept() => {
                        break (fresh, TwoWay { app, target: accepted.unwrap().0 }, task);
                    }
                    refused = &mut task => assert!(matches!(
                        refused.unwrap(),
                        Err(Error::Busy | Error::Interrupted)
                    )),
                }
                fresh.close(0_u32.into(), b"");
                sleep(Duration::from_millis(10)).await;
            }
        });
        let (fresh, transfer, task) = recovered.await.expect("no session slot was returned");
        transfer.finish().await;
        assert_eq!(task.await.unwrap(), Ok(()));
        fresh.close(0_u32.into(), b"");

        for (connection, run, sibling, held) in sessions {
            sibling.finish().await;
            run.expect_drained().await;
            expect_budget_close(&connection).await;
            drop(held);
        }
        lab.finish().await;
    })
    .await
    .unwrap();
}

/// The production limits, with an ordinary two-way transfer on each side of
/// the last charge. Both endpoints account separately, so both are driven.
#[tokio::test]
async fn production_threshold_retires_host_and_client_beside_a_two_way_transfer() {
    use crate::forward::{Error, STOP_RETIRE};

    timeout(Duration::from_secs(120), async {
        let mut lab = Lab::start().await;
        let route = TransportAddr::Ip(lab.route);

        // Host charges, reached through the desktop policy path.
        let connection = lab.endpoint.connect(route.clone()).await.unwrap();
        let selector = lab.grant(&connection).await;
        let run = ClientRun::start(&connection, selector).await;
        let mut sibling = run.open(&lab.listener).await;
        let mut held = charge_host(&connection, selector, &lab.listener, STOP_RETIRE - 1).await;
        run.open(&lab.listener).await.finish().await;
        assert!(run.reports.lock().unwrap().is_empty());
        held.extend(charge_host(&connection, selector, &lab.listener, 1).await);
        assert_eq!(run.refusal(&lab.listener).await, Error::SessionLimit);
        run.expect_port_released().await;
        sibling.exchange().await;
        sibling.finish().await;
        run.expect_drained().await;
        expect_budget_close(&connection).await;
        drop(held);

        // Client charges, made by applications that reset their sockets.
        let connection = lab.endpoint.connect(route).await.unwrap();
        let run = ClientRun::start(&connection, selector).await;
        let mut sibling = run.open(&lab.listener).await;
        for _ in 1..STOP_RETIRE {
            run.reset(run.open(&lab.listener).await).await;
        }
        run.open(&lab.listener).await.finish().await;
        assert_eq!(run.restart_notices(), 0);
        run.reset(run.open(&lab.listener).await).await;
        // The client reports its own retirement without another connection.
        run.expect_notice().await;
        run.expect_port_released().await;
        sibling.exchange().await;
        sibling.finish().await;
        run.expect_drained().await;
        expect_budget_close(&connection).await;
        lab.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retired_host_still_lists_and_refuses_until_the_last_acknowledgement() {
    use crate::forward::{Error, gates, stops};

    timeout(Duration::from_secs(20), async {
        let mut lab = Lab::start_with(stops(3, 1)).await;
        let route = TransportAddr::Ip(lab.route);
        let connection = lab.endpoint.connect(route).await.unwrap();
        let selector = lab.grant(&connection).await;
        let run = ClientRun::start(&connection, selector).await;
        let sibling = run.open(&lab.listener).await;
        let client = iroh::EndpointId::from_bytes(&lab.peer).unwrap();
        let held = gates::hold(gates::Gate::Acknowledgements(client));
        let charged = charge_host(&connection, selector, &lab.listener, 1).await;
        sibling.finish().await;

        // The host worker exits during these rounds. Its finish still waits.
        let wrong = Open {
            service: [0xEE; 16],
            grant: [0xEE; 16],
        };
        for _ in 0..20 {
            assert!(advertised(&connection).await == Some(selector));
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&wrong.encode()).await.unwrap();
            assert_eq!(Status::read(&mut recv).await.unwrap(), Status::Denied);
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(&selector.encode()).await.unwrap();
            assert_eq!(recv.received_reset().await.unwrap(), Some(2_u32.into()));
            sleep(Duration::from_millis(10)).await;
        }
        assert!(connection.close_reason().is_none());
        assert_eq!(run.refusal(&lab.listener).await, Error::SessionLimit);
        run.expect_drained().await;
        expect_budget_close(&connection).await;
        drop((held, charged));
        lab.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_reports_retirement_while_only_an_acknowledgement_remains() {
    use crate::forward::{gates, set_connection_limits_for_test, stops};

    timeout(Duration::from_secs(20), async {
        let mut lab = Lab::start().await;
        let route = TransportAddr::Ip(lab.route);
        let connection = lab.endpoint.connect(route).await.unwrap();
        set_connection_limits_for_test(&connection, stops(3, 1));
        let selector = lab.grant(&connection).await;
        let run = ClientRun::start(&connection, selector).await;
        let held = gates::hold(gates::Gate::Acknowledgements(connection.remote_id()));
        // The request ends last, so the worker exits before it is acknowledged.
        let TwoWay {
            mut app,
            mut target,
        } = run.open(&lab.listener).await;
        target.shutdown().await.unwrap();
        assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
        app.shutdown().await.unwrap();
        assert_eq!(target.read(&mut [0]).await.unwrap(), 0);

        // The last worker retires the client, and only the finish above is
        // left. The operator must not wait for it to learn what to do.
        run.reset(run.open(&lab.listener).await).await;
        run.expect_notice().await;
        run.expect_port_released().await;
        sleep(Duration::from_millis(50)).await;
        assert!(!run.task.is_finished());
        assert!(connection.close_reason().is_none());

        drop(held);
        run.expect_drained().await;
        expect_budget_close(&connection).await;
        lab.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_reports_an_ordinary_close_at_the_threshold_as_an_interruption() {
    use crate::forward::{Error, set_connection_limits_for_test, stops};

    timeout(Duration::from_secs(20), async {
        for _ in 0..20 {
            let mut lab = Lab::start().await;
            let route = TransportAddr::Ip(lab.route);
            let connection = lab.endpoint.connect(route).await.unwrap();
            // Any of these three transfers would retire the client if the
            // close that interrupts them were charged.
            set_connection_limits_for_test(&connection, stops(4, 1));
            let selector = lab.grant(&connection).await;
            let run = ClientRun::start(&connection, selector).await;
            let mut live = Vec::new();
            for _ in 0..3 {
                live.push(run.open(&lab.listener).await);
            }
            connection.close(0_u32.into(), b"");
            let result = timeout(Duration::from_secs(5), run.task).await;
            let result = result.expect("the client did not exit").unwrap();
            assert_eq!(
                result,
                Err("session interrupted. Check the route and start a new session")
            );
            let reports = run.reports.lock().unwrap().clone();
            assert!(!reports.contains(&Error::SessionLimit), "{reports:?}");
            drop(live);
            lab.finish().await;
        }
    })
    .await
    .unwrap();
}
