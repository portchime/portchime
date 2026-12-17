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
        host.enable_sessions(route).unwrap();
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
        let mut stream = lab.open(&connection, selector, 1).await;
        let target_addr = stream.target.local_addr().unwrap();
        let host_addr = stream.target.peer_addr().unwrap();
        let watch = test_hooks::LegWatch::bind(host_addr, target_addr);

        let payload: Vec<u8> = (0..PAYLOAD).map(|i| (i / 251) as u8).collect();
        stream.target.write_all(&payload).await.unwrap();
        stream.target.shutdown().await.unwrap();

        // Wait until the host's TCP socket is in CLOSE_WAIT with unread bytes
        // behind the saturated QUIC stream window, and the host's upload loop
        // is blocked on write_all.
        timeout(Duration::from_secs(10), async {
            watch.wait_write_blocked().await;
            loop {
                if let Some((state, rx)) = proc_tcp_state_and_rx(host_addr, target_addr).unwrap()
                    && state == TCP_CLOSE_WAIT
                {
                    // Linux counts the unread FIN as one byte in rx_queue.
                    assert!(rx > 1, "host drained the whole payload");
                    if rx <= TAIL + PREFIX {
                        sleep(Duration::from_millis(50)).await;
                        if proc_tcp_state_and_rx(host_addr, target_addr).unwrap()
                            == Some((TCP_CLOSE_WAIT, rx))
                        {
                            break;
                        }
                    }
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("host did not block in CLOSE_WAIT behind a saturated stream");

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
