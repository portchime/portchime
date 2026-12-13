use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{EndpointId, SecretKey};
use portchime::forward::{Error, Open, Service, forward};
use portchime::transport::{Endpoint, Route};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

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
