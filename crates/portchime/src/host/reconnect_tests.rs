//! A forward that outlives its session, over a UDP path the test can cut.

use super::*;
use crate::client::{
    self, DENIED, Dialer, Event, Forward, REMOVED,
    tests::{GONE, SLEPT},
};
use crate::forward::{Error, Listener};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::sleep;

/// Carries UDP between a client and the host. Cutting it is silent for both.
struct Cable {
    address: SocketAddr,
    cut: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

impl Cable {
    async fn new(host: SocketAddr) -> Self {
        let near = Arc::new(tokio::net::UdpSocket::bind(LOCAL).await.unwrap());
        let address = near.local_addr().unwrap();
        let cut = Arc::new(AtomicBool::new(false));
        let severed = cut.clone();
        let worker = tokio::spawn(async move {
            let mut clients = HashMap::<_, Arc<tokio::net::UdpSocket>>::new();
            let mut replies = JoinSet::new();
            let mut packet = vec![0; 65536];
            loop {
                let Ok((len, client)) = near.recv_from(&mut packet).await else {
                    continue;
                };
                if let std::collections::hash_map::Entry::Vacant(entry) = clients.entry(client) {
                    let far = Arc::new(tokio::net::UdpSocket::bind(LOCAL).await.unwrap());
                    far.connect(host).await.unwrap();
                    entry.insert(far.clone());
                    let (near, severed) = (near.clone(), severed.clone());
                    replies.spawn(async move {
                        let mut packet = vec![0; 65536];
                        loop {
                            let received = far.recv(&mut packet).await;
                            if let Ok(len) = received
                                && !severed.load(Ordering::SeqCst)
                            {
                                let _ = near.send_to(&packet[..len], client).await;
                            }
                        }
                    });
                }
                if !severed.load(Ordering::SeqCst) {
                    let _ = clients[&client].send(&packet[..len]).await;
                }
            }
        });
        Self {
            address,
            cut,
            worker,
        }
    }

    fn cut(&self, cut: bool) {
        self.cut.store(cut, Ordering::SeqCst);
    }
}

impl Drop for Cable {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct Kept {
    ports: Vec<SocketAddr>,
    first: Session,
    events: Arc<Mutex<Vec<Event>>>,
    task: JoinHandle<Result<()>>,
    stop: oneshot::Sender<()>,
}

impl Kept {
    /// Uses the same dialer as the CLI, which holds the key and never reads
    /// the profile again.
    async fn new(d: &Desktop, route: SocketAddr, services: &[Open]) -> Self {
        let dialer = Dialer {
            key: d.lab.client.key.clone(),
            host: d.lab.host.key.public(),
            bind: IP,
            reach: route.into(),
        };
        let session = dialer.reconnect().await.unwrap();
        let first = session.connection.clone();
        let (mut forwards, mut ports) = (Vec::new(), Vec::new());
        for selector in services {
            let listener = Listener::bind(LOCAL).unwrap();
            ports.push(listener.local_addr().unwrap());
            forwards.push((*selector, listener));
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let report = move |event| log.lock().unwrap().push(event);
            client::keep(session, forwards, || dialer.reconnect(), stopped, report).await
        });
        Self {
            ports,
            first,
            events,
            task,
            stop,
        }
    }

    fn count(&self, event: Event) -> usize {
        let events = self.events.lock().unwrap();
        events.iter().filter(|e| **e == event).count()
    }

    async fn wait(&self, event: Event, count: usize) {
        while self.count(event) < count {
            assert!(!self.task.is_finished(), "the forward ended early");
            sleep(Duration::from_millis(5)).await;
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        assert_eq!(self.task.await.unwrap(), Ok(()));
        for port in self.ports {
            drop(client::fixed_listener(port).unwrap());
        }
    }
}

const DIRECT: Event = Event::Connected { relayed: false };

/// Retries like an application until one connection reaches the service. A dial
/// from an abandoned attempt can arrive late, so each attempt has its own bytes.
async fn reach(port: SocketAddr, target: &Target) -> (TcpStream, TcpStream) {
    for attempt in 0u32.. {
        let marker = attempt.to_be_bytes();
        let through = async {
            let mut app = TcpStream::connect(port).await.ok()?;
            app.write_all(&marker).await.ok()?;
            loop {
                let mut server = target.accept().await.unwrap().0;
                let mut bytes = [0; 4];
                if server.read_exact(&mut bytes).await.is_ok() && bytes == marker {
                    server.write_all(b"world").await.unwrap();
                    let mut reply = [0; 5];
                    app.read_exact(&mut reply).await.ok()?;
                    assert_eq!(&reply, b"world");
                    return Some((app, server));
                }
            }
        };
        if let Ok(Some(pair)) = timeout(Duration::from_millis(500), through).await {
            return pair;
        }
        sleep(Duration::from_millis(100)).await;
    }
    unreachable!()
}

/// Expects a request that the application has already sent.
async fn echo(app: &mut TcpStream, server: &mut TcpStream, request: &[u8], reply: &[u8]) {
    let mut bytes = vec![0; request.len()];
    server.read_exact(&mut bytes).await.unwrap();
    assert!(bytes == request);
    server.write_all(reply).await.unwrap();
    bytes.resize(reply.len(), 0);
    app.read_exact(&mut bytes).await.unwrap();
    assert!(bytes == reply);
}

async fn still_works(app: &mut TcpStream, server: &mut TcpStream) {
    app.write_all(b"again").await.unwrap();
    echo(app, server, b"again", b"still").await;
}

async fn expect_closed(app: &mut TcpStream) {
    assert!(matches!(app.read(&mut [0]).await, Ok(0) | Err(_)));
}

/// Runs the host without sessions, so that only local changes are possible.
fn while_offline(d: &mut Desktop, change: impl FnOnce(&Path)) {
    d.lab.stop();
    d.lab.run();
    change(d.dir());
    d.lab.stop();
}

fn online(d: &mut Desktop) {
    d.policy = run(&mut d.lab, d.route);
}

fn regrant(dir: &Path, name: &str) {
    let (token, _, _) = desktop::preview(dir, "phone", name).unwrap();
    desktop::allow(dir, "phone", name, token).unwrap();
}

/// Grants both services and leaves no session behind.
async fn granted() -> (Desktop, Open, Open) {
    let d = Desktop::new().await;
    let session = d.connect().await;
    let code = d.grant(&session, "code").await;
    let web = d.grant(&session, "web").await;
    session.close(0u32.into(), b"");
    (d, code, web)
}

#[tokio::test]
async fn a_forward_survives_a_host_restart_and_ends_on_revoke() {
    timeout(Duration::from_secs(60), async {
        let (mut d, code, _) = granted().await;
        let kept = Kept::new(&d, d.route, &[code]).await;
        let port = kept.ports[0];
        let (mut old, _target) = reach(port, &d.code).await;

        d.restart();
        let back = Instant::now();
        // The application sees its connection end. It never sees stale bytes.
        expect_closed(&mut old).await;
        let (mut new, _target) = reach(port, &d.code).await;
        eprintln!("recovered {:?} after the host returned", back.elapsed());
        assert_eq!(
            (kept.count(Event::Connecting) > 0, kept.count(DIRECT)),
            (true, 2)
        );

        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Ok(true));
        expect_closed(&mut new).await;
        let _ = TcpStream::connect(port).await;
        assert_eq!(kept.task.await.unwrap(), Err(DENIED));
        assert!(
            kept.events
                .lock()
                .unwrap()
                .contains(&Event::Failed(Error::Denied))
        );
        assert!(
            TcpStream::connect(port).await.is_err(),
            "the port closes with the grant"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_removed_device_stops_with_its_own_error() {
    timeout(Duration::from_secs(60), async {
        for offline in [false, true] {
            let (mut d, code, web) = granted().await;
            let kept = Kept::new(&d, d.route, &[code, web]).await;
            let (mut app, _target) = reach(kept.ports[0], &d.code).await;
            if offline {
                while_offline(&mut d, |dir| {
                    assert_eq!(desktop::unpair(dir, "phone"), Ok(true))
                });
                online(&mut d);
            } else {
                assert_eq!(desktop::unpair(d.dir(), "phone"), Ok(true));
            }
            expect_closed(&mut app).await;
            assert_eq!(kept.task.await.unwrap(), Err(REMOVED));
            for port in kept.ports {
                assert!(TcpStream::connect(port).await.is_err());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revoking_one_service_leaves_the_other_running_through_a_reconnect() {
    timeout(Duration::from_secs(60), async {
        for offline in [false, true] {
            let (mut d, code, web) = granted().await;
            let kept = Kept::new(&d, d.route, &[code, web]).await;
            let (mut first, _target) = reach(kept.ports[0], &d.code).await;
            let (mut second, mut server) = reach(kept.ports[1], &d.web).await;
            let revoke = |dir: &Path| assert_eq!(desktop::revoke(dir, "phone", "code"), Ok(true));
            if offline {
                while_offline(&mut d, revoke);
                online(&mut d);
            } else {
                revoke(d.dir());
                expect_closed(&mut first).await;
                let _ = TcpStream::connect(kept.ports[0]).await;
            }
            kept.wait(Event::Revoked(code), 1).await;
            // The listener closes just after the event.
            while TcpStream::connect(kept.ports[0]).await.is_ok() {
                sleep(Duration::from_millis(5)).await;
            }
            if !offline {
                still_works(&mut second, &mut server).await;
                d.restart();
            }
            expect_closed(&mut second).await;
            reach(kept.ports[1], &d.web).await;
            quiet(&d.code).await;
            assert_eq!(kept.count(Event::Revoked(code)), 1);

            // The last service ends the command.
            while_offline(&mut d, |dir| {
                assert_eq!(desktop::revoke(dir, "phone", "web"), Ok(true));
            });
            online(&mut d);
            assert_eq!(kept.task.await.unwrap(), Err(DENIED));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_the_original_grant_continues_after_an_outage() {
    timeout(Duration::from_secs(60), async {
        let (mut d, code, web) = granted().await;
        let kept = Kept::new(&d, d.route, &[code]).await;
        // Access to another service changes nothing for this one.
        while_offline(&mut d, |dir| {
            assert_eq!(desktop::revoke(dir, "phone", "web"), Ok(true));
            regrant(dir, "web");
        });
        online(&mut d);
        reach(kept.ports[0], &d.code).await;
        let session = d.connect().await;
        assert!(list(&session, None).await.iter().all(|(id, _)| *id != web));
        session.close(0u32.into(), b"");

        while_offline(&mut d, |dir| {
            assert_eq!(desktop::revoke(dir, "phone", "code"), Ok(true));
            regrant(dir, "code");
        });
        online(&mut d);
        assert_eq!(kept.task.await.unwrap(), Err(DENIED));
        quiet(&d.code).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_port_stays_reserved_and_refuses_applications_during_an_outage() {
    timeout(Duration::from_secs(60), async {
        let (mut d, code, _) = granted().await;
        let kept = Kept::new(&d, d.route, &[code]).await;
        let port = kept.ports[0];
        d.lab.stop();
        kept.wait(Event::Offline, 1).await;
        for _ in 0..20 {
            assert!(client::fixed_listener(port).is_err());
            assert!(Target::bind(port).await.is_err());
            // A wildcard listener can share the port. It must not get the traffic.
            let any = tokio::net::TcpSocket::new_v4().unwrap();
            any.set_reuseaddr(true).unwrap();
            let any = any
                .bind(SocketAddr::from(([0, 0, 0, 0], port.port())))
                .and_then(|()| any.listen(8));
            let started = Instant::now();
            let mut app = TcpStream::connect(port).await.unwrap();
            expect_closed(&mut app).await;
            assert!(started.elapsed() < Duration::from_secs(1));
            if let Ok(any) = any {
                quiet(&any).await;
            }
        }
        online(&mut d);
        reach(port, &d.code).await;
        // Stopping also works while the host is away.
        d.lab.stop();
        kept.wait(Event::Connecting, kept.count(Event::Connecting) + 1)
            .await;
        kept.stop().await;
        online(&mut d);
    })
    .await
    .unwrap();
}

// After a quick network change, the host still holds the lost sessions.
#[tokio::test]
async fn a_forward_beside_lost_sessions_works_once_they_time_out() {
    timeout(Duration::from_secs(60), async {
        let (d, code, _) = granted().await;
        let mut lost = Vec::new();
        for _ in 0..4 {
            lost.push(d.connect().await);
        }
        assert_eq!(list(&lost[3], None).await.len(), 2);
        let kept = Kept::new(&d, d.route, &[code]).await;
        let mut app = TcpStream::connect(kept.ports[0]).await.unwrap();
        expect_closed(&mut app).await;
        kept.wait(Event::Failed(Error::Busy), 1).await;
        quiet(&d.code).await;

        // With the reserved session in use, the host refuses the next one. That
        // must read as temporary, and only until a place is free.
        let dialer = Dialer {
            key: d.lab.client.key.clone(),
            host: d.lab.host.key.public(),
            bind: IP,
            reach: d.route.into(),
        };
        let refused = dialer.reconnect().await.unwrap();
        let refused = Forward::prepare(refused.connection, refused.host, code).await;
        assert!(refused.err().unwrap().contains("too many sessions"));

        lost.pop().unwrap().close(0u32.into(), b"");
        reach(kept.ports[0], &d.code).await;
        assert_eq!((kept.count(DIRECT), kept.count(Event::Connecting)), (1, 0));
        kept.stop().await;
    })
    .await
    .unwrap();
}

// The monotonic clock stands still during sleep, so the timeouts on both ends
// disagree about how long the session has been silent.
#[tokio::test]
async fn waking_replaces_a_dead_session_before_it_times_out_and_keeps_a_live_one() {
    timeout(Duration::from_secs(60), async {
        let (d, code, _) = granted().await;
        let cable = Cable::new(d.route).await;
        let kept = Kept::new(&d, cable.address, &[code]).await;
        let (mut app, mut server) = reach(kept.ports[0], &d.code).await;
        SLEPT.set(SLEPT.get() + Duration::from_secs(300));
        sleep(Duration::from_secs(4)).await;
        still_works(&mut app, &mut server).await;
        assert_eq!(kept.count(Event::Connecting), 0);

        cable.cut(true);
        SLEPT.set(SLEPT.get() + Duration::from_secs(300));
        let woke = Instant::now();
        expect_closed(&mut app).await;
        let noticed = woke.elapsed();
        assert!(noticed < Duration::from_secs(9), "{noticed:?}");
        cable.cut(false);
        let back = Instant::now();
        reach(kept.ports[0], &d.code).await;
        eprintln!(
            "noticed {noticed:?} after waking, recovered in {:?}",
            back.elapsed()
        );

        // A lost local address is noticed the same way, without a sleep.
        let (mut app, _server) = reach(kept.ports[0], &d.code).await;
        cable.cut(true);
        GONE.set(Some(IP));
        let moved = Instant::now();
        expect_closed(&mut app).await;
        assert!(
            moved.elapsed() < Duration::from_secs(9),
            "{:?}",
            moved.elapsed()
        );
        GONE.set(None);
        cable.cut(false);
        reach(kept.ports[0], &d.code).await;

        // Waking also ends the current pause or attempt.
        cable.cut(true);
        SLEPT.set(SLEPT.get() + Duration::from_secs(300));
        let offline = kept.count(Event::Offline);
        kept.wait(Event::Offline, offline + 1).await;
        cable.cut(false);
        SLEPT.set(SLEPT.get() + Duration::from_secs(300));
        let woke = Instant::now();
        reach(kept.ports[0], &d.code).await;
        assert!(
            woke.elapsed() < Duration::from_secs(4),
            "{:?}",
            woke.elapsed()
        );
        kept.stop().await;
    })
    .await
    .unwrap();
}

// Without a sleep or a new address, only a failed request shows the loss.
#[tokio::test]
async fn a_timed_out_request_replaces_a_silent_session() {
    timeout(Duration::from_secs(60), async {
        let (d, code, _) = granted().await;
        let cable = Cable::new(d.route).await;
        let kept = Kept::new(&d, cable.address, &[code]).await;
        let (mut app, _server) = reach(kept.ports[0], &d.code).await;
        cable.cut(true);
        let cut = Instant::now();
        let _request = TcpStream::connect(kept.ports[0]).await.unwrap();
        expect_closed(&mut app).await;
        let noticed = cut.elapsed();
        assert_eq!(kept.count(Event::Failed(Error::TimedOut)), 1);
        assert!(noticed < Duration::from_secs(20), "{noticed:?}");
        cable.cut(false);
        reach(kept.ports[0], &d.code).await;
        eprintln!("noticed a silent loss after {noticed:?}");
        kept.stop().await;
    })
    .await
    .unwrap();
}

// A long transfer keeps a retired session open. The port must not go silent.
#[tokio::test]
async fn a_long_transfer_cannot_hold_the_port_on_a_retired_session() {
    timeout(Duration::from_secs(60), async {
        let (mut d, code, web) = granted().await;
        d.lab.stop();
        let config = d.lab.root.path().join("web.yml");
        let mut host = Host::open(
            &d.lab.host.dir,
            &config,
            |id| d.lab.host.identity(id),
            catalog,
        )
        .unwrap();
        let limits = crate::forward::stops(8, 2);
        host.enable_sessions_with_limits(d.route, limits).unwrap();
        d.lab.worker = Some(thread::spawn(move || host.serve()));

        let kept = Kept::new(&d, d.route, &[code, web]).await;
        let (mut long, mut server) = reach(kept.ports[0], &d.code).await;
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut transfer = Active::open(&kept.first, code, &d.code).await;
            transfer.0.reset(1u32.into()).unwrap();
            closed(&mut transfer.2).await;
            held.push(transfer.1);
        }
        let _ = TcpStream::connect(kept.ports[1]).await.unwrap();
        kept.wait(Event::Failed(Error::SessionLimit), 1).await;
        let retired = Instant::now();
        // The transfer continues while new connections are refused at once.
        for port in &kept.ports {
            let mut app = TcpStream::connect(port).await.unwrap();
            timeout(Duration::from_secs(1), expect_closed(&mut app))
                .await
                .unwrap();
        }
        still_works(&mut long, &mut server).await;
        expect_closed(&mut long).await;
        reach(kept.ports[0], &d.code).await;
        reach(kept.ports[1], &d.web).await;
        eprintln!(
            "new connections worked {:?} after the limit",
            retired.elapsed()
        );
        assert_eq!(kept.count(Event::Failed(Error::SessionLimit)), 1);
        kept.stop().await;
    })
    .await
    .unwrap();
}

/// Prints how long recovery takes for outages of different lengths.
#[tokio::test]
#[ignore = "takes about four minutes"]
async fn measure_recovery_after_an_outage() {
    let (d, code, _) = granted().await;
    let cable = Cable::new(d.route).await;
    let kept = Kept::new(&d, cable.address, &[code]).await;
    for outage in [2, 8, 14, 17, 25, 40, 70] {
        let (mut app, _server) = reach(kept.ports[0], &d.code).await;
        let connected = kept.count(DIRECT);
        cable.cut(true);
        let cut = Instant::now();
        let noticed = tokio::select! {
            () = expect_closed(&mut app) => Some(cut.elapsed()),
            () = sleep(Duration::from_secs(outage)) => None,
        };
        sleep((cut + Duration::from_secs(outage)).saturating_duration_since(Instant::now())).await;
        cable.cut(false);
        let back = Instant::now();
        reach(kept.ports[0], &d.code).await;
        eprintln!(
            "outage {outage} s, noticed after {noticed:?}, recovered {:?} after the route returned, new session: {}",
            back.elapsed(),
            kept.count(DIRECT) > connected
        );
    }
    kept.stop().await;
}

const PEER: &str = "PORTCHIME_TEST_PEER";

/// Runs only as the child of the next test, which suspends its process.
#[tokio::test]
#[ignore = "started by another test"]
async fn suspended_client() {
    let Ok(peer) = std::env::var(PEER) else {
        return;
    };
    let parts: Vec<_> = peer.split(',').collect();
    let bytes = |text: &str| -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let dialer = Dialer {
        key: iroh::SecretKey::from_bytes(&bytes(parts[0]).try_into().unwrap()),
        host: iroh::EndpointId::from_bytes(&bytes(parts[1]).try_into().unwrap()).unwrap(),
        bind: IP,
        reach: parts[2].parse::<SocketAddr>().unwrap().into(),
    };
    let selector = Open {
        service: bytes(parts[3]).try_into().unwrap(),
        grant: bytes(parts[4]).try_into().unwrap(),
    };
    let listener = client::fixed_listener(parts[5].parse().unwrap()).unwrap();
    let session = dialer.reconnect().await.unwrap();
    let services = vec![(selector, listener)];
    let started = std::time::SystemTime::now();
    let report = |event| {
        let what = match event {
            Event::Connected { .. } => "connected",
            Event::Connecting => "connecting",
            Event::Offline => "offline",
            _ => "other",
        };
        eprintln!("  client {:?} {what}", started.elapsed().unwrap());
    };
    let forever = std::future::pending::<()>();
    let _ = client::keep(session, services, || dialer.reconnect(), forever, report).await;
}

/// Suspends a client process, as a stand-in for sleep. Unlike in real sleep,
/// the monotonic clock keeps running.
#[tokio::test]
#[ignore = "takes about two minutes"]
async fn measure_recovery_after_a_suspended_process() {
    let (d, code, _) = granted().await;
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let port = Target::bind(LOCAL).await.unwrap().local_addr().unwrap();
    let peer = [
        hex(&d.lab.client.key.to_bytes()),
        hex(d.lab.host.key.public().as_bytes()),
        d.route.to_string(),
        hex(&code.service),
        hex(&code.grant),
        port.to_string(),
    ];
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--nocapture", "suspended_client"])
        .env(PEER, peer.join(","))
        .spawn()
        .unwrap();
    let id = child.id().to_string();
    let signal = |name: &str| {
        let mut kill = std::process::Command::new("kill");
        assert!(kill.args([name, id.as_str()]).status().unwrap().success());
    };
    for seconds in [5, 20, 60] {
        let (mut app, _server) = reach(port, &d.code).await;
        signal("-STOP");
        sleep(Duration::from_secs(seconds)).await;
        signal("-CONT");
        let woke = Instant::now();
        app.write_all(b"after").await.unwrap();
        let quiet = timeout(Duration::from_secs(1), app.read(&mut [0])).await;
        let survived = quiet.is_err();
        reach(port, &d.code).await;
        eprintln!(
            "suspended {seconds} s, connection survived: {survived}, recovered in {:?}",
            woke.elapsed()
        );
    }
    child.kill().unwrap();
    child.wait().unwrap();
}
