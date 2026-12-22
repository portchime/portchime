//! Real pairing, Unix administration, QUIC, and TCP with disposable identity providers.

use super::*;
use crate::forward::Open;
use crate::policy::{Policy, STOPPED};
use crate::protocol::session::{self, ListReply, Status};
use iroh::endpoint::{Connection as Session, RecvStream, SendStream};
use std::net::UdpSocket;
use std::sync::Weak;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as Target, TcpStream};

struct Desktop {
    lab: Lab,
    code: Target,
    web: Target,
    route: SocketAddr,
    endpoint: Endpoint,
    policy: Weak<Policy>,
}

impl Desktop {
    async fn new() -> Self {
        let mut lab = Lab::new();
        lab.stop();
        let code = Target::bind(LOCAL).await.unwrap();
        let web = Target::bind(LOCAL).await.unwrap();
        fs::write(
            lab.root.path().join("web.yml"),
            format!(
                "services:\n  code: {}\n  web: {}\n",
                code.local_addr().unwrap(),
                web.local_addr().unwrap()
            ),
        )
        .unwrap();
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        let policy = run(&mut lab, route);
        let (host, guest) = lab.codes().await;
        tokio::try_join!(host.confirm(true), guest.confirm(true)).unwrap();
        let client = lab.client.client();
        let host = client.state.confirmed_peer("laptop").unwrap().unwrap();
        assert!(host == *lab.host.key.public().as_bytes());
        let endpoint = Endpoint::bind(client.key, lab.host.key.public(), Route::Direct(LOCAL))
            .await
            .unwrap();
        Self {
            lab,
            code,
            web,
            route,
            endpoint,
            policy,
        }
    }

    fn dir(&self) -> &Path {
        &self.lab.host.dir
    }

    async fn connect(&self) -> Session {
        self.endpoint
            .connect(TransportAddr::Ip(self.route))
            .await
            .unwrap()
    }

    async fn grant(&self, connection: &Session, name: &str) -> Open {
        let (token, target, _) = desktop::preview(self.dir(), "phone", name).unwrap();
        let listener = if name == "code" {
            &self.code
        } else {
            &self.web
        };
        assert!(target == listener.local_addr().unwrap());
        desktop::allow(self.dir(), "phone", name, token).unwrap();
        // The approval covered one preview and cannot be repeated.
        assert!(desktop::allow(self.dir(), "phone", name, token).is_err());
        list(connection, None)
            .await
            .into_iter()
            .find(|(_, n)| n == name)
            .unwrap()
            .0
    }

    fn restart(&mut self) {
        self.lab.stop();
        self.policy = run(&mut self.lab, self.route);
    }
}

fn run(lab: &mut Lab, route: SocketAddr) -> Weak<Policy> {
    let mut host = Host::open(
        &lab.host.dir,
        &lab.root.path().join("web.yml"),
        |id| lab.host.identity(id),
        catalog,
    )
    .unwrap();
    let policy = std::sync::Arc::downgrade(&host.pairing.state);
    host.enable_sessions(route).unwrap();
    lab.worker = Some(thread::spawn(move || host.serve()));
    policy
}

async fn list(connection: &Session, after: Option<[u8; 16]>) -> Vec<(Open, String)> {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(&session::list(after)).await.unwrap();
    send.finish().unwrap();
    let ListReply::Entries(page, false) = ListReply::read(recv).await.unwrap() else {
        panic!("expected one page")
    };
    page
}

async fn request(connection: &Session, selector: Open) -> (SendStream, RecvStream) {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(&selector.encode()).await.unwrap();
    (send, recv)
}

async fn denied(connection: &Session, selector: Open) {
    let (mut send, mut recv) = request(connection, selector).await;
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(5).await.unwrap(), Status::Denied.encode());
}

struct Active(SendStream, RecvStream, TcpStream);

impl Active {
    async fn open(connection: &Session, selector: Open, target: &Target) -> Self {
        let (send, mut recv) = request(connection, selector).await;
        assert_eq!(Status::read(&mut recv).await, Ok(Status::Ok));
        Self(send, recv, target.accept().await.unwrap().0)
    }
    async fn exchange(&mut self, request: &[u8], response: &[u8]) {
        self.0.write_all(request).await.unwrap();
        let mut actual = vec![0; request.len()];
        self.2.read_exact(&mut actual).await.unwrap();
        assert!(actual == request);
        self.2.write_all(response).await.unwrap();
        actual.resize(response.len(), 0);
        self.1.read_exact(&mut actual).await.unwrap();
        assert!(actual == response);
    }
}

async fn closed(target: &mut TcpStream) {
    match target.read(&mut [0]).await {
        Ok(0) => (),
        Err(e) if e.kind() == ErrorKind::ConnectionReset => (),
        _ => panic!("unexpected target payload after revoke"),
    }
}

async fn quiet(target: &Target) {
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn revoke_cancels_a_held_dial_across_sessions_and_preserves_the_original_http_socket() {
    timeout(Duration::from_secs(20), async {
        let mut d = Desktop::new().await;
        let primary = d.connect().await;
        let secondary = d.connect().await;
        assert!(list(&primary, None).await.is_empty());
        let code = d.grant(&primary, "code").await;
        let web_id = d.policy.upgrade().unwrap().service_id("phone", "web");
        denied(
            &primary,
            Open {
                service: web_id,
                grant: code.grant,
            },
        )
        .await;
        let unknown = Open {
            service: [0; 16],
            grant: code.grant,
        };
        denied(&primary, unknown).await;
        assert_eq!(list(&secondary, None).await.len(), 1);
        quiet(&d.web).await;
        let web = d.grant(&primary, "web").await;
        assert!(web_id == web.service);
        denied(
            &primary,
            Open {
                service: web.service,
                grant: code.grant,
            },
        )
        .await;
        quiet(&d.web).await;
        let mut ws = Active::open(&primary, code, &d.code).await;
        let mut http = Active::open(&primary, web, &d.web).await;
        let upgrade = concat!(
            "GET / HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: Upgrade\r\n",
            "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n\r\n"
        );
        let switching = concat!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n",
            "Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        );
        ws.exchange(upgrade.as_bytes(), switching.as_bytes()).await;
        ws.exchange(&[0x82, 0x81, 1, 2, 3, 4, 43], &[0x82, 1, 42])
            .await;
        http.exchange(
            b"GET /before HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1",
        )
        .await;
        let (connected, release) = d.policy.upgrade().unwrap().hold_next_dial();
        let (_pending, mut reply) = request(&secondary, code).await;
        connected.await.unwrap();
        let mut held = d.code.accept().await.unwrap().0;
        assert!(
            desktop::report(d.dir())
                .unwrap()
                .contains("code (1 opening, 1 active)")
        );
        let started = std::time::Instant::now();
        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Ok(true));
        assert!(started.elapsed() <= Duration::from_secs(2));
        assert!(release.send(()).is_err());
        let mut marker = [0; 22];
        getrandom::fill(&mut marker).unwrap();
        marker[..2].copy_from_slice(&[0x82, 0x90]);
        let _ = ws.0.write_all(&marker).await;
        closed(&mut ws.2).await;
        closed(&mut held).await;
        assert!(reply.read_to_end(5).await.is_err());
        assert!(ws.1.read_to_end(0).await.is_err());
        denied(&primary, code).await;
        denied(&secondary, code).await;
        http.exchange(
            b"GET /after HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n2",
        )
        .await;
        quiet(&d.code).await;
        quiet(&d.web).await;
        d.restart();
        let reconnected = d.connect().await;
        assert!(list(&reconnected, None).await == [(web, "web".to_string())]);
        denied(&reconnected, code).await;
        let fresh = d.grant(&reconnected, "code").await;
        assert!(fresh != code && fresh.service == code.service);
        denied(&reconnected, code).await;
        quiet(&d.code).await;
        let mut replacement = Active::open(&reconnected, fresh, &d.code).await;
        replacement.exchange(b"fresh", b"ok").await;
        assert_eq!(desktop::unpair(d.dir(), "phone"), Ok(true));
        closed(&mut replacement.2).await;
        reconnected.closed().await;
        d.restart();
        if let Ok(rejected) = d.endpoint.connect(TransportAddr::Ip(d.route)).await {
            rejected.closed().await;
        }
        quiet(&d.code).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn commit_failure_stops_every_service_and_requires_a_local_retry() {
    timeout(LIMIT, async {
        let mut d = Desktop::new().await;
        let connection = d.connect().await;
        let code = d.grant(&connection, "code").await;
        let web = d.grant(&connection, "web").await;
        let mut first = Active::open(&connection, code, &d.code).await;
        let mut second = Active::open(&connection, web, &d.web).await;
        d.policy.upgrade().unwrap().fail_revoke_commit();
        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Err(STOPPED));
        closed(&mut first.2).await;
        closed(&mut second.2).await;
        connection.closed().await;
        assert_eq!(d.lab.worker.take().unwrap().join().unwrap(), Err(STOPPED));
        assert!(desktop::report(d.dir()).is_err());
        d.lab.run();
        let report = desktop::report(d.dir()).unwrap();
        assert!(report.contains("Service sessions disabled") && report.contains("2 grants"));
        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Ok(true));
        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Ok(false));
        d.restart();
        let session = d.connect().await;
        denied(&session, code).await;
        assert!(list(&session, None).await == [(web, "web".to_string())]);
        quiet(&d.code).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_admissions_share_capacity_across_services_and_connections() {
    timeout(Duration::from_secs(20), async {
        let d = Desktop::new().await;
        let first = d.connect().await;
        let code = d.grant(&first, "code").await;
        let web = d.grant(&first, "web").await;
        let sessions = [
            first,
            d.connect().await,
            d.connect().await,
            d.connect().await,
        ];
        let mut requests = tokio::task::JoinSet::new();
        for i in 0..40 {
            let connection = sessions[i % 4].clone();
            let selector = [code, web][(i / 4) % 2];
            requests.spawn(async move {
                let (send, mut recv) = request(&connection, selector).await;
                let status = Status::read(&mut recv).await.unwrap();
                (status, selector, send, recv)
            });
        }
        let mut active = Vec::new();
        let mut busy = 0;
        while let Some(result) = requests.join_next().await {
            let (status, selector, send, recv) = result.unwrap();
            if status == Status::Busy {
                busy += 1;
                continue;
            }
            assert_eq!(status, Status::Ok);
            let listener = if selector == code { &d.code } else { &d.web };
            active.push((selector, send, recv, listener.accept().await.unwrap().0));
        }
        assert_eq!((active.len(), busy), (32, 8));
        quiet(&d.code).await;
        quiet(&d.web).await;
        let fifth = d.connect().await;
        assert_eq!(list(&fifth, None).await.len(), 2);
        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Ok(true));
        // Data slots are available again, but the fifth session is still
        // reserved for control traffic.
        let (_send, mut reply) = request(&fifth, web).await;
        assert_eq!(Status::read(&mut reply).await, Ok(Status::Busy));
        quiet(&d.web).await;
        for (id, _, recv, target) in &mut active {
            if *id == code {
                assert!(recv.received_reset().await.unwrap().is_some());
                closed(target).await;
            }
        }
        let mut available = Active::open(&sessions[0], web, &d.web).await;
        available.exchange(b"more", b"web").await;
        assert_eq!(desktop::unpair(d.dir(), "phone"), Ok(true));
        for session in sessions {
            session.closed().await;
        }
        fifth.closed().await;
        closed(&mut available.2).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn apply_rejects_stale_confirmations_and_never_resurrects_retired_handles() {
    timeout(LIMIT, async {
        let d = Desktop::new().await;
        let config = d.lab.root.path().join("web.yml");
        let connection = d.connect().await;
        let code = d.grant(&connection, "code").await;
        let web = d.grant(&connection, "web").await;
        let mut first = Active::open(&connection, code, &d.code).await;
        let mut second = Active::open(&connection, web, &d.web).await;
        let original = fs::read(&config).unwrap();
        let stale = desktop::preview(d.dir(), "phone", "code").unwrap().0;
        fs::write(&config, b"invalid").unwrap();
        assert!(desktop::apply(d.dir()).is_err());
        assert!(
            desktop::report(d.dir())
                .unwrap()
                .contains("previous catalog remains active")
        );
        assert!(desktop::preview(d.dir(), "phone", "code").is_err());
        first.exchange(b"old", b"ok").await;
        let replacement = Target::bind(LOCAL).await.unwrap();
        let only = format!("services:\n  web: {}\n", d.web.local_addr().unwrap());
        fs::write(
            &config,
            format!("{only}  code: {}\n", replacement.local_addr().unwrap()),
        )
        .unwrap();
        assert!(desktop::apply(d.dir()).unwrap().contains("Removed 1"));
        closed(&mut first.2).await;
        denied(&connection, code).await;
        fs::write(&config, &original).unwrap();
        desktop::apply(d.dir()).unwrap();
        assert!(desktop::allow(d.dir(), "phone", "code", stale).is_err());
        denied(&connection, code).await;
        let changed = d.grant(&connection, "code").await;
        assert!(changed.service == code.service && changed.grant != code.grant);
        fs::write(&config, only).unwrap();
        desktop::apply(d.dir()).unwrap();
        fs::write(&config, original).unwrap();
        desktop::apply(d.dir()).unwrap();
        let recreated = d.grant(&connection, "code").await;
        assert!(recreated.service != code.service);
        denied(&connection, changed).await;
        denied(&connection, code).await;
        quiet(&replacement).await;
        quiet(&d.code).await;
        second.exchange(b"original", b"still here").await;
    })
    .await
    .unwrap();
}

// An older CLI sends request 7 with a key that it expects the host to compare.
#[tokio::test]
async fn a_grant_request_that_carries_a_key_is_refused() {
    timeout(LIMIT, async {
        let d = Desktop::new().await;
        let token = desktop::preview(d.dir(), "phone", "code").unwrap().0;
        let mut request = b"\x07\x05phone\x04code".to_vec();
        request.extend(token);
        request.extend(d.lab.client.key.public().as_bytes());
        let mut stream = admin(d.dir()).unwrap();
        stream.write_all(&request).unwrap();
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).unwrap();
        assert_ne!(reply[0], 0);
        assert!(list(&d.connect().await, None).await.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_retry_and_old_grant_prompt_cannot_undo_unpair_or_revoke() {
    timeout(LIMIT, async {
        let mut d = Desktop::new().await;
        let connection = d.connect().await;
        let code = d.grant(&connection, "code").await;
        let token = desktop::preview(d.dir(), "phone", "code").unwrap().0;
        desktop::revoke(d.dir(), "phone", "code").unwrap();
        assert!(desktop::allow(d.dir(), "phone", "code", token).is_err());
        denied(&connection, code).await;
        let (host, guest) = d.lab.codes().await;
        assert_eq!(desktop::unpair(d.dir(), "phone"), Ok(true));
        let (a, b) = tokio::join!(host.confirm(true), guest.confirm(true));
        assert!(a.is_err() && b.is_err());
        d.lab.stop();
        assert!(d.lab.host.peers().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn another_paired_key_cannot_use_or_revoke_the_first_devices_grant() {
    timeout(LIMIT, async {
        let d = Desktop::new().await;
        let primary = d.connect().await;
        let code = d.grant(&primary, "code").await;
        let other = Device::new(d.lab.root.path(), "other", Path::new(""));
        let invitation = d.lab.issue();
        let (a, b) = tokio::try_join!(
            approve(d.dir(), "other"),
            start(other.client(), LOCAL, "laptop", invitation)
        )
        .unwrap();
        assert!(a.code() == b.code());
        tokio::try_join!(a.confirm(true), b.confirm(true)).unwrap();
        let endpoint = Endpoint::bind(other.key, d.lab.host.key.public(), Route::Direct(LOCAL))
            .await
            .unwrap();
        let peer = endpoint.connect(TransportAddr::Ip(d.route)).await.unwrap();
        assert!(list(&peer, None).await.is_empty());
        denied(&peer, code).await;
        quiet(&d.code).await;
        let (mut send, mut recv) = peer.open_bi().await.unwrap();
        send.write_all(&[8, 0, 0, 0, 0]).await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(5).await.unwrap(), Status::Invalid.encode());
        let mut active = Active::open(&primary, code, &d.code).await;
        active.exchange(b"first", b"ok").await;
        assert!(desktop::unpair(d.dir(), "other").unwrap());
        peer.closed().await;
        active.exchange(b"still", b"ok").await;
    })
    .await
    .unwrap();
}

mod profile {
    use super::*;
    use crate::state::{UNCONFIGURED, WRONG_BINDING};

    fn root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn write_config(path: &Path, target: SocketAddr) {
        fs::write(path, format!("services:\n  web: '{target}'\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn open(device: &Device, path: Option<&Path>) -> Result<Host> {
        Host::open_profile(&device.dir, path, |id| device.identity(id), catalog)
    }

    fn unconfigured(root: &Path, name: &str) -> Device {
        Device::new(root, name, Path::new(UNCONFIGURED))
    }

    // Keep the single-threaded session runtime from processing cancellation
    // until the test has observed the independent owner's response.
    fn hold_runtime(host: &Host) -> std::sync::mpsc::Sender<()> {
        let (ready, held) = std::sync::mpsc::channel();
        let (resume, wait) = std::sync::mpsc::channel();
        host.sessions.as_ref().unwrap().runtime.spawn(async move {
            ready.send(()).unwrap();
            let _ = wait.recv_timeout(LIMIT);
        });
        held.recv_timeout(LIMIT).unwrap();
        resume
    }

    #[test]
    fn only_the_unconfigured_owner_can_open_before_first_activation() {
        let root = root();
        let path = root.path().join("web.yml");
        write_config(&path, SocketAddr::new(IP, 1234));
        let device = unconfigured(root.path(), "device");
        let dir = &device.dir;
        let unexpected = |_: &str| panic!("binding or lock failure must precede key lookup");
        assert!(ClientProfile::load(dir, unexpected).is_err());
        assert_eq!(
            Host::open(dir, &path, unexpected, catalog).err(),
            Some(WRONG_BINDING)
        );
        for other in ["", "unknown"] {
            let profile = Device::new(root.path(), &format!("other{other}"), Path::new(other));
            assert_eq!(open(&profile, None).err(), Some(WRONG_BINDING));
        }
        let locked = Host::open_profile(dir, None, |_| Err("locked"), catalog);
        assert_eq!(locked.err(), Some("locked"));
        assert!(!paths::has_socket(dir).unwrap());
        assert!(!device.db().table_exists(None, "services").unwrap());

        for _ in 0..2 {
            let host = open(&device, None).unwrap();
            assert_eq!(host.service_count(), 0);
            assert!(Host::open_profile(dir, None, unexpected, catalog).is_err());
            let db = device.db();
            db.busy_timeout(Duration::ZERO).unwrap();
            let err = db.execute_batch("BEGIN IMMEDIATE").unwrap_err();
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            drop(db);

            let worker = thread::spawn(move || host.serve());
            let current = status(dir).unwrap();
            assert_eq!(current.services, 0);
            assert!(!current.unapplied);
            assert!(desktop::report(dir).unwrap().contains("0 services"));
            assert_eq!(desktop::apply(dir), Err(desktop::UNAPPLIED));
            stop(dir).unwrap();
            worker.join().unwrap().unwrap();
            assert!(!paths::has_socket(dir).unwrap());
            assert!(ClientProfile::load(dir, unexpected).is_err());
        }
    }

    #[test]
    fn failed_apply_reports_stopped_before_joining_the_session_runtime() {
        let root = root();
        let path = root.path().canonicalize().unwrap().join("web.yml");
        write_config(&path, SocketAddr::new(IP, 1234));
        let device = Device::new(root.path(), "host", &path);
        let peer = unconfigured(root.path(), "peer");
        let mut host = open(&device, Some(&path)).unwrap();
        confirm(&host, &peer, "peer");
        grant(&host, "peer");
        sessions(&mut host);
        host.pairing.state.fail_revoke_commit();
        let policy = std::sync::Arc::downgrade(&host.pairing.state);
        let resume = hold_runtime(&host);
        let worker = thread::spawn(move || host.serve());

        // Changing the target removes its grant in the apply transaction.
        write_config(&path, SocketAddr::new(IP, 1235));
        assert_eq!(desktop::apply(&device.dir), Err(STOPPED));
        assert_eq!(policy.upgrade().unwrap().lock().err(), Some(STOPPED));
        assert!(!worker.is_finished());
        resume.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), Err(STOPPED));
        write_config(&path, SocketAddr::new(IP, 1234));
        let recovered = open(&device, Some(&path)).unwrap();
        assert!(
            recovered
                .pairing
                .state
                .status()
                .unwrap()
                .contains("1 grants")
        );
    }

    #[tokio::test]
    async fn failed_first_commit_preserves_the_binding_and_catalog_for_retry() {
        timeout(LIMIT, async {
            let root = root();
            let device = unconfigured(root.path(), "device");
            let path = root.path().join("web.yml");
            let service = Target::bind(LOCAL).await.unwrap();
            write_config(&path, service.local_addr().unwrap());
            drop(open(&device, None).unwrap());
            // The insert succeeds. The deferred constraint fails only at COMMIT,
            // after the same transaction has also written the canonical binding.
            device
                .db()
                .execute_batch(
                    "CREATE TABLE missing (id INTEGER PRIMARY KEY);
                     CREATE TABLE fault (id INTEGER REFERENCES missing(id) DEFERRABLE INITIALLY DEFERRED);
                     CREATE TRIGGER fail_first AFTER INSERT ON services
                     BEGIN INSERT INTO fault VALUES (1); END;",
                )
                .unwrap();
            let mut host = open(&device, None).unwrap();
            let peer = unconfigured(root.path(), "peer");
            let mut remote = open(&peer, None).unwrap();
            confirm(&host, &peer, "peer");
            confirm(&remote, &device, "device");
            let here = sessions(&mut host);
            let there = sessions(&mut remote);
            remote.activate_first(&path).unwrap();
            let web = grant(&remote, "device");
            let listen = Target::bind(LOCAL).await.unwrap().local_addr().unwrap();
            host.start_forward(peer.key.public(), there, web, listen).await.unwrap();
            let mut app = TcpStream::connect(listen).await.unwrap();
            let mut server = service.accept().await.unwrap().0;
            exchange(&mut app, &mut server, 11).await;
            assert_eq!(host.activate_first(&path), Err(STOPPED));
            assert_eq!(host.enable_sessions(here), Err(STOPPED));
            closed(&mut app).await;
            drop(Target::bind(listen).await.unwrap());
            drop(UdpSocket::bind(here).unwrap());
            assert_eq!(host.service_count(), 0);
            assert!(host.config.is_none());
            drop(host);
            assert_eq!(open(&device, Some(&path)).err(), Some(WRONG_BINDING));
            let db = device.db();
            let count: i64 = db
                .query_row("SELECT count(*) FROM services", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 0);
            db.execute_batch("DROP TRIGGER fail_first").unwrap();
            drop(db);

            let mut host = open(&device, None).unwrap();
            let alias = root.path().join("alias");
            fs::write(&path, "invalid").unwrap();
            assert_eq!(host.activate_first(&path), Err(CONFIG));
            write_config(&path, service.local_addr().unwrap());
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            host.activate_first(&alias).unwrap();
            assert_eq!(host.service_count(), 1);
            assert_eq!(host.activate_first(&path), Err(WRONG_BINDING));
            drop(host);
            fs::remove_file(alias).unwrap();
            assert_eq!(open(&device, None).err(), Some(WRONG_BINDING));
            let other = root.path().join("other.yml");
            fs::copy(&path, &other).unwrap();
            assert_eq!(open(&device, Some(&other)).err(), Some(WRONG_BINDING));
            assert_eq!(open(&device, Some(&path)).unwrap().service_count(), 1);
        })
        .await
        .unwrap();
    }

    fn sessions(host: &mut Host) -> SocketAddr {
        let route = UdpSocket::bind(LOCAL).unwrap().local_addr().unwrap();
        host.enable_sessions(route).unwrap();
        assert!(host.enable_sessions(route).is_err());
        route
    }

    fn confirm(host: &Host, peer: &Device, label: &str) {
        host.pairing
            .state
            .lock()
            .unwrap()
            .save_peer(peer.key.public().as_bytes(), label)
            .unwrap();
    }

    fn grant(host: &Host, label: &str) -> Open {
        let policy = &host.pairing.state;
        let (token, _, _) = policy.preview(label, "web").unwrap();
        policy.allow(label, "web", token).unwrap()
    }

    async fn exchange(local: &mut TcpStream, remote: &mut TcpStream, marker: u8) {
        local.write_all(&[marker]).await.unwrap();
        assert_eq!(remote.read_u8().await.unwrap(), marker);
        remote.write_all(&[marker + 1]).await.unwrap();
        assert_eq!(local.read_u8().await.unwrap(), marker + 1);
    }

    #[tokio::test]
    async fn cancelled_preparation_and_stop_keep_address_ownership_consistent() {
        timeout(LIMIT, async {
            let root = root();
            let a = unconfigured(root.path(), "a");
            let b = unconfigured(root.path(), "b");
            let mut first = open(&a, None).unwrap();
            let mut second = open(&b, None).unwrap();
            confirm(&first, &b, "office");
            confirm(&second, &a, "home");
            sessions(&mut first);
            let route = sessions(&mut second);
            let target = Target::bind(LOCAL).await.unwrap();
            let path = root.path().join("web.yml");
            write_config(&path, target.local_addr().unwrap());
            second.activate_first(&path).unwrap();
            let web = grant(&second, "home");
            let listen = Target::bind(LOCAL).await.unwrap().local_addr().unwrap();
            let peer = b.key.public();
            let resume = hold_runtime(&first);
            tokio::select! {
                biased;
                _ = first.start_forward(peer, route, web, listen) => panic!("runtime was held"),
                _ = std::future::ready(()) => (),
            }
            assert_eq!(first.stop_forward(listen).await, Ok(false));
            drop(Target::bind(listen).await.unwrap());
            resume.send(()).unwrap();
            first.start_forward(peer, route, web, listen).await.unwrap();
            // An invalid route would fail if a duplicate ever reached connect.
            assert_eq!(
                first.start_forward(peer, LOCAL, web, listen).await,
                Err(desktop::CONFLICT)
            );
            let resume = hold_runtime(&first);
            tokio::select! {
                biased;
                _ = first.stop_forward(listen) => panic!("runtime was held"),
                _ = std::future::ready(()) => (),
            }
            assert_eq!(
                first.start_forward(peer, LOCAL, web, listen).await,
                Err(desktop::CONFLICT)
            );
            write_config(&path, listen);
            assert_eq!(first.activate_first(&path), Err(desktop::CONFLICT));
            resume.send(()).unwrap();
            assert_eq!(first.stop_forward(listen).await, Ok(true));
            drop(Target::bind(listen).await.unwrap());
            first.activate_first(&path).unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn serving_and_consuming_share_one_owner_and_preserve_unrelated_work() {
        timeout(Duration::from_secs(20), async {
            let root = root();
            let a = unconfigured(root.path(), "a");
            let b = unconfigured(root.path(), "b");
            let mut first = open(&a, None).unwrap();
            let mut second = open(&b, None).unwrap();
            confirm(&first, &b, "office");
            confirm(&second, &a, "home");
            let here = sessions(&mut first);
            let there = sessions(&mut second);
            let incoming = second.connect(a.key.public(), here).await.unwrap();
            assert!(list(&incoming, None).await.is_empty());

            let target = Target::bind(LOCAL).await.unwrap();
            let remote = root.path().join("remote.yml");
            write_config(&remote, target.local_addr().unwrap());
            second.activate_first(&remote).unwrap();
            let remote_web = grant(&second, "home");
            let listen = Target::bind(LOCAL).await.unwrap().local_addr().unwrap();
            first
                .start_forward(b.key.public(), there, remote_web, listen)
                .await
                .unwrap();
            let mut app = TcpStream::connect(listen).await.unwrap();
            let mut server = target.accept().await.unwrap().0;
            exchange(&mut app, &mut server, 1).await;

            let path = root.path().join("local.yml");
            write_config(&path, listen);
            assert_eq!(first.activate_first(&path), Err(desktop::CONFLICT));
            assert_eq!(first.service_count(), 0);
            assert!(list(&incoming, None).await.is_empty());
            exchange(&mut app, &mut server, 3).await;

            // No application has bound this target. The owner must still reject
            // a forward here before the OS could grant the requested address.
            let local = Target::bind(LOCAL).await.unwrap();
            let unused = Target::bind(LOCAL).await.unwrap().local_addr().unwrap();
            write_config(&path, unused);
            first.activate_first(&path).unwrap();
            assert_eq!(
                first
                    .start_forward(b.key.public(), there, remote_web, unused)
                    .await,
                Err(desktop::CONFLICT)
            );
            write_config(&path, local.local_addr().unwrap());
            first.apply_catalog(None).unwrap();
            let web = grant(&first, "office");
            assert_eq!(first.pairing.state.preview("office", "web").unwrap().2, 2);
            let mut active = Active::open(&incoming, web, &local).await;
            active.exchange(b"before", b"ok").await;

            let other = Target::bind(LOCAL).await.unwrap().local_addr().unwrap();
            first
                .start_forward(b.key.public(), there, remote_web, other)
                .await
                .unwrap();
            let mut extra = TcpStream::connect(other).await.unwrap();
            let mut extra_server = target.accept().await.unwrap().0;
            exchange(&mut extra, &mut extra_server, 5).await;
            write_config(&path, other);
            assert_eq!(first.apply_catalog(None), Err(desktop::CONFLICT));
            assert!(first.unapplied());
            active.exchange(b"during", b"ok").await;
            write_config(&path, local.local_addr().unwrap());

            assert_eq!(first.stop_forward(other).await, Ok(true));
            assert_eq!(first.stop_forward(other).await, Ok(false));
            closed(&mut extra).await;
            closed(&mut extra_server).await;
            drop(Target::bind(other).await.unwrap());
            exchange(&mut app, &mut server, 7).await;
            active.exchange(b"after", b"ok").await;
            assert_eq!(first.pairing.state.preview("office", "web").unwrap().2, 2);
            assert!(list(&incoming, None).await == [(web, "web".to_owned())]);

            let worker = thread::spawn(move || first.serve());
            assert_eq!(status(&a.dir).unwrap().services, 1);
            let invitation = Invitation::parse(&invite(&a.dir, IP).unwrap(), IP).unwrap();
            assert_ne!(invitation.address, here);
            cancel(&a.dir).unwrap();
            write_config(&path, listen);
            assert_eq!(desktop::apply(&a.dir), Err(desktop::UNAPPLIED));
            write_config(&path, local.local_addr().unwrap());
            exchange(&mut app, &mut server, 9).await;
            active.exchange(b"admin", b"ok").await;
            stop(&a.dir).unwrap();
            worker.join().unwrap().unwrap();
            closed(&mut app).await;
            drop(Target::bind(listen).await.unwrap());
            let mut restarted = open(&a, Some(&path)).unwrap();
            restarted.enable_sessions(here).unwrap();
            let fresh = second.connect(a.key.public(), here).await.unwrap();
            assert!(list(&fresh, None).await == [(web, "web".to_owned())]);
            assert_eq!(
                restarted.pairing.state.preview("office", "web").unwrap().2,
                2
            );
            Active::open(&fresh, web, &local)
                .await
                .exchange(b"restart", b"ok")
                .await;
        })
        .await
        .unwrap();
    }
}

// The local port stays open while the host is away. The application's old
// connection closes, and its next attempt works without a new command.
#[tokio::test]
async fn a_forward_survives_a_host_restart_and_ends_on_revoke() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut d = Desktop::new().await;
        let first = d.connect().await;
        let code = d.grant(&first, "code").await;
        first.close(0u32.into(), b"");
        let key = d.lab.client.key.clone();
        let (host, route) = (d.lab.host.key.public(), d.route);
        let dial = move || {
            let key = key.clone();
            async move {
                let endpoint = Endpoint::bind(key, host, Route::Direct(LOCAL))
                    .await
                    .map_err(|_| "bind")?;
                let connection = endpoint
                    .connect(TransportAddr::Ip(route))
                    .await
                    .map_err(|_| "offline")?;
                Ok(crate::client::Session {
                    endpoint,
                    connection,
                    host,
                })
            }
        };
        let session = dial().await.unwrap();
        let forward = crate::client::Forward::prepare(session.connection.clone(), host, code)
            .await
            .unwrap();
        let listener = crate::forward::Listener::bind(LOCAL).unwrap();
        let port = listener.local_addr().unwrap();
        let running = tokio::spawn(crate::client::keep(
            session,
            forward,
            listener,
            dial,
            std::future::pending::<()>(),
        ));

        let mut old = TcpStream::connect(port).await.unwrap();
        old.write_all(b"one").await.unwrap();
        let (mut target, _) = d.code.accept().await.unwrap();
        let mut bytes = [0; 3];
        target.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"one");

        d.restart();
        let back = std::time::Instant::now();
        // The application sees its connection end. It never sees stale bytes.
        assert!(matches!(old.read(&mut bytes).await, Ok(0) | Err(_)));
        let mut attempts = 0;
        let (mut new, mut target) = loop {
            attempts += 1;
            let mut new = TcpStream::connect(port).await.unwrap();
            if new.write_all(b"two").await.is_ok()
                && let Ok(Ok((mut target, _))) =
                    tokio::time::timeout(Duration::from_millis(500), d.code.accept()).await
            {
                target.read_exact(&mut bytes).await.unwrap();
                break (new, target);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        assert_eq!(
            &bytes, b"two",
            "a new connection carries only its own bytes"
        );
        eprintln!(
            "recovered {:?} after the host returned, {attempts} attempts",
            back.elapsed()
        );
        target.write_all(b"ok!").await.unwrap();
        new.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ok!");

        assert_eq!(desktop::revoke(d.dir(), "phone", "code"), Ok(true));
        assert!(matches!(new.read(&mut bytes).await, Ok(0) | Err(_)));
        let _ = TcpStream::connect(port).await;
        assert_eq!(running.await.unwrap(), Err("access denied"));
        assert!(
            TcpStream::connect(port).await.is_err(),
            "the port closes with the grant"
        );
    })
    .await
    .unwrap();
}
