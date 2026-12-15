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
        desktop::grant(
            self.dir(),
            "phone",
            name,
            token,
            *self.lab.client.key.public().as_bytes(),
        )
        .unwrap();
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
        assert!(
            desktop::grant(
                d.dir(),
                "phone",
                "code",
                stale,
                *d.lab.client.key.public().as_bytes()
            )
            .is_err()
        );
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

#[tokio::test]
async fn pending_retry_and_old_grant_prompt_cannot_undo_unpair_or_revoke() {
    timeout(LIMIT, async {
        let mut d = Desktop::new().await;
        let connection = d.connect().await;
        let code = d.grant(&connection, "code").await;
        let token = desktop::preview(d.dir(), "phone", "code").unwrap().0;
        desktop::revoke(d.dir(), "phone", "code").unwrap();
        assert!(
            desktop::grant(
                d.dir(),
                "phone",
                "code",
                token,
                *d.lab.client.key.public().as_bytes()
            )
            .is_err()
        );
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
