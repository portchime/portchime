//! Service sessions that have no path except the relay.

use super::*;
use portchime::client::{DENIED, Event};
use portchime::transport::relay_tests::desktop::{self, Host};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as Target, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let name = format!("portchime-relay-{}", SecretKey::generate().public());
        let path = std::env::temp_dir().canonicalize().unwrap().join(name);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Everything about the host that survives its restart.
struct Lab {
    directory: Directory,
    key: SecretKey,
    client: SecretKey,
    udp: SocketAddr,
    code: Target,
    web: Target,
}

impl Lab {
    async fn new() -> Self {
        Self {
            directory: Directory::new(),
            key: SecretKey::generate(),
            client: SecretKey::generate(),
            udp: udp_address(),
            code: Target::bind(local()).await.unwrap(),
            web: Target::bind(local()).await.unwrap(),
        }
    }

    async fn host(&self, relay: &relay_tests::Relay) -> Host {
        let (code, web) = (self.code.local_addr(), self.web.local_addr());
        let services = format!(
            "services:\n  code: {}\n  web: {}\n",
            code.unwrap(),
            web.unwrap()
        );
        let directory: &Path = &self.directory.0;
        let client = self.client.public();
        Host::start(
            relay,
            directory,
            self.key.clone(),
            client,
            self.udp,
            &services,
        )
        .await
    }

    fn open(&self, relay: relay_tests::Relay) -> Forwards {
        let port = || TcpListener::bind(local()).unwrap().local_addr().unwrap();
        let services = [("code".to_owned(), port()), ("web".to_owned(), port())];
        let ports = [services[0].1, services[1].1];
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = events.clone();
        let (stop, stopped) = oneshot::channel();
        let (key, host) = (self.client.clone(), self.key.public());
        let task = tokio::spawn(async move {
            let report = move |event| log.lock().unwrap().push(event);
            desktop::open(&relay, key, host, &services, stopped, report).await
        });
        Forwards {
            ports,
            events,
            _stop: stop,
            task,
        }
    }
}

struct Forwards {
    ports: [SocketAddr; 2],
    events: Arc<Mutex<Vec<Event>>>,
    _stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), &'static str>>,
}

impl Forwards {
    fn count(&self, matches: impl Fn(&Event) -> bool) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches(e))
            .count()
    }

    fn sessions(&self) -> usize {
        assert_eq!(self.count(|e| *e == Event::Connected { relayed: false }), 0);
        self.count(|e| *e == Event::Connected { relayed: true })
    }
}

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
                    server.write_all(b"reply").await.unwrap();
                    let mut reply = [0; 5];
                    app.read_exact(&mut reply).await.ok()?;
                    assert_eq!(&reply, b"reply");
                    return Some((app, server));
                }
            }
        };
        if let Ok(Some(pair)) = timeout(Duration::from_secs(1), through).await {
            return pair;
        }
        sleep(Duration::from_millis(100)).await;
    }
    unreachable!()
}

/// Whether an open connection still carries a request and its reply.
async fn exchange(app: &mut TcpStream, server: &mut TcpStream, request: &[u8; 5]) -> bool {
    let mut bytes = [0; 5];
    app.write_all(request).await.is_ok()
        && server.read_exact(&mut bytes).await.is_ok()
        && bytes == *request
        && server.write_all(b"reply").await.is_ok()
        && app.read_exact(&mut bytes).await.is_ok()
        && &bytes == b"reply"
}

async fn expect_closed(app: &mut TcpStream) {
    assert!(matches!(app.read(&mut [0]).await, Ok(0) | Err(_)));
}

#[tokio::test]
async fn revoking_one_of_two_relayed_services_leaves_the_other_through_a_reconnect() {
    timeout(Duration::from_secs(90), async {
        let (root, config) = Relay::certificate(vec![HYBRID]);
        let serve = async |listener| {
            Relay::serve(listener, root.clone(), config.clone(), server::AllowAll).await
        };
        let relay = serve(TcpListener::bind(local()).unwrap()).await;
        let (address, fixture) = (relay.address, relay.fixture());
        let lab = Lab::new().await;
        let host = lab.host(&fixture).await;
        let forwards = lab.open(relay.fixture());
        let [code, web] = forwards.ports;
        let (mut first, _target) = reach(code, &lab.code).await;
        let (mut second, mut server) = reach(web, &lab.web).await;
        assert!(host.status().contains("web (0 opening, 1 active)"));

        // The other service keeps the connection it already has.
        host.revoke("code").await;
        expect_closed(&mut first).await;
        while TcpStream::connect(code).await.is_ok() {
            sleep(Duration::from_millis(10)).await;
        }
        let revoked = |event: &Event| matches!(event, Event::Revoked(_));
        assert_eq!(forwards.count(revoked), 1);
        assert!(exchange(&mut second, &mut server, b"after").await);
        assert_eq!(forwards.sessions(), 1);

        host.stop().await;
        expect_closed(&mut second).await;
        let host = lab.host(&fixture).await;
        let back = Instant::now();
        let (mut second, mut server) = reach(web, &lab.web).await;
        eprintln!("host restart: recovered in {:?}", back.elapsed());
        assert!(TcpStream::connect(code).await.is_err());
        assert_eq!(forwards.sessions(), 2);

        // Iroh can restore the relay connection under a session that has not
        // timed out, so the application may never notice a short restart.
        relay.server.shutdown().await.unwrap();
        sleep(Duration::from_secs(2)).await;
        let relay = serve(TcpListener::bind(address).unwrap()).await;
        let back = Instant::now();
        let survived = exchange(&mut second, &mut server, b"again").await;
        reach(web, &lab.web).await;
        eprintln!(
            "relay restart: recovered in {:?}, connection survived: {survived}",
            back.elapsed()
        );

        host.revoke("web").await;
        while !forwards.task.is_finished() {
            let _ = TcpStream::connect(web).await;
            sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(forwards.task.await.unwrap(), Err(DENIED));
        let unexpected = timeout(Duration::from_millis(100), lab.code.accept()).await;
        assert!(unexpected.is_err(), "a revoked service was reached");
        host.stop().await;
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_crashed_host_is_replaced_within_the_recovery_target() {
    timeout(Duration::from_secs(60), async {
        let relay = Relay::start(vec![HYBRID]).await;
        let fixture = relay.fixture();
        let lab = Lab::new().await;
        let host = lab.host(&fixture).await;
        let forwards = lab.open(relay.fixture());
        let web = forwards.ports[1];
        reach(web, &lab.web).await;
        host.crash().await;
        let back = Instant::now();
        let host = lab.host(&fixture).await;
        // Applications can wait longer for a reply than `reach` does.
        let _request = TcpStream::connect(web).await.unwrap();
        reach(web, &lab.web).await;
        let recovered = back.elapsed();
        eprintln!("host crash: recovered in {recovered:?}");
        assert!(recovered < Duration::from_secs(25), "{recovered:?}");
        assert_eq!(forwards.sessions(), 2);
        host.stop().await;
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "takes about three minutes"]
async fn measure_recovery_after_a_relay_outage() {
    let (root, config) = Relay::certificate(vec![HYBRID]);
    let serve = async |listener| {
        Relay::serve(listener, root.clone(), config.clone(), server::AllowAll).await
    };
    let mut relay = serve(TcpListener::bind(local()).unwrap()).await;
    let address = relay.address;
    let lab = Lab::new().await;
    let _host = lab.host(&relay.fixture()).await;
    let forwards = lab.open(relay.fixture());
    let web = forwards.ports[1];
    for outage in [1, 10, 25, 35, 60] {
        reach(web, &lab.web).await;
        let before = forwards.sessions();
        relay.server.shutdown().await.unwrap();
        sleep(Duration::from_secs(outage)).await;
        relay = serve(TcpListener::bind(address).unwrap()).await;
        let back = Instant::now();
        reach(web, &lab.web).await;
        eprintln!(
            "relay away for {outage} s: recovered in {:?}, new session: {}",
            back.elapsed(),
            forwards.sessions() > before
        );
    }
}
