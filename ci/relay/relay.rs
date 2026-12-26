#[cfg(feature = "relay-sessions")]
mod sessions;
#[path = "../../crates/portchime/tests/transport/support.rs"]
mod support;

use iroh::endpoint::presets;
use iroh::{Endpoint as Bare, EndpointAddr, RelayMode, SecretKey, TransportAddr};
use iroh_relay::server::{self, CertConfig, RelayUrls, Server, TlsConfig};
use iroh_relay::{RelayConfig, tls::CaTlsConfig};
use portchime::transport::{Endpoint, Error, Route, relay_tests};
use rustls::NamedGroup;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::CertificateDer;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use support::*;
use tokio::time::{Instant, sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(20);

struct Relay {
    server: Server,
    address: SocketAddr,
    root: CertificateDer<'static>,
}

impl Relay {
    async fn start(groups: Vec<&'static dyn SupportedKxGroup>) -> Self {
        let (root, config) = Self::certificate(groups);
        Self::serve(
            TcpListener::bind(local()).unwrap(),
            root,
            config,
            server::AllowAll,
        )
        .await
    }

    fn certificate(
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> (CertificateDer<'static>, rustls::ServerConfig) {
        let (mut roots, keys) = server::testing::self_signed_tls_certs_and_config();
        let config = rustls::ServerConfig::builder_with_provider(provider(groups))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(keys.cert_resolver);
        (roots.remove(0), config)
    }

    async fn serve(
        listener: TcpListener,
        root: CertificateDer<'static>,
        config: rustls::ServerConfig,
        access: impl server::AccessControl,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        let mut relay = server::RelayConfig::new(local());
        let url = format!("https://{address}/").parse().unwrap();
        relay.access = Arc::new(access);
        relay.relay_urls = Some(RelayUrls::new([url]).unwrap());
        relay.tls = Some(
            TlsConfig::from_https_listener(
                listener,
                CertConfig::Manual {
                    server_config: config,
                },
            )
            .unwrap(),
        );
        let mut config = server::ServerConfig::default();
        config.relay = Some(relay);
        let server = Server::spawn(config).await.unwrap();
        Self {
            server,
            address,
            root,
        }
    }

    fn fixture(&self) -> relay_tests::Relay {
        relay_tests::Relay::new(self.address, self.root.clone()).unwrap()
    }

    fn route(&self) -> Route {
        Route::Relay {
            address: self.address,
            root: self.root.clone(),
        }
    }

    fn roots(&self) -> CaTlsConfig {
        CaTlsConfig::custom_roots([self.root.clone()])
    }

    // The negotiated group inside peer QUIC cannot establish which group
    // the HTTPS listener accepted on the outer connection.
    async fn tls_group(&self) -> NamedGroup {
        let config = self
            .roots()
            .client_config(provider(vec![HYBRID, CLASSICAL]))
            .unwrap();
        let socket = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(self.address.ip().into(), socket)
            .await
            .unwrap();
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name()
    }

    async fn control_peer(&self, groups: Vec<&'static dyn SupportedKxGroup>) -> Bare {
        let relay = RelayConfig::new(self.server.https_url().unwrap(), None);
        let mut report = iroh::NetReportConfig::minimal();
        report.https_probes = true;
        let endpoint = Bare::builder(presets::Empty)
            .net_report_config(report)
            .clear_ip_transports()
            .relay_mode(RelayMode::Custom(relay.into()))
            .crypto_provider(provider(groups))
            .ca_tls_config(self.roots())
            .alpns(vec![SESSION.to_vec()])
            .bind()
            .await
            .unwrap();
        endpoint.online().await;
        endpoint
    }
}

#[tokio::test]
async fn forced_relay_echo_and_certificate_rejection() {
    timeout(DEADLINE, async {
        let relay = Relay::start(vec![HYBRID]).await;
        assert_eq!(relay.tls_group().await, NamedGroup::X25519MLKEM768);
        first_echo(relay.route()).await;
        let (mut roots, _) = server::testing::self_signed_tls_certs_and_config();
        let wrong_root = Route::Relay {
            address: relay.address,
            root: roots.remove(0),
        };
        let result = Endpoint::bind(
            SecretKey::generate(),
            SecretKey::generate().public(),
            wrong_root,
        )
        .await;
        assert!(matches!(result, Err(Error::RelayCertificate)));
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn classical_relay_rejected_with_working_control_on_same_listener() {
    timeout(DEADLINE, async {
        let relay = Relay::start(vec![CLASSICAL]).await;
        assert_eq!(relay.tls_group().await, NamedGroup::X25519);
        let client = relay.control_peer(vec![HYBRID, CLASSICAL]).await;
        let host = relay.control_peer(vec![HYBRID, CLASSICAL]).await;
        let target = EndpointAddr::new(host.id()).with_relay_url(relay.server.https_url().unwrap());
        let (outgoing, incoming) = tokio::join!(client.connect(target, SESSION), async {
            host.accept().await.unwrap().await
        });
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        echo(&outgoing, &incoming).await;
        check_peer(&outgoing, host.id(), true);
        check_peer(&incoming, client.id(), true);
        client.close().await;

        // A rejected outer handshake must never reach peer QUIC.
        let denied = tokio::select! {
            _ = host.accept() => panic!("an incompatible relay delivered a peer connection"),
            result = Endpoint::bind(SecretKey::generate(), host.id(), relay.route()) => result,
        };
        assert!(matches!(denied, Err(Error::RelayTlsRejected)));
        host.close().await;
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_reachability_does_not_grant_peer_access() {
    timeout(DEADLINE, async {
        // Both types of client must reach the listener for a denial to
        // establish anything about the inner QUIC handshake.
        let relay = Relay::start(vec![HYBRID, CLASSICAL]).await;
        for (group, expected) in [
            (CLASSICAL, Err(Error::Handshake)),
            (HYBRID, Err(Error::WrongPeer)),
            (HYBRID, Ok(())),
        ] {
            let client = relay.control_peer(vec![group]).await;
            let key = SecretKey::generate();
            let id = key.public();
            let pin = if expected == Err(Error::WrongPeer) {
                SecretKey::generate().public()
            } else {
                client.id()
            };
            let host = Endpoint::bind(key, pin, relay.route()).await.unwrap();
            check_client(&client, &host, id, SESSION, expected).await;
            tokio::join!(client.close(), host.close());
        }
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback interface with TCP port 80 available"]
async fn relay_failure_does_not_probe_cleartext_http() {
    let http = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 80))
        .await
        .expect("loopback port 80 unavailable");
    // A TLS failure keeps relay selection pending past Iroh's portal probe delay.
    let relay = Relay::start(vec![CLASSICAL]).await;
    tokio::select! {
        biased;
        _ = http.accept() => panic!("unexpected cleartext relay probe"),
        result = Endpoint::bind(SecretKey::generate(), SecretKey::generate().public(), relay.route()) => {
            assert!(matches!(result, Err(Error::RelayTlsRejected)));
        }
        _ = tokio::time::sleep(DEADLINE) => panic!("relay diagnosis timed out"),
    }
    relay.server.shutdown().await.unwrap();
}

/// An address for a host or a listener that starts later, or that comes back on
/// the same port. macOS picks UDP ports at random, so a port that it chose and that
/// is free again can go to another test in the meantime. This stays below the ports
/// that macOS (from 49152) and Linux (from 32768) assign. Tests in other processes
/// start somewhere else.
fn fixed_address() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let next = std::process::id() * 16 + NEXT.fetch_add(1, Ordering::Relaxed);
        let address = SocketAddr::new(local().ip(), 20_000 + (next % 10_000) as u16);
        if UdpSocket::bind(address).is_ok() && TcpListener::bind(address).is_ok() {
            return address;
        }
    }
}

async fn wait_for_relay(host: &relay_tests::Host, connected: bool) {
    while host.connected() != connected {
        sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn anywhere_host_accepts_direct_while_offline_and_recovers_twice() {
    // Iroh waits 20 to 26 seconds between network reports when it has
    // never seen a working relay. A later outage uses its reconnect loop.
    timeout(Duration::from_secs(60), async {
        let (root, config) = Relay::certificate(vec![HYBRID]);
        let offline = tokio::net::TcpListener::bind(local()).await.unwrap();
        let address = offline.local_addr().unwrap();
        let fixture = relay_tests::Relay::new(address, root.clone()).unwrap();
        let host_key = SecretKey::generate();
        let client_key = SecretKey::generate();
        let (host_id, client_id) = (host_key.public(), client_key.public());
        let udp = fixed_address();
        let mut host = timeout(
            Duration::from_secs(2),
            fixture.host(host_key, client_id, udp),
        )
        .await
        .expect("host waited for the relay")
        .unwrap();
        assert!(!host.connected());
        // Refuse the initial HTTPS probe, even if the relay is fast to start later.
        drop(offline.accept().await.unwrap());
        let direct = Endpoint::bind(client_key.clone(), host_id, Route::Direct(local()))
            .await
            .unwrap();
        let (outgoing, incoming) =
            tokio::join!(direct.connect(TransportAddr::Ip(udp)), host.accept());
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        check_peer(&incoming, client_id, false);
        echo(&outgoing, &incoming).await;
        assert!(!host.connected());
        tokio::join!(direct.close(), async { incoming.closed().await });

        // Leave the relay down past Iroh's initial network report, so the
        // retry has to discover a relay that has never been available.
        sleep(Duration::from_secs(5)).await;
        assert!(!host.connected());
        let start = Instant::now();
        let relay = Relay::serve(
            offline.into_std().unwrap(),
            root.clone(),
            config.clone(),
            server::AllowAll,
        )
        .await;
        wait_for_relay(&host, true).await;
        let client = fixture.client(client_key, host_id, None).await.unwrap();
        let (outgoing, incoming) = tokio::join!(client.connect(client.address()), host.accept());
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        check_peer(&outgoing, host_id, true);
        check_peer(&incoming, client_id, true);
        echo(&outgoing, &incoming).await;
        eprintln!("first relay start to echo: {:?}", start.elapsed());

        relay.server.shutdown().await.unwrap();
        wait_for_relay(&host, false).await;
        let start = Instant::now();
        let relay = Relay::serve(
            TcpListener::bind(address).unwrap(),
            root,
            config,
            server::AllowAll,
        )
        .await;
        wait_for_relay(&host, true).await;
        // Keep both endpoints and the original peer connection alive.
        echo(&outgoing, &incoming).await;
        check_peer(&incoming, client_id, true);
        eprintln!("relay restart to echo: {:?}", start.elapsed());
        tokio::join!(client.close(), host.close());
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anywhere_moves_from_relay_to_direct() {
    timeout(DEADLINE, async {
        let relay = Relay::start(vec![HYBRID]).await;
        assert_eq!(relay.tls_group().await, NamedGroup::X25519MLKEM768);
        let fixture = relay.fixture();
        let (a, b) = (SecretKey::generate(), SecretKey::generate());
        let (client_id, host_id) = (a.public(), b.public());
        let mut host = fixture.host(b, client_id, fixed_address()).await.unwrap();
        wait_for_relay(&host, true).await;
        let client = fixture.client(a, host_id, Some(local())).await.unwrap();
        // The client gets just the relay URL. Both peers have to learn the
        // direct addresses over this connection.
        let start = Instant::now();
        let (outgoing, incoming) = tokio::join!(client.connect(client.address()), host.accept());
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        assert!(
            outgoing
                .paths()
                .iter()
                .any(|path| path.is_relay() && path.stats().udp_tx.bytes > 0)
        );
        for conn in [&outgoing, &incoming] {
            conn.paths_stream()
                .wait_any(|p| p.is_selected() && p.is_ip())
                .await
                .unwrap();
        }
        eprintln!("relay dial to selected direct path: {:?}", start.elapsed());
        check_peer(&outgoing, host_id, false);
        check_peer(&incoming, client_id, false);
        relay.server.shutdown().await.unwrap();
        wait_for_relay(&host, false).await;
        echo(&outgoing, &incoming).await;
        tokio::join!(client.close(), host.close());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anywhere_finds_a_relay_that_returns_during_the_same_dial() {
    timeout(DEADLINE, async {
        let (root, config) = Relay::certificate(vec![HYBRID]);
        let listener = TcpListener::bind(local()).unwrap();
        let fixture =
            relay_tests::Relay::new(listener.local_addr().unwrap(), root.clone()).unwrap();
        let dial = fixture.client(SecretKey::generate(), SecretKey::generate().public(), None);
        // Retain the original bind past iroh's first three-second probe
        // window. It must stay pending until the relay can serve HTTPS.
        tokio::pin!(dial);
        assert!(timeout(Duration::from_secs(4), &mut dial).await.is_err());
        let relay = Relay::serve(listener, root, config, server::AllowAll).await;
        dial.await
            .expect("relay returned before the dial deadline")
            .close()
            .await;
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn anywhere_waits_for_slow_registration() {
    #[derive(Debug)]
    struct Slow;
    impl server::AccessControl for Slow {
        async fn on_connect(&self, _: &server::ClientRequest) -> server::Access {
            sleep(Duration::from_secs(5)).await;
            server::Access::Allow
        }
    }

    timeout(DEADLINE, async {
        let (root, config) = Relay::certificate(vec![HYBRID]);
        let relay = Relay::serve(TcpListener::bind(local()).unwrap(), root, config, Slow).await;
        let start = Instant::now();
        let client = relay
            .fixture()
            .client(SecretKey::generate(), SecretKey::generate().public(), None)
            .await
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(5));
        client.close().await;
        relay.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn test_roots_are_limited_to_loopback() {
    let root = Relay::certificate(vec![HYBRID]).0;
    for addr in [
        "192.0.2.1:443",
        "[2001:db8::1]:443",
        "0.0.0.0:443",
        "127.0.0.1:0",
    ] {
        assert!(matches!(
            relay_tests::Relay::new(addr.parse().unwrap(), root.clone()),
            Err(Error::InvalidRoute)
        ));
    }
}

#[tokio::test]
async fn anywhere_rejects_classical_tls_and_untrusted_certificates() {
    timeout(Duration::from_secs(14), async {
        let classical = Relay::start(vec![CLASSICAL]).await;
        let hybrid = Relay::start(vec![HYBRID]).await;
        assert_eq!(classical.tls_group().await, NamedGroup::X25519);
        assert_eq!(hybrid.tls_group().await, NamedGroup::X25519MLKEM768);
        let peer = SecretKey::generate().public();
        let fixture = classical.fixture();
        let wrong = relay_tests::Relay::new(hybrid.address, classical.root.clone()).unwrap();
        let default = Route::Anywhere {
            bind: None,
            relay: hybrid.server.https_url().unwrap(),
        };
        let (classical_result, untrusted_result, default_result) = tokio::join!(
            fixture.client(SecretKey::generate(), peer, Some(local())),
            wrong.client(SecretKey::generate(), peer, None),
            Endpoint::bind(SecretKey::generate(), peer, default),
        );
        for result in [classical_result, untrusted_result, default_result] {
            assert!(matches!(result, Err(Error::RelayUnavailable)));
        }
        classical.server.shutdown().await.unwrap();
        hybrid.server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
