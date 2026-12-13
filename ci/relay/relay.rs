#[path = "../../crates/portchime/tests/transport/support.rs"]
mod support;

use iroh::endpoint::presets;
use iroh::{Endpoint as Bare, EndpointAddr, RelayMode, SecretKey};
use iroh_relay::server::{self, CertConfig, RelayUrls, Server, TlsConfig};
use iroh_relay::{RelayConfig, tls::CaTlsConfig};
use portchime::transport::{Endpoint, Error, Route};
use rustls::NamedGroup;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::CertificateDer;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;
use support::*;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(20);

struct Relay {
    server: Server,
    address: SocketAddr,
    root: CertificateDer<'static>,
}

impl Relay {
    async fn start(groups: Vec<&'static dyn SupportedKxGroup>) -> Self {
        let (mut roots, keys) = server::testing::self_signed_tls_certs_and_config();
        let config = rustls::ServerConfig::builder_with_provider(provider(groups))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(keys.cert_resolver);
        let listener = TcpListener::bind(local()).unwrap();
        let address = listener.local_addr().unwrap();
        let mut relay = server::RelayConfig::new(local());
        let url = format!("https://{address}/").parse().unwrap();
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
            root: roots.remove(0),
        }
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
