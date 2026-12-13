use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{
    ConnectError, ConnectingError, Connection, ConnectionError, TransportErrorCode,
};
use iroh::{Endpoint as Bare, EndpointAddr, EndpointId, SecretKey};
use portchime::transport::{Endpoint, Error, Route, negotiated_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::{AlertDescription, NamedGroup};

pub const SESSION: &[u8] = b"portchime/session/1";
pub const HYBRID: &dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;
pub const CLASSICAL: &dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519;

pub fn local() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

pub fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    })
}

pub fn check_peer(connection: &Connection, key: EndpointId, relay: bool) {
    assert!(connection.remote_id() == key);
    assert!(connection.alpn() == SESSION);
    assert_eq!(
        negotiated_group(connection),
        Some(NamedGroup::X25519MLKEM768)
    );
    let paths = connection.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .expect("no active path");
    assert_eq!(selected.is_relay(), relay);
    assert_eq!(selected.is_ip(), !relay);
}

pub async fn echo(client: &Connection, host: &Connection) {
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let (mut reply, mut request) = host.accept_bi().await.unwrap();
    assert!(!request.is_0rtt());
    let bytes = request.read_to_end(5).await.unwrap();
    reply.write_all(&bytes).await.unwrap();
    reply.finish().unwrap();
    assert!(recv.read_to_end(5).await.unwrap() == b"hello");
}

pub async fn first_echo(route: Route) -> Duration {
    let relay = matches!(route, Route::Relay { .. });
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let client_id = a.public();
    let host_id = b.public();

    let start = Instant::now();
    let client = Endpoint::bind(a, host_id, route.clone()).await.unwrap();
    let host = Endpoint::bind(b, client_id, route).await.unwrap();
    let (outgoing, incoming) = tokio::join!(client.connect(host.address()), host.accept());
    let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
    echo(&outgoing, &incoming).await;
    let elapsed = start.elapsed();

    check_peer(&outgoing, host_id, relay);
    check_peer(&incoming, client_id, relay);
    assert!(outgoing.max_datagram_size().is_none());
    assert!(incoming.max_datagram_size().is_none());
    outgoing.close(0u32.into(), b"");
    tokio::join!(client.close(), host.close());
    elapsed
}

pub async fn check_client(
    client: &Bare,
    host: &Endpoint,
    id: EndpointId,
    protocol: &[u8],
    expected: Result<(), Error>,
) {
    let addr = EndpointAddr::from_parts(id, [host.address()]);
    let (outgoing, incoming) = tokio::join!(client.connect(addr, protocol), host.accept());
    assert_eq!(incoming.as_ref().err().copied(), expected.err());
    match expected {
        Err(Error::Handshake) => {
            let Err(ConnectError::Connecting {
                source:
                    ConnectingError::ConnectionError {
                        source: ConnectionError::ConnectionClosed(close),
                        ..
                    },
                ..
            }) = outgoing
            else {
                panic!("expected a TLS alert from the host")
            };
            let alert = if protocol == SESSION {
                AlertDescription::HandshakeFailure
            } else {
                AlertDescription::NoApplicationProtocol
            };
            assert_eq!(close.error_code, TransportErrorCode::crypto(alert.into()));
        }
        Err(Error::WrongPeer) => {
            let connection = outgoing.unwrap();
            assert!(matches!(
                connection.open_bi().await,
                Err(ConnectionError::ApplicationClosed(_))
            ));
            assert_eq!(connection.stats().frame_rx.max_streams_bidi, 0);
            assert_eq!(connection.stats().frame_tx.stream, 0);
        }
        Ok(()) => {
            let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
            echo(&outgoing, &incoming).await;
            check_peer(&outgoing, id, host.address().is_relay());
            check_peer(&incoming, client.id(), host.address().is_relay());
        }
        _ => unreachable!(),
    }
}
