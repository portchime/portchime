#[path = "transport/support.rs"]
mod support;

use iroh::endpoint::{
    ConnectingError, ConnectionError, QuicTransportConfig, TransportErrorCode, ZeroRttStatus,
    presets,
};
use iroh::{Endpoint as Bare, EndpointAddr, SecretKey, TransportAddr};
use portchime::transport::{Endpoint, Error, Route};
use rustls::crypto::SupportedKxGroup;
use rustls::{AlertDescription, NamedGroup};
use std::time::{Duration, Instant};
use support::*;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(12);

async fn bare(key: SecretKey, group: &'static dyn SupportedKxGroup, credit: u32) -> Bare {
    Bare::builder(presets::Empty)
        .secret_key(key)
        .clear_ip_transports()
        .bind_addr(local())
        .unwrap()
        .crypto_provider(provider(vec![group]))
        .alpns(vec![SESSION.to_vec()])
        .transport_config(
            QuicTransportConfig::builder()
                .max_concurrent_bidi_streams(credit.into())
                .max_concurrent_uni_streams(0u32.into())
                .datagram_receive_buffer_size(None)
                .build(),
        )
        .bind()
        .await
        .unwrap()
}

fn direct(endpoint: &Bare) -> TransportAddr {
    TransportAddr::Ip(endpoint.bound_sockets()[0])
}

async fn bare_first_echo() -> Duration {
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let client_id = a.public();
    let host_id = b.public();

    let start = Instant::now();
    let client = bare(a, HYBRID, 0).await;
    let host = bare(b, HYBRID, 32).await;
    let target = EndpointAddr::from_parts(host_id, [direct(&host)]);
    let (outgoing, incoming) = tokio::join!(client.connect(target, SESSION), async {
        host.accept().await.unwrap().await
    });
    let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
    echo(&outgoing, &incoming).await;
    let elapsed = start.elapsed();

    check_peer(&outgoing, host_id, false);
    check_peer(&incoming, client_id, false);
    outgoing.close(0u32.into(), b"");
    tokio::join!(client.close(), host.close());
    elapsed
}

#[tokio::test]
async fn direct_echo() {
    timeout(DEADLINE, first_echo(Route::Direct(local())))
        .await
        .unwrap();
}

#[tokio::test]
async fn only_clients_can_open_up_to_32_bidirectional_streams() {
    timeout(DEADLINE, async {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let client_id = a.public();
        let client = Endpoint::bind(a, b.public(), Route::Direct(local()))
            .await
            .unwrap();
        let host = Endpoint::bind(b, client_id, Route::Direct(local()))
            .await
            .unwrap();
        let (outgoing, incoming) = tokio::join!(client.connect(host.address()), host.accept());
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());

        // Keep every stream alive so that closing one cannot replenish the credit.
        let mut streams = Vec::new();
        for _ in 0..32 {
            streams.push(outgoing.open_bi().await.unwrap());
        }
        tokio::select! {
            _ = outgoing.open_bi() => panic!("client exceeded the stream limit"),
            _ = incoming.open_bi() => panic!("host received bidirectional credit"),
            _ = outgoing.open_uni() => panic!("client received unidirectional credit"),
            _ = incoming.open_uni() => panic!("host received unidirectional credit"),
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
        tokio::join!(client.close(), host.close());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn classical_client_wrong_protocol_and_untrusted_client() {
    timeout(DEADLINE, async {
        for (group, protocol, expected) in [
            (CLASSICAL, SESSION, Err(Error::Handshake)),
            (HYBRID, b"portchime/session/2", Err(Error::Handshake)),
            (HYBRID, SESSION, Err(Error::WrongPeer)),
            (HYBRID, SESSION, Ok(())),
        ] {
            let client = bare(SecretKey::generate(), group, 0).await;
            let key = SecretKey::generate();
            let pin = if expected == Err(Error::WrongPeer) {
                SecretKey::generate().public()
            } else {
                client.id()
            };
            let id = key.public();
            let host = Endpoint::bind(key, pin, Route::Direct(local()))
                .await
                .unwrap();
            check_client(&client, &host, id, protocol, expected).await;
            tokio::join!(client.close(), host.close());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn classical_server_and_wrong_host_key() {
    timeout(DEADLINE, async {
        for group in [CLASSICAL, HYBRID] {
            let host = bare(SecretKey::generate(), group, 32).await;
            let pin = if group.name() == NamedGroup::X25519 {
                host.id()
            } else {
                SecretKey::generate().public()
            };
            let client = Endpoint::bind(SecretKey::generate(), pin, Route::Direct(local()))
                .await
                .unwrap();
            let (outgoing, incoming) = tokio::join!(client.connect(direct(&host)), async {
                host.accept().await.unwrap().await
            });
            assert!(matches!(outgoing, Err(Error::Handshake)));
            let Err(ConnectingError::ConnectionError { source, .. }) = incoming else {
                panic!("expected a handshake error")
            };
            if group.name() == NamedGroup::X25519 {
                let ConnectionError::TransportError(error) = source else {
                    panic!("expected a local TLS failure")
                };
                assert_eq!(
                    error.code,
                    TransportErrorCode::crypto(AlertDescription::HandshakeFailure.into())
                );
            } else {
                assert!(matches!(source, ConnectionError::ConnectionClosed(_)));
            }
            tokio::join!(client.close(), host.close());
        }
    })
    .await
    .unwrap();
}

async fn resume(client: &Bare, target: EndpointAddr) -> iroh::endpoint::OutgoingZeroRttConnection {
    client
        .connect_with_opts(target, SESSION, Default::default())
        .await
        .unwrap()
        .into_0rtt()
        .unwrap_or_else(|_| panic!("no resumption ticket"))
}

#[tokio::test]
async fn resumed_client_cannot_send_before_admission() {
    timeout(DEADLINE, async {
        let client = bare(SecretKey::generate(), HYBRID, 0).await;
        let key = SecretKey::generate();
        let id = key.public();
        let host = Endpoint::bind(key, client.id(), Route::Direct(local()))
            .await
            .unwrap();
        let target = EndpointAddr::from_parts(id, [host.address()]);
        let (first, accepted) =
            tokio::join!(client.connect(target.clone(), SESSION), host.accept());
        let (first, accepted) = (first.unwrap(), accepted.unwrap());
        echo(&first, &accepted).await;
        first.close(0u32.into(), b"");
        accepted.closed().await;

        let early = resume(&client, target).await;
        // Withhold the host handshake until the client has attempted early I/O.
        assert!(
            timeout(Duration::from_millis(150), early.open_bi())
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), early.open_uni())
                .await
                .is_err()
        );
        assert!(early.max_datagram_size().is_none());
        assert_eq!(early.stats().frame_tx.stream, 0);
        let (completed, accepted) = tokio::join!(early.handshake_completed(), host.accept());
        let ZeroRttStatus::Accepted(resumed) = completed.unwrap() else {
            panic!("the client did not resume");
        };
        let accepted = accepted.unwrap();
        assert_eq!(accepted.stats().frame_rx.stream, 0);
        check_peer(&accepted, client.id(), false);
        check_peer(&resumed, id, false);
        echo(&resumed, &accepted).await;
        tokio::join!(client.close(), host.close());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn resumed_client_can_send_early_to_a_permissive_host() {
    timeout(DEADLINE, async {
        let client = bare(SecretKey::generate(), HYBRID, 0).await;
        let host = bare(SecretKey::generate(), HYBRID, 2).await;
        let target = EndpointAddr::from_parts(host.id(), [direct(&host)]);
        let (first, accepted) = tokio::join!(client.connect(target.clone(), SESSION), async {
            host.accept().await.unwrap().await
        });
        let (first, accepted) = (first.unwrap(), accepted.unwrap());
        echo(&first, &accepted).await;
        first.close(0u32.into(), b"");
        accepted.closed().await;

        let early = resume(&client, target).await;
        let (mut send, _) = early.open_bi().await.unwrap();
        send.write_all(b"early").await.unwrap();
        send.finish().unwrap();
        let (completed, accepted) = tokio::join!(early.handshake_completed(), async {
            host.accept().await.unwrap().await
        });
        assert!(matches!(completed, Ok(ZeroRttStatus::Accepted(_))));
        let accepted = accepted.unwrap();
        let (_, mut request) = accepted.accept_bi().await.unwrap();
        assert!(request.read_to_end(5).await.unwrap() == b"early");
        tokio::join!(client.close(), host.close());
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "run in release mode on an idle machine"]
async fn compare_first_echo() {
    let mut baseline = Vec::new();
    let mut candidate = Vec::new();
    // Give each implementation an untimed run to initialize the runtime and crypto backend.
    timeout(DEADLINE, bare_first_echo())
        .await
        .expect("control warm-up timed out");
    timeout(DEADLINE, first_echo(Route::Direct(local())))
        .await
        .expect("candidate warm-up timed out");
    for _ in 0..30 {
        baseline.push(
            timeout(DEADLINE, bare_first_echo())
                .await
                .expect("control timed out"),
        );
        candidate.push(
            timeout(DEADLINE, first_echo(Route::Direct(local())))
                .await
                .expect("candidate timed out"),
        );
    }
    fn report(label: &str, samples: &mut [Duration]) -> Duration {
        samples.sort_unstable();
        let median = (samples[14] + samples[15]) / 2;
        println!(
            "{label} (30 runs) median {median:.3?}, slowest {:.3?}",
            samples[29]
        );
        median
    }
    let before = report("Restricted Iroh", &mut baseline);
    let after = report("Portchime", &mut candidate);
    assert!(after <= before + Duration::from_millis(100));
}

#[tokio::test]
async fn stalled_handshake_does_not_block_the_pinned_peer() {
    timeout(DEADLINE, async {
        let key = SecretKey::generate();
        let pinned = SecretKey::generate();
        let host_id = key.public();
        let host = Endpoint::bind(key, pinned.public(), Route::Direct(local()))
            .await
            .unwrap();
        let TransportAddr::Ip(address) = host.address() else {
            unreachable!()
        };
        let client = Endpoint::bind(pinned, host_id, Route::Direct(local()))
            .await
            .unwrap();
        let stalled = bare(SecretKey::generate(), HYBRID, 0).await;
        let proxy = tokio::net::UdpSocket::bind(local()).await.unwrap();
        let target = EndpointAddr::new(host_id).with_ip_addr(proxy.local_addr().unwrap());
        let (incoming, outgoing) = tokio::join!(host.accept(), async {
            tokio::select! {
                _ = stalled.connect(target, SESSION) => panic!("stalled connection finished"),
                result = async {
                    // Forward one client datagram, then withhold the server's response.
                    // Seeing that response proves the first handshake is in progress.
                    let mut packet = [0u8; 65536];
                    let (n, _) = proxy.recv_from(&mut packet).await.unwrap();
                    proxy.send_to(&packet[..n], address).await.unwrap();
                    while proxy.recv_from(&mut packet).await.unwrap().1 != address {}
                    timeout(Duration::from_secs(2), client.connect(host.address())).await
                        .expect("pinned peer blocked behind a stalled handshake")
                } => result,
            }
        });
        echo(&outgoing.unwrap(), &incoming.unwrap()).await;
        tokio::join!(client.close(), host.close(), stalled.close());
    })
    .await
    .unwrap();
}
