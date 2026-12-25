//! Each pairing attempt uses new endpoints with temporary keys, so there is no
//! earlier session to resume and a key says nothing about the device.

use super::*;
pub(super) use crate::enrollment::exchange::ALPN;

/// An unreachable peer must not hold up a stopping host or a finished command.
const CLOSE: Duration = Duration::from_millis(500);

#[cfg(feature = "desktop")]
pub(crate) struct Listener {
    socket: Restricted,
    budget: HandshakeBudget,
    refusals: JoinSet<()>,
}

#[cfg(feature = "desktop")]
impl Listener {
    pub async fn bind(key: SecretKey, address: SocketAddr) -> Result<Self, Error> {
        let socket = Restricted::bind(key, Route::Direct(address), Purpose::PairingHost).await?;
        // After address validation, even failed handshakes count against the budget.
        Ok(Self {
            socket,
            refusals: JoinSet::new(),
            budget: HandshakeBudget {
                remaining: 32,
                refill: tokio::time::Instant::now() + Duration::from_secs(1),
            },
        })
    }

    pub fn address(&self) -> SocketAddr {
        let TransportAddr::Ip(addr) = self.socket.address else {
            unreachable!()
        };
        addr
    }

    pub async fn accept(&mut self) -> Result<Connection, Error> {
        let connection = self.socket.next_handshake(Some(&mut self.budget)).await?;
        if connection.remote_id() == self.socket.inner.id() {
            connection.close(1u32.into(), b"denied");
            return Err(Error::WrongPeer);
        }
        check(connection)
    }

    pub async fn stop_accepting(&mut self) {
        self.socket.inner.set_alpns(Vec::new());
        let mut pending = self.socket.pending.lock().await;
        pending.abort_all();
        while let Some(result) = pending.join_next().await {
            if let Ok(Ok(connection)) = result {
                connection.close(1u32.into(), b"denied");
            }
        }
        // Disabling the ALPN alone leaves Incoming packets queued. A single
        // worker rejects late arrivals without starting any more handshakes.
        let endpoint = self.socket.inner.clone();
        self.refusals.spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                incoming.refuse();
                tokio::task::yield_now().await;
            }
        });
    }

    pub async fn close(&self) {
        let _ = timeout(CLOSE, self.socket.close()).await;
    }
}

pub(crate) struct Client(Restricted);

impl Client {
    pub async fn connect(
        key: SecretKey,
        bind: SocketAddr,
        host: EndpointId,
        address: SocketAddr,
    ) -> Result<(Self, Connection), Error> {
        if !valid_ip(address)
            || address.port() == 0
            || bind.is_ipv4() != address.is_ipv4()
            || key.public() == host
        {
            return Err(Error::InvalidRoute);
        }
        let socket = Restricted::bind(key, Route::Direct(bind), Purpose::PairingClient).await?;
        let connection = socket
            .connect(host, TransportAddr::Ip(address), ALPN)
            .await?;
        if connection.remote_id() != host {
            connection.close(1u32.into(), b"denied");
            return Err(Error::WrongPeer);
        }
        Ok((Self(socket), check(connection)?))
    }

    pub async fn close(&self) {
        let _ = timeout(CLOSE, self.0.close()).await;
    }
}

fn check(connection: Connection) -> Result<Connection, Error> {
    if let Err(error) = verify_protocol(negotiated_group(&connection), connection.alpn(), ALPN) {
        connection.close(1u32.into(), b"denied");
        return Err(error);
    }
    Ok(connection)
}

// Hold a full set of one-way routes, optionally returning the Retry to
// validate the address. Neither case permits the TLS handshake to complete.
#[cfg(all(test, feature = "desktop"))]
pub(crate) async fn stall_handshakes(
    host: EndpointId,
    address: SocketAddr,
    answer_retry: bool,
) -> Vec<tokio::net::UdpSocket> {
    let local = SocketAddr::new(address.ip(), 0);
    let mut stalled = Vec::new();
    for _ in 0..MAX_HANDSHAKES {
        let proxy = tokio::net::UdpSocket::bind(local).await.unwrap();
        let attempt = Client::connect(
            SecretKey::generate(),
            local,
            host,
            proxy.local_addr().unwrap(),
        );
        tokio::select! {
            _ = attempt => panic!("stalled handshake finished"),
            _ = async {
                let mut packet = [0; 65536];
                let (size, client) = proxy.recv_from(&mut packet).await.unwrap();
                proxy.send_to(&packet[..size], address).await.unwrap();
                let retry = loop {
                    let (size, from) = proxy.recv_from(&mut packet).await.unwrap();
                    if from == address { break size; }
                };
                if answer_retry {
                    proxy.send_to(&packet[..retry], client).await.unwrap();
                    loop {
                        let (size, from) = proxy.recv_from(&mut packet).await.unwrap();
                        if from == address { break; }
                        proxy.send_to(&packet[..size], address).await.unwrap();
                    }
                }
            } => (),
        }
        stalled.push(proxy);
    }
    stalled
}

/// An endpoint on loopback that accepts only this many bytes on a connection. The
/// test has to set the receive window to zero after connecting, because reading
/// makes room for more otherwise.
#[cfg(all(test, feature = "desktop"))]
pub(crate) async fn frugal(key: SecretKey, bytes: u32) -> iroh::Endpoint {
    let transport = QuicTransportConfig::builder().receive_window(bytes.into());
    iroh::Endpoint::builder(presets::Empty)
        .clear_ip_transports()
        .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .secret_key(key)
        .crypto_provider(Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
            ..aws_lc_rs::default_provider()
        }))
        .transport_config(transport.build())
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

#[cfg(all(test, feature = "desktop"))]
mod tests {
    use super::*;
    use iroh::endpoint::ZeroRttStatus;
    use std::net::Ipv4Addr;

    const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    async fn bare(group: &'static dyn rustls::crypto::SupportedKxGroup) -> iroh::Endpoint {
        iroh::Endpoint::builder(presets::Empty)
            .clear_ip_transports()
            .bind_addr(LOCAL)
            .unwrap()
            .crypto_provider(Arc::new(CryptoProvider {
                kx_groups: vec![group],
                ..aws_lc_rs::default_provider()
            }))
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn validated_but_unfinished_handshakes_still_have_a_hard_limit() {
        timeout(Duration::from_secs(10), async {
            let key = SecretKey::generate();
            let mut host = Listener::bind(key.clone(), LOCAL).await.unwrap();
            let address = host.address();
            let initial = host.budget.remaining;
            let fill = async {
                let _held = stall_handshakes(key.public(), address, true).await;
                let extra = Client::connect(SecretKey::generate(), LOCAL, key.public(), address);
                assert!(matches!(extra.await, Err(Error::Handshake)));
            };
            tokio::select! {
                _ = host.accept() => panic!("unexpected handshake completion"),
                () = fill => (),
            }
            assert_eq!(host.socket.pending.lock().await.len(), MAX_HANDSHAKES);
            assert_eq!(initial - host.budget.remaining, MAX_HANDSHAKES + 1);
            host.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn classical_only_in_either_role_never_gets_a_pairing_stream() {
        timeout(HANDSHAKE_LIMIT, async {
            let other = bare(aws_lc_rs::kx_group::X25519).await;
            let key = SecretKey::generate();
            let mut host = Listener::bind(key.clone(), LOCAL).await.unwrap();
            let target =
                EndpointAddr::from_parts(key.public(), [TransportAddr::Ip(host.address())]);
            let (client, server) = tokio::join!(other.connect(target, ALPN), host.accept());
            assert!(client.is_err() && matches!(server, Err(Error::Handshake)));
            let (client, server) = tokio::join!(
                Client::connect(
                    SecretKey::generate(),
                    LOCAL,
                    other.id(),
                    other.bound_sockets()[0]
                ),
                async { other.accept().await.unwrap().await }
            );
            assert!(matches!(client, Err(Error::Handshake)) && server.is_err());
            tokio::join!(host.close(), other.close());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_resumed_pairing_client_has_no_early_credit() {
        timeout(HANDSHAKE_LIMIT, async {
            let client = bare(aws_lc_rs::kx_group::X25519MLKEM768).await;
            let key = SecretKey::generate();
            let mut host = Listener::bind(key.clone(), LOCAL).await.unwrap();
            let target =
                EndpointAddr::from_parts(key.public(), [TransportAddr::Ip(host.address())]);
            let (first, accepted) =
                tokio::join!(client.connect(target.clone(), ALPN), host.accept());
            let (first, accepted) = (first.unwrap(), accepted.unwrap());
            accepted.set_max_concurrent_bi_streams(1u32.into());
            let _first_stream = first.open_bi().await.unwrap();
            first.close(0u32.into(), b"");
            accepted.closed().await;
            let early = client
                .connect_with_opts(target, ALPN, Default::default())
                .await
                .unwrap()
                .into_0rtt()
                .unwrap_or_else(|_| panic!("no resumption ticket"));
            assert!(
                timeout(Duration::from_millis(100), early.open_bi())
                    .await
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(100), early.open_uni())
                    .await
                    .is_err()
            );
            assert!(early.max_datagram_size().is_none());
            assert_eq!(early.stats().frame_tx.stream, 0);
            let (done, accepted) = tokio::join!(early.handshake_completed(), host.accept());
            let ZeroRttStatus::Accepted(resumed) = done.unwrap() else {
                panic!("did not resume");
            };
            let accepted = accepted.unwrap();
            assert!(accepted.remote_id() == client.id());
            assert_eq!(accepted.stats().frame_rx.stream, 0);
            assert_eq!(
                negotiated_group(&accepted),
                Some(NamedGroup::X25519MLKEM768)
            );
            assert_eq!(accepted.alpn(), ALPN);
            accepted.set_max_concurrent_bi_streams(1u32.into());
            let _only_stream = resumed.open_bi().await.unwrap();
            assert!(
                timeout(Duration::from_millis(100), resumed.open_bi())
                    .await
                    .is_err()
            );
            resumed.close(0u32.into(), b"");
            tokio::join!(client.close(), host.close());
        })
        .await
        .unwrap();
    }
}
