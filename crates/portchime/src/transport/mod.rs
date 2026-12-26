//! Restricted transport for pinned sessions and single pairing attempts.

#[cfg(feature = "pairing")]
pub(crate) mod pairing;
#[cfg(feature = "relay-tests")]
#[doc(hidden)]
pub mod relay_tests;

use std::any::Any;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    ConnectError, ConnectingError, Connection, ConnectionError, QuicTransportConfig, presets,
};
use iroh::{EndpointAddr, EndpointId, RelayMode, SecretKey, TransportAddr, Watcher};
use iroh_relay::{RelayConfig, tls::CaTlsConfig};
use noq::crypto::rustls::HandshakeData;
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::CertificateDer;
use tokio::runtime::Handle;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;

pub(crate) const SESSION: &[u8] = b"portchime/session/1";
pub(crate) const STREAM_LIMIT: u32 = 32;
// Bound the work spent on unauthenticated peers while allowing overlapping attempts.
const MAX_HANDSHAKES: usize = 8;
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(15);
const RELAY_PROBE_LIMIT: Duration = Duration::from_secs(3);
// A fresh dial on a hotspot has to finish DNS, TLS, and relay registration
// before a retry discards that work and starts over.
const RELAY_CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// Direct sessions use one local UDP socket. Only the two relay routes
/// contact an HTTPS relay.
#[derive(Clone)]
#[non_exhaustive]
pub enum Route {
    Direct(SocketAddr),
    /// Uses only the specified HTTPS listener and trust root, with no UDP socket.
    Relay {
        address: SocketAddr,
        root: CertificateDer<'static>,
    },
    /// Uses a single HTTPS relay and can switch to a direct path.
    /// Without a local address, all traffic stays on the relay.
    Anywhere {
        bind: Option<SocketAddr>,
        relay: iroh::RelayUrl,
    },
}

/// Diagnostics exclude peer IDs, addresses, certificates, and upstream error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    InvalidRoute,
    Bind,
    RelayUnavailable,
    RelayCertificate,
    RelayTlsRejected,
    TimedOut,
    Closed,
    Handshake,
    WrongPeer,
    WrongGroup,
    WrongProtocol,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidRoute => "invalid transport route",
            Self::Bind => "could not bind endpoint",
            Self::RelayUnavailable => "relay unavailable",
            Self::RelayCertificate => "relay certificate verification failed",
            Self::RelayTlsRejected => "relay TLS handshake failed",
            Self::TimedOut => "peer handshake timed out",
            Self::Closed => "endpoint closed",
            Self::Handshake => "peer handshake failed",
            Self::WrongPeer => "unexpected peer identity",
            Self::WrongGroup => "missing or unsupported key exchange group",
            Self::WrongProtocol => "unsupported session protocol",
        })
    }
}

impl std::error::Error for Error {}

/// The raw endpoint stays private because it can initiate early data and change routes.
pub struct Endpoint {
    peer: EndpointId,
    socket: Restricted,
}

enum Purpose {
    Session(CaTlsConfig),
    #[cfg(feature = "desktop")]
    PairingHost,
    #[cfg(feature = "pairing")]
    PairingClient,
}

struct Restricted {
    // Iroh cancels its tasks when an endpoint is dropped without being closed.
    // Depending on their order, that can leave a connection open with nothing
    // driving it. These tasks end with the endpoint and close what is left.
    tracked: Arc<std::sync::Mutex<JoinSet<()>>>,
    // Runs every handshake, and with it the connection that results. A caller
    // can poll from another runtime and then leave that one parked, where a
    // cancelled handshake would keep this endpoint alive.
    runtime: Handle,
    inner: iroh::Endpoint,
    address: TransportAddr,
    pending: Mutex<JoinSet<Result<Connection, Error>>>,
}

pub(crate) fn valid_ip(addr: SocketAddr) -> bool {
    !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && !matches!(addr, SocketAddr::V4(v4) if v4.ip().is_broadcast())
        && !matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some())
}

pub(crate) fn valid_relay(relay: &iroh::RelayUrl) -> bool {
    relay.scheme() == "https"
        && relay.host().is_some()
        && relay.port() != Some(0)
        && relay.username().is_empty()
        && relay.password().is_none()
        && relay.query().is_none()
        && relay.fragment().is_none()
}

// A burst can delay new handshakes but cannot use up a pairing code or
// cancel a claim. Keep polling work already admitted during the refill wait.
struct HandshakeBudget {
    remaining: usize,
    refill: tokio::time::Instant,
}

impl HandshakeBudget {
    async fn wait(&mut self) {
        if self.remaining == 0 {
            tokio::time::sleep_until(self.refill).await;
            self.remaining = 1;
            self.refill = tokio::time::Instant::now() + Duration::from_secs(1);
        }
    }
}

// Whether nothing arrived until the connection gave up, which a pairing
// connection does before the handshake limit. iroh drops packets that the system
// refuses to send, so a block on this device looks like a silent peer.
fn silent(error: &ConnectError) -> bool {
    matches!(
        error,
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError {
                source: ConnectionError::TimedOut,
                ..
            },
            ..
        }
    )
}

// Call this on the runtime that ran the handshake, because iroh drives the
// connection there.
fn track(tracked: &std::sync::Mutex<JoinSet<()>>, connection: &Connection) {
    if connection.alpn() == SESSION {
        let tracking = crate::forward::track(connection, Handle::current());
        let mut tracked = tracked.lock().unwrap();
        while tracked.try_join_next().is_some() {}
        tracked.spawn(tracking);
    }
}

impl Restricted {
    async fn bind(key: SecretKey, route: Route, purpose: Purpose) -> Result<Self, Error> {
        let provider = CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
            ..aws_lc_rs::default_provider()
        };
        // A remote client can cache tickets even when the local cache is disabled.
        // QUIC remembers the initial stream limits when resuming a connection.
        let transport = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
        // A caller can drop the runtime before a queued refusal reaches the
        // network. Bound that silent interval without timing out a comparison
        // while both devices are alive and waiting for operator input.
        #[cfg(feature = "pairing")]
        let transport = match purpose {
            Purpose::Session(_) => transport,
            _ => transport
                .max_idle_timeout(Some(iroh::endpoint::VarInt::from_u32(10_000).into()))
                .keep_alive_interval(Duration::from_secs(2))
                .default_path_keep_alive_interval(Duration::from_secs(2)),
        };
        let (alpns, roots) = match purpose {
            Purpose::Session(roots) => (vec![SESSION.to_vec()], roots),
            #[cfg(feature = "desktop")]
            Purpose::PairingHost => (vec![pairing::ALPN.to_vec()], CaTlsConfig::default()),
            #[cfg(feature = "pairing")]
            Purpose::PairingClient => (vec![], CaTlsConfig::default()),
        };
        let transport = transport.build();
        // Iroh's captive portal check sends HTTP to port 80, even when
        // the configured relay uses HTTPS on another port.
        let mut report = iroh::NetReportConfig::minimal();
        report.https_probes = !matches!(route, Route::Direct(_));
        let builder = iroh::Endpoint::builder(presets::Empty)
            .net_report_config(report)
            // A downstream crate can enable Iroh's portmapper feature.
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .clear_ip_transports()
            .secret_key(key)
            .crypto_provider(Arc::new(provider))
            .alpns(alpns)
            .max_tls_tickets(0)
            .transport_config(transport);

        let (inner, address) = match route {
            Route::Direct(addr) if valid_ip(addr) => {
                let inner = builder
                    .bind_addr(addr)
                    .map_err(|_| Error::InvalidRoute)?
                    .bind()
                    .await
                    .map_err(|_| Error::Bind)?;
                let [bound] = inner.bound_sockets()[..] else {
                    return Err(Error::Bind);
                };
                (inner, TransportAddr::Ip(bound))
            }
            Route::Relay { address, root } if valid_ip(address) && address.port() != 0 => {
                let url = format!("https://{address}/")
                    .parse::<iroh::RelayUrl>()
                    .map_err(|_| Error::InvalidRoute)?;
                let relay = RelayConfig::new(url.clone(), None);
                let inner = builder
                    .relay_mode(RelayMode::Custom(relay.into()))
                    .ca_tls_config(CaTlsConfig::custom_roots([root]))
                    .bind()
                    .await
                    .map_err(|_| Error::Bind)?;
                if timeout(RELAY_PROBE_LIMIT, inner.online()).await.is_err() {
                    // online() watches home_relay_status. Only probe when Iroh
                    // has no status to distinguish a TLS failure from a timeout.
                    let error = if inner.home_relay_status().get().is_empty() {
                        diagnose_relay(&inner, address).await
                    } else {
                        Error::RelayUnavailable
                    };
                    inner.close().await;
                    return Err(error);
                }
                (inner, TransportAddr::Relay(url))
            }
            Route::Anywhere { bind, relay } if bind.is_none_or(valid_ip) && valid_relay(&relay) => {
                let config = RelayConfig::new(relay.clone(), None);
                let mut builder = builder
                    .relay_mode(RelayMode::Custom(config.into()))
                    .ca_tls_config(roots);
                if let Some(addr) = bind {
                    builder = builder.bind_addr(addr).map_err(|_| Error::InvalidRoute)?;
                }
                let inner = builder.bind().await.map_err(|_| Error::Bind)?;
                (inner, TransportAddr::Relay(relay))
            }
            _ => return Err(Error::InvalidRoute),
        };
        Ok(Self {
            tracked: Arc::default(),
            runtime: Handle::current(),
            inner,
            address,
            pending: Mutex::new(JoinSet::new()),
        })
    }

    async fn connect(
        &self,
        peer: EndpointId,
        address: TransportAddr,
        protocol: &[u8],
    ) -> Result<Connection, Error> {
        let remote = EndpointAddr::from_parts(peer, [address]);
        let (inner, protocol) = (self.inner.clone(), protocol.to_vec());
        let tracked = Arc::clone(&self.tracked);
        // Dropping the set cancels the task. The limit stays with the caller,
        // because the endpoint's runtime might not be running.
        let mut handshake = JoinSet::new();
        let connect = async move {
            let connection = inner.connect(remote, &protocol).await;
            let connection = connection.map_err(|error| {
                if silent(&error) {
                    Error::TimedOut
                } else {
                    Error::Handshake
                }
            })?;
            track(&tracked, &connection);
            Ok(connection)
        };
        handshake.spawn_on(connect, &self.runtime);
        let result = timeout(HANDSHAKE_LIMIT, handshake.join_next())
            .await
            .map_err(|_| Error::TimedOut)?;
        result
            .expect("one handshake")
            .map_err(|_| Error::Handshake)?
    }

    async fn next_handshake(
        &self,
        mut budget: Option<&mut HandshakeBudget>,
    ) -> Result<Connection, Error> {
        // Keep pending work on the endpoint so cancelling or returning from
        // accept() cannot drop a different peer's handshake.
        let mut pending = self.pending.lock().await;
        loop {
            tokio::select! {
                biased;
                result = pending.join_next(), if !pending.is_empty() => {
                    return result.expect("nonempty handshake set").map_err(|_| Error::Handshake)?;
                }
                incoming = async {
                    if let Some(limit) = budget.as_deref_mut() {
                        limit.wait().await;
                    }
                    self.inner.accept().await
                } => {
                    let incoming = incoming.ok_or(Error::Closed)?;
                    if let Some(limit) = budget.as_deref_mut() {
                        // Require a return path before spending a pairing handshake
                        // or one of the pending slots. Retry does not authenticate a key.
                        if !incoming.remote_addr_validated() {
                            if let Err(error) = incoming.retry() {
                                error.into_incoming().refuse();
                            }
                            continue;
                        }
                        limit.remaining -= 1;
                    }
                    if pending.len() >= MAX_HANDSHAKES {
                        incoming.refuse();
                        continue;
                    }
                    // Once the initial burst is spent, five seconds at one
                    // refill per second cannot sustain eight stalled handshakes.
                    let limit = if budget.is_some() { Duration::from_secs(5) } else { HANDSHAKE_LIMIT };
                    let tracked = Arc::clone(&self.tracked);
                    let admit = async move {
                        let connection = timeout(limit, incoming)
                            .await
                            .map_err(|_| Error::TimedOut)?
                            .map_err(|_| Error::Handshake)?;
                        track(&tracked, &connection);
                        Ok(connection)
                    };
                    pending.spawn_on(admit, &self.runtime);
                }
            }
        }
    }

    async fn close(&self) {
        self.inner.close().await;
        self.pending.lock().await.shutdown().await;
    }
}

#[cfg(any(feature = "desktop", feature = "relay-tests"))]
pub(crate) struct Sessions {
    socket: Arc<Restricted>,
    budget: HandshakeBudget,
}

#[cfg(any(feature = "desktop", feature = "relay-tests"))]
pub(crate) struct RelayStatus(std::sync::Weak<Restricted>);

#[cfg(any(feature = "desktop", feature = "relay-tests"))]
impl RelayStatus {
    pub fn connected(&self) -> bool {
        self.0.upgrade().is_some_and(|socket| {
            socket
                .inner
                .home_relay_status()
                .get()
                .iter()
                .any(|relay| relay.is_connected())
        })
    }
}

#[cfg(any(feature = "desktop", feature = "relay-tests"))]
impl Sessions {
    #[cfg(feature = "desktop")]
    pub async fn bind(
        key: SecretKey,
        address: SocketAddr,
        relay: Option<iroh::RelayUrl>,
    ) -> Result<Self, Error> {
        Self::bind_with_roots(key, address, relay, CaTlsConfig::default()).await
    }

    async fn bind_with_roots(
        key: SecretKey,
        address: SocketAddr,
        relay: Option<iroh::RelayUrl>,
        roots: CaTlsConfig,
    ) -> Result<Self, Error> {
        let route = match relay {
            None => Route::Direct(address),
            Some(relay) => Route::Anywhere {
                bind: Some(address),
                relay,
            },
        };
        let socket = Restricted::bind(key, route, Purpose::Session(roots)).await?;
        if socket.inner.bound_sockets() != [address] {
            socket.close().await;
            return Err(Error::Bind);
        }
        Ok(Self {
            socket: Arc::new(socket),
            budget: HandshakeBudget {
                remaining: 32,
                refill: tokio::time::Instant::now() + Duration::from_secs(1),
            },
        })
    }

    pub fn relay_status(&self) -> Option<RelayStatus> {
        self.socket
            .address
            .is_relay()
            .then(|| RelayStatus(Arc::downgrade(&self.socket)))
    }

    // Stream credit stays at zero until the policy owner admits this key.
    pub async fn accept(&mut self) -> Result<Connection, Error> {
        let connection = self.socket.next_handshake(Some(&mut self.budget)).await?;
        if let Err(error) =
            verify_protocol(negotiated_group(&connection), connection.alpn(), SESSION)
        {
            connection.close(1u32.into(), b"denied");
            return Err(error);
        }
        Ok(connection)
    }

    pub async fn close(&self) {
        let _ = timeout(Duration::from_millis(500), self.socket.close()).await;
    }

    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn client(&self) -> SessionClient {
        SessionClient(Arc::downgrade(&self.socket))
    }
}

// A synthetic pin exercises bidirectional use without treating a saved
// pairing as evidence for a new kind of client session.
#[cfg(all(test, feature = "desktop"))]
#[derive(Clone)]
pub(crate) struct SessionClient(std::sync::Weak<Restricted>);

#[cfg(all(test, feature = "desktop"))]
impl SessionClient {
    pub(crate) async fn connect(
        &self,
        peer: EndpointId,
        route: SocketAddr,
    ) -> Result<Connection, Error> {
        if !route.ip().is_loopback() || route.port() == 0 || !valid_ip(route) {
            return Err(Error::InvalidRoute);
        }
        let connection = self
            .0
            .upgrade()
            .ok_or(Error::Closed)?
            .connect(peer, TransportAddr::Ip(route), SESSION)
            .await?;
        verify(
            peer,
            connection.remote_id(),
            negotiated_group(&connection),
            connection.alpn(),
        )?;
        Ok(connection)
    }
}

#[cfg(feature = "client")]
#[derive(Clone)]
pub(crate) struct NetworkChange(iroh::Endpoint);

#[cfg(feature = "client")]
impl NetworkChange {
    pub(crate) async fn notify(&self) {
        self.0.network_change().await;
    }
}

impl Endpoint {
    #[cfg(feature = "client")]
    pub(crate) fn network_change(&self) -> NetworkChange {
        NetworkChange(self.socket.inner.clone())
    }

    /// Binds one explicit route. The peer key must come from a trusted source.
    pub async fn bind(key: SecretKey, peer: EndpointId, route: Route) -> Result<Self, Error> {
        Self::bind_with_roots(key, peer, route, CaTlsConfig::default()).await
    }

    async fn bind_with_roots(
        key: SecretKey,
        peer: EndpointId,
        route: Route,
        roots: CaTlsConfig,
    ) -> Result<Self, Error> {
        // A dial has only a relay URL for the peer, even when a local UDP
        // socket is available. The host can accept direct sessions immediately.
        let relay = match &route {
            Route::Anywhere { relay, .. } => Some(relay.clone()),
            _ => None,
        };
        let socket = Restricted::bind(key, route, Purpose::Session(roots)).await?;
        if let Some(relay) = relay
            && timeout(RELAY_CONNECT_LIMIT, wait_for_relay(&socket.inner, relay))
                .await
                .is_err()
        {
            socket.close().await;
            return Err(Error::RelayUnavailable);
        }
        Ok(Self { peer, socket })
    }

    /// Returns the address to exchange separately from the trusted peer key.
    pub fn address(&self) -> TransportAddr {
        self.socket.address.clone()
    }

    /// An address hint cannot change the pinned key or select another relay.
    pub async fn connect(&self, address: TransportAddr) -> Result<Connection, Error> {
        match (&self.socket.address, &address) {
            (TransportAddr::Ip(local), TransportAddr::Ip(remote))
                if local.is_ipv4() == remote.is_ipv4()
                    && valid_ip(*remote)
                    && remote.port() != 0 => {}
            (TransportAddr::Relay(local), TransportAddr::Relay(remote)) if local == remote => {}
            _ => return Err(Error::InvalidRoute),
        }
        self.admit(self.socket.connect(self.peer, address, SESSION).await?)
    }

    /// Returns the next completed admission or failure. A caller can continue
    /// accepting after a failed attempt without cancelling other handshakes.
    pub async fn accept(&self) -> Result<Connection, Error> {
        self.admit(self.socket.next_handshake(None).await?)
    }

    fn admit(&self, connection: Connection) -> Result<Connection, Error> {
        if let Err(error) = verify(
            self.peer,
            connection.remote_id(),
            negotiated_group(&connection),
            connection.alpn(),
        ) {
            connection.close(1u32.into(), b"denied");
            return Err(error);
        }
        // Only the client initiates session streams.
        if connection.side() == iroh::endpoint::Side::Server {
            connection.set_max_concurrent_bi_streams(STREAM_LIMIT.into());
        }
        Ok(connection)
    }

    pub async fn close(&self) {
        self.socket.close().await;
    }
}

fn group_from_handshake(data: Option<Box<dyn Any>>) -> Option<NamedGroup> {
    data?
        .downcast::<HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

/// Reports the completed peer handshake independently of the selected route.
pub fn negotiated_group(connection: &Connection) -> Option<NamedGroup> {
    group_from_handshake(connection.handshake_data())
}

fn verify(
    expected: EndpointId,
    actual: EndpointId,
    group: Option<NamedGroup>,
    protocol: &[u8],
) -> Result<(), Error> {
    if expected != actual {
        return Err(Error::WrongPeer);
    }
    verify_protocol(group, protocol, SESSION)
}

fn verify_protocol(
    group: Option<NamedGroup>,
    protocol: &[u8],
    expected: &[u8],
) -> Result<(), Error> {
    if group != Some(NamedGroup::X25519MLKEM768) {
        return Err(Error::WrongGroup);
    }
    if protocol != expected {
        return Err(Error::WrongProtocol);
    }
    Ok(())
}

async fn wait_for_relay(endpoint: &iroh::Endpoint, relay: iroh::RelayUrl) {
    let online = endpoint.online();
    tokio::pin!(online);
    while timeout(RELAY_PROBE_LIMIT, &mut online).await.is_err() {
        if endpoint.home_relay_status().get().is_empty() {
            // Reinserting the same relay makes iroh 1.7 run another network
            // report before the dial expires. network_change() is ignored
            // when the interfaces are unchanged. Leave registration alone
            // once iroh has selected the relay.
            let config = RelayConfig::new(relay.clone(), None);
            endpoint.insert_relay(relay.clone(), Arc::new(config)).await;
        }
    }
}

// Iroh can leave the relay status empty even on a TLS alert. Repeat just the
// TLS handshake with the same verifier and provider, without sending a request.
async fn diagnose_relay(endpoint: &iroh::Endpoint, address: SocketAddr) -> Error {
    let probe = async {
        let Ok(socket) = tokio::net::TcpStream::connect(address).await else {
            return Error::RelayUnavailable;
        };
        let tls = tokio_rustls::TlsConnector::from(Arc::new(endpoint.tls_config().clone()));
        match tls.connect(address.ip().into(), socket).await {
            Ok(_) => Error::RelayUnavailable,
            Err(err) => match err
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
            {
                Some(rustls::Error::InvalidCertificate(_)) => Error::RelayCertificate,
                Some(_) => Error::RelayTlsRejected,
                None => Error::RelayUnavailable,
            },
        }
    };
    timeout(RELAY_PROBE_LIMIT, probe)
        .await
        .unwrap_or(Error::RelayUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_complete_handshake_and_exact_session() {
        let peer = SecretKey::generate().public();
        let hybrid = Some(NamedGroup::X25519MLKEM768);
        assert_eq!(verify(peer, peer, hybrid, SESSION), Ok(()));
        for data in [None, Some(Box::new(()) as Box<dyn Any>)] {
            assert_eq!(
                verify(peer, peer, group_from_handshake(data), SESSION),
                Err(Error::WrongGroup)
            );
        }
        assert_eq!(
            verify(peer, peer, Some(NamedGroup::X25519), SESSION),
            Err(Error::WrongGroup)
        );
        assert_eq!(
            verify(peer, SecretKey::generate().public(), hybrid, SESSION),
            Err(Error::WrongPeer)
        );
        for protocol in [b"".as_slice(), b"portchime/session/2", b"portchime/pair/2"] {
            assert_eq!(
                verify(peer, peer, hybrid, protocol),
                Err(Error::WrongProtocol)
            );
        }
    }

    #[tokio::test]
    async fn portchime_client_does_not_cache_early_data_tickets() {
        timeout(HANDSHAKE_LIMIT, async {
            let a = SecretKey::generate();
            let b = SecretKey::generate();
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host = Endpoint::bind(b.clone(), a.public(), route.clone())
                .await
                .unwrap();
            let client = Endpoint::bind(a, b.public(), route).await.unwrap();
            let (outgoing, incoming) = tokio::join!(client.connect(host.address()), host.accept());
            let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
            // Receiving post-handshake credit gives the client time to process tickets.
            let _stream = outgoing.open_bi().await.unwrap();
            outgoing.close(0u32.into(), b"");
            incoming.closed().await;
            let target = EndpointAddr::from_parts(b.public(), [host.address()]);
            let connecting = client
                .socket
                .inner
                .connect_with_opts(target, SESSION, Default::default())
                .await
                .unwrap();
            assert!(connecting.into_0rtt().is_err());
            tokio::join!(client.close(), host.close());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejected_peer_has_no_stream_frames_on_the_host() {
        timeout(HANDSHAKE_LIMIT, async {
            let key = SecretKey::generate();
            let host_id = key.public();
            let route = Route::Direct("127.0.0.1:0".parse().unwrap());
            let host = Endpoint::bind(key, SecretKey::generate().public(), route.clone())
                .await
                .unwrap();
            let client = Endpoint::bind(SecretKey::generate(), host_id, route)
                .await
                .unwrap();
            let (outgoing, incoming) = tokio::join!(
                client.connect(host.address()),
                host.socket.next_handshake(None)
            );
            let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());

            // Retain a host handle across denial to inspect QUIC independently
            // of whether the application receives a connection.
            let (open, denied) = tokio::join!(outgoing.open_bi(), async {
                tokio::task::yield_now().await;
                host.admit(incoming.clone())
            });
            assert!(matches!(denied, Err(Error::WrongPeer)));
            assert!(matches!(
                open,
                Err(iroh::endpoint::ConnectionError::ApplicationClosed(_))
            ));
            let stats = incoming.stats();
            assert_eq!(stats.frame_tx.max_streams_bidi, 0);
            assert_eq!(stats.frame_tx.max_streams_uni, 0);
            assert_eq!(stats.frame_rx.stream, 0);
            tokio::join!(client.close(), host.close());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn anywhere_requires_an_https_relay() {
        for url in [
            "http://127.0.0.1/",
            "ws://127.0.0.1/",
            "https://127.0.0.1:0/",
            "https://name@127.0.0.1/",
            "https://127.0.0.1/?query",
            "https://127.0.0.1/#fragment",
        ] {
            let route = Route::Anywhere {
                bind: None,
                relay: url.parse().unwrap(),
            };
            let result =
                Endpoint::bind(SecretKey::generate(), SecretKey::generate().public(), route).await;
            assert!(matches!(result, Err(Error::InvalidRoute)));
        }
    }

    #[cfg(feature = "desktop")]
    #[tokio::test]
    async fn direct_sessions_have_no_relay_or_address_lookup() {
        let addr = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let udp = std::net::UdpSocket::bind(addr)
            .unwrap()
            .local_addr()
            .unwrap();
        let key = SecretKey::generate();
        let client = Endpoint::bind(SecretKey::generate(), key.public(), Route::Direct(addr))
            .await
            .unwrap();
        let mut host = Sessions::bind(key, udp, None).await.unwrap();
        assert!(host.relay_status().is_none());
        let (outgoing, incoming) = timeout(HANDSHAKE_LIMIT, async {
            tokio::join!(client.connect(TransportAddr::Ip(udp)), host.accept())
        })
        .await
        .unwrap();
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        for connection in [&outgoing, &incoming] {
            assert!(
                connection
                    .paths()
                    .iter()
                    .any(|path| path.is_ip() && path.is_selected())
            );
            assert!(connection.paths().iter().all(|path| !path.is_relay()));
        }
        for endpoint in [&host.socket.inner, &client.socket.inner] {
            assert!(endpoint.address_lookup().unwrap().is_empty());
            assert!(endpoint.home_relay_status().get().is_empty());
            assert!(endpoint.addr().relay_urls().next().is_none());
            assert_eq!(endpoint.bound_sockets().len(), 1);
        }
        tokio::join!(host.close(), client.close());
    }

    #[tokio::test]
    async fn requires_explicit_unicast_routes() {
        let key = SecretKey::generate();
        let peer = SecretKey::generate().public();
        for addr in [
            "0.0.0.0:0",
            "[::]:0",
            "224.0.0.1:80",
            "[::1%1]:80",
            "255.255.255.255:80",
        ] {
            let route = Route::Direct(addr.parse().unwrap());
            assert!(matches!(
                Endpoint::bind(key.clone(), peer, route).await,
                Err(Error::InvalidRoute)
            ));
        }
        let addr = "127.0.0.1:0".parse().unwrap();
        let relay = Route::Relay {
            address: addr,
            root: Vec::new().into(),
        };
        assert!(matches!(
            Endpoint::bind(key.clone(), peer, relay).await,
            Err(Error::InvalidRoute)
        ));

        let endpoint = Endpoint::bind(key, peer, Route::Direct(addr))
            .await
            .unwrap();
        assert!(endpoint.socket.inner.address_lookup().unwrap().is_empty());
        assert!(endpoint.socket.inner.addr().relay_urls().next().is_none());
        assert!(
            matches!(endpoint.address(), TransportAddr::Ip(a) if a.ip().is_loopback() && a.port() != 0)
        );
        for hint in [
            TransportAddr::Ip(addr),
            TransportAddr::Ip("[::1]:443".parse().unwrap()),
            TransportAddr::Relay("https://example.invalid/".parse().unwrap()),
        ] {
            assert!(matches!(
                endpoint.connect(hint).await,
                Err(Error::InvalidRoute)
            ));
        }
        endpoint.close().await;
    }
}
