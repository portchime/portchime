//! Loopback bindings for ci/relay with an explicit trust root per fixture.

use super::*;

pub struct Relay {
    url: iroh::RelayUrl,
    roots: CaTlsConfig,
}

impl Relay {
    /// Exists only for ci/relay. Build the URL from the numeric address
    /// so the test root is usable only on loopback.
    #[doc(hidden)]
    pub fn new(address: SocketAddr, root: CertificateDer<'static>) -> Result<Self, Error> {
        if !address.ip().is_loopback() || address.port() == 0 || !valid_ip(address) {
            return Err(Error::InvalidRoute);
        }
        Ok(Self {
            url: format!("https://{address}/")
                .parse()
                .map_err(|_| Error::InvalidRoute)?,
            roots: CaTlsConfig::custom_roots([root]),
        })
    }

    pub async fn client(
        &self,
        key: SecretKey,
        peer: EndpointId,
        bind: Option<SocketAddr>,
    ) -> Result<Endpoint, Error> {
        if bind.is_some_and(|addr| !addr.ip().is_loopback()) {
            return Err(Error::InvalidRoute);
        }
        let route = Route::Anywhere {
            bind,
            relay: self.url.clone(),
        };
        Endpoint::bind_with_roots(key, peer, route, self.roots.clone()).await
    }

    pub async fn host(
        &self,
        key: SecretKey,
        peer: EndpointId,
        bind: SocketAddr,
    ) -> Result<Host, Error> {
        if !bind.ip().is_loopback() {
            return Err(Error::InvalidRoute);
        }
        let listener =
            Sessions::bind_with_roots(key, bind, Some(self.url.clone()), self.roots.clone())
                .await?;
        Ok(Host { listener, peer })
    }
}

pub struct Host {
    listener: Sessions,
    peer: EndpointId,
}

impl Host {
    pub fn connected(&self) -> bool {
        self.listener.relay_status().unwrap().connected()
    }

    pub async fn accept(&mut self) -> Result<Connection, Error> {
        let connection = self.listener.accept().await?;
        // The fixture has one pinned client in place of the desktop policy.
        if connection.remote_id() != self.peer {
            connection.close(1u32.into(), b"denied");
            return Err(Error::WrongPeer);
        }
        connection.set_max_concurrent_bi_streams(STREAM_LIMIT.into());
        Ok(connection)
    }

    pub async fn close(&self) {
        self.listener.close().await;
    }
}

/// A paired host and a reconnecting client without profiles or a key store.
#[cfg(feature = "desktop")]
pub mod desktop {
    use super::Relay;
    use crate::client::{self, Event, Session};
    use crate::forward::{self, Open, StopLimits};
    use crate::policy::Policy;
    use crate::state::{Profile, State};
    use crate::transport::Sessions;
    use iroh::{EndpointId, SecretKey};
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::Arc;
    use tokio::sync::oneshot;
    use tokio::task::{JoinHandle, spawn_blocking};

    pub struct Host {
        policy: Arc<Policy>,
        bind: SocketAddr,
        stop: oneshot::Sender<()>,
        task: JoinHandle<()>,
    }

    impl Host {
        /// The first start in this directory grants the client every service.
        /// Later ones keep the stored grants, like a host restart.
        pub async fn start(
            relay: &Relay,
            directory: &Path,
            key: SecretKey,
            client: EndpointId,
            bind: SocketAddr,
            services: &str,
        ) -> Self {
            assert!(bind.ip().is_loopback());
            let database = directory.join("db");
            let first = std::fs::File::create_new(&database).is_ok();
            let mut state = State::open(&database).unwrap();
            let catalog = crate::parse_services(services).unwrap();
            if first {
                let profile = Profile {
                    id: "a".repeat(32),
                    public_key: *key.public().as_bytes(),
                };
                let config = directory.join("services.yaml");
                state.initialize(directory, &config, &profile).unwrap();
            }
            state.activate(&catalog).unwrap();
            if first {
                state.save_peer(client.as_bytes(), "phone").unwrap();
            }
            let policy = Arc::new(Policy::new(state));
            for name in catalog.keys().filter(|_| first) {
                let (token, ..) = policy.preview("phone", name).unwrap();
                policy.allow("phone", name, token).unwrap();
            }
            let roots = relay.roots.clone();
            let listener = Sessions::bind_with_roots(key, bind, Some(relay.url.clone()), roots)
                .await
                .unwrap();
            let status = listener.relay_status().unwrap();
            while !status.connected() {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            let (stop, stopped) = oneshot::channel();
            let limits = StopLimits::PRODUCTION;
            let task = forward::desktop::run(listener, policy.clone(), stopped, limits);
            let task = tokio::spawn(task);
            Self {
                policy,
                bind,
                stop,
                task,
            }
        }

        pub async fn revoke(&self, service: &'static str) {
            let policy = self.policy.clone();
            let revoked = spawn_blocking(move || policy.revoke("phone", service));
            assert_eq!(revoked.await.unwrap(), Ok(true));
        }

        pub fn status(&self) -> String {
            self.policy.status().unwrap()
        }

        /// Disappears without closing its sessions, like a crashed computer.
        pub async fn crash(self) {
            self.task.abort();
            let _ = self.task.await;
            released(self.bind).await;
        }

        pub async fn stop(self) {
            self.stop.send(()).unwrap();
            self.task.await.unwrap();
            released(self.bind).await;
        }
    }

    /// Iroh's own tasks can hold the socket for a few milliseconds after a host is
    /// gone, and a replacement host needs the same port.
    async fn released(bind: SocketAddr) {
        while std::net::UdpSocket::bind(bind).is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Runs the production reconnect loop with no direct path to the host.
    pub async fn open(
        relay: &Relay,
        key: SecretKey,
        host: EndpointId,
        services: &[(String, SocketAddr)],
        stop: impl Future,
        report: impl Fn(Event),
    ) -> Result<(), &'static str> {
        let dial = || async {
            let endpoint = relay.client(key.clone(), host, None).await;
            let endpoint = endpoint.map_err(|_| "relay unavailable")?;
            let connection = endpoint.connect(endpoint.address()).await;
            Ok(Session {
                connection: connection.map_err(|_| "host unavailable")?,
                endpoint,
                host,
            })
        };
        let session = dial().await?;
        let ports: Vec<(Open, _)> = session.begin(services).await?;
        client::keep(session, ports, dial, stop, report).await
    }
}
