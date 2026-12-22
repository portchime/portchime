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
