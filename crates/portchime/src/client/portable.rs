//! One pinned host and route, with identity and lifetime supplied by the caller.

use super::*;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    InvalidInput,
    Unavailable,
    Revoked,
    DeviceRemoved,
    PortInUse,
    Busy,
}

impl From<&'static str> for Failure {
    fn from(error: &'static str) -> Self {
        match error {
            DENIED => Self::Revoked,
            REMOVED => Self::DeviceRemoved,
            BAD_ROUTE => Self::InvalidInput,
            UNAVAILABLE => Self::PortInUse,
            HOST_FULL | "host busy" => Self::Busy,
            _ => Self::Unavailable,
        }
    }
}

type Outcome<T> = std::result::Result<T, Failure>;

/// Keep one of these per active forward. A relay delivers traffic to only the
/// newest endpoint for each key, so a refresh must reuse the live connection.
pub struct Portable {
    dialer: Dialer,
    operation: tokio::sync::Mutex<()>,
    live: Mutex<Option<(Connection, transport::NetworkChange)>>,
}

impl Portable {
    pub fn new(key: SecretKey, host: EndpointId, reach: Reach) -> Outcome<Self> {
        if key.public() == host {
            return Err(Failure::InvalidInput);
        }
        let bind = match &reach {
            Reach::Direct(remote) if transport::valid_ip(*remote) && remote.port() != 0 => {
                source(*remote).ok_or(Failure::Unavailable)?
            }
            // The relay URL is the only address supplied for this route.
            Reach::Relay(url) if transport::valid_relay(url) => Ipv4Addr::LOCALHOST.into(),
            _ => return Err(Failure::InvalidInput),
        };
        Ok(Self {
            dialer: Dialer {
                key,
                host,
                bind,
                reach,
            },
            operation: tokio::sync::Mutex::new(()),
            live: Mutex::new(None),
        })
    }

    async fn dial(&self) -> Result<Session> {
        // Even a timed-out close must release the old relay registration
        // before another endpoint tries to register the same device key.
        self.live.lock().unwrap().take();
        let session = self.dialer.reconnect().await?;
        *self.live.lock().unwrap() = Some((
            session.connection.clone(),
            session.endpoint.network_change(),
        ));
        Ok(session)
    }

    pub async fn services(&self) -> Outcome<Vec<String>> {
        let entries = if let Ok(_idle) = self.operation.try_lock() {
            let _guard = Clear(self);
            let session = self.dial().await?;
            let result = catalog(&session.connection).await;
            session.close().await;
            result?
        } else {
            let (connection, _) = self.live.lock().unwrap().clone().ok_or(Failure::Busy)?;
            catalog(&connection).await?
        };
        Ok(entries.into_iter().map(|(_, name)| name).collect())
    }

    /// The first Connected event follows authorization and a successful bind.
    /// Await completion after signalling stop before advertising a free port.
    pub async fn open(
        &self,
        name: String,
        port: u16,
        stop: impl Future,
        report: impl Fn(Event),
    ) -> Outcome<()> {
        if port == 0 || !crate::valid_service_name(&name) {
            return Err(Failure::InvalidInput);
        }
        let _busy = self.operation.try_lock().map_err(|_| Failure::Busy)?;
        let _guard = Clear(self);
        let mut stop = pin!(stop);
        let start = async {
            let session = self.dial().await?;
            let listen = (Ipv4Addr::LOCALHOST, port).into();
            match session.begin(&[(name, listen)]).await {
                Ok(ports) => Ok((session, ports)),
                Err(error) => {
                    session.close().await;
                    Err(error)
                }
            }
        };
        let (session, ports) = tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            result = start => result?,
        };
        keep(
            session,
            ports,
            || self.dial(),
            stop,
            |event| {
                if event == Event::Connecting {
                    self.live.lock().unwrap().take();
                }
                report(event);
            },
        )
        .await
        .map_err(Into::into)
    }

    /// Android must signal network changes explicitly. Even when the addresses
    /// look unchanged, a stale path must not wait for the full QUIC timeout.
    pub async fn network_change(&self, available: bool) {
        let live = self.live.lock().unwrap().clone();
        if let Some((connection, network)) = live {
            network.notify().await;
            if available && !responds(&connection).await {
                connection.close(0u32.into(), b"");
            }
        }
    }
}

// Also release the extra endpoint reference if the caller cancels a dial.
struct Clear<'a>(&'a Portable);

impl Drop for Clear<'_> {
    fn drop(&mut self) {
        self.0.live.lock().unwrap().take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const OPEN: Open = Open {
        service: [1; 16],
        grant: [2; 16],
    };

    async fn list(connection: &Connection, entries: &[(Open, String)]) {
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(21).await.unwrap(), session::list(None));
        send.write_all(&session::page(entries)).await.unwrap();
        send.finish().unwrap();
    }

    #[tokio::test]
    async fn refresh_and_network_change_reuse_the_forward_then_stop_releases_the_port() {
        timeout(Duration::from_secs(12), async {
            let local = (Ipv4Addr::LOCALHOST, 0);
            let mac = SecretKey::generate();
            let phone = SecretKey::generate();
            let pin = mac.public();
            let host = Endpoint::bind(mac, phone.public(), Route::Direct(local.into()))
                .await
                .unwrap();
            let TransportAddr::Ip(address) = host.address() else {
                unreachable!()
            };
            let client = Portable::new(phone, pin, address.into()).unwrap();
            let reserved = TcpListener::bind(local).await.unwrap();
            let port = reserved.local_addr().unwrap().port();
            let entries = [(OPEN, "web".to_owned())];
            let attempt = client.open("web".into(), port, std::future::pending::<()>(), |_| {});
            let (result, ()) = tokio::join!(attempt, async {
                let connection = host.accept().await.unwrap();
                list(&connection, &entries).await;
                connection.closed().await;
            });
            assert_eq!(result, Err(Failure::PortInUse));
            drop(reserved);
            for _ in 0..2 {
                let (stop, stopped) = oneshot::channel();
                let ready = tokio::sync::Notify::new();
                let task = client.open("web".into(), port, stopped, |event| {
                    if let Event::Connected { relayed: false } = event {
                        ready.notify_one();
                    }
                });
                let (result, ()) = tokio::join!(task, async {
                    let connection = host.accept().await.unwrap();
                    list(&connection, &entries).await;
                    ready.notified().await;
                    assert!(TcpListener::bind((local.0, port)).await.is_err());
                    let (names, ()) = tokio::join!(client.services(), list(&connection, &entries));
                    assert_eq!(names.unwrap(), ["web"]);
                    tokio::join!(client.network_change(true), list(&connection, &entries));
                    stop.send(()).unwrap();
                });
                result.unwrap();
                drop(Listener::bind((local.0, port).into()).unwrap());
            }
            host.close().await;
        })
        .await
        .unwrap();
    }
}
