//! Direct sessions pinned to the host key in a protected client profile.

use std::collections::HashSet;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::{EndpointId, TransportAddr};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::forward::{self, Error, Listener, Open};
use crate::protocol::session::{self, FrameError, ListReply, Status};
use crate::state::Result;
use crate::transport::{Endpoint, Route};

const DENIED: &str = "access denied";
const INVALID: &str = "invalid service list";
const INTERRUPTED: &str = "session interrupted. Check the route and start a new session";
const SESSION_LIMIT: &str = "session limit reached";
const UNAVAILABLE: &str = "requested loopback port unavailable";

/// Where to look for the paired host. The pinned key decides whether it is the host.
#[derive(Clone)]
pub enum Reach {
    Direct(SocketAddr),
    Relay(iroh::RelayUrl),
}

impl From<SocketAddr> for Reach {
    fn from(address: SocketAddr) -> Self {
        Self::Direct(address)
    }
}

pub(crate) struct Session {
    pub endpoint: Endpoint,
    pub connection: Connection,
    pub host: EndpointId,
}

impl Session {
    async fn connect(directory: &Path, label: &str, bind: IpAddr, reach: &Reach) -> Result<Self> {
        if let Reach::Direct(route) = reach
            && (bind.is_ipv4() != route.is_ipv4() || bind.is_loopback() != route.ip().is_loopback())
        {
            return Err(
                "use --bind with a local address matching the route's IP family and loopback scope",
            );
        }
        let (key, host) = crate::host::client_keys(directory, label)?;
        let local = SocketAddr::from((bind, 0));
        let (route, address) = match reach {
            Reach::Direct(route) => (Route::Direct(local), TransportAddr::Ip(*route)),
            Reach::Relay(relay) => (
                Route::Anywhere {
                    bind: (!bind.is_loopback()).then_some(local),
                    relay: relay.clone(),
                },
                TransportAddr::Relay(relay.clone()),
            ),
        };
        let endpoint = Endpoint::bind(key, host, route)
            .await
            .map_err(|_| "could not bind client endpoint or reach the relay")?;
        let connection = endpoint
            .connect(address)
            .await
            .map_err(|_| "could not connect to the paired host. Check the route and pairing")?;
        Ok(Self {
            endpoint,
            connection,
            host,
        })
    }

    async fn begin(&self, selector: Open, listen: SocketAddr) -> Result<(Forward, Listener)> {
        let forward = Forward::prepare(self.connection.clone(), self.host, selector).await?;
        Ok((forward, fixed_listener(listen)?))
    }
}

fn report(error: Error) {
    let _ = match error {
        Error::Denied => writeln!(
            std::io::stderr(),
            "Host refused Open on the active session."
        ),
        Error::SessionLimit => writeln!(
            std::io::stderr(),
            "Session limit reached. Existing transfers can finish before a new session starts."
        ),
        error => writeln!(std::io::stderr(), "error: {error}"),
    };
}

/// Keeps the local port through a lost session, so an application that retries
/// finds it again and no other program can take it. Nothing is replayed. Open
/// application connections close, and each new one gets a new stream. The same
/// grant must still be listed, so a revoked forward ends here.
pub(crate) async fn keep<D: Future<Output = Result<Session>>>(
    mut session: Session,
    mut forward: Forward,
    listener: Listener,
    dial: impl Fn() -> D,
    stop: impl Future,
) -> Result<()> {
    const FIRST: Duration = Duration::from_millis(250);
    let selector = forward.selector;
    let listener = Arc::new(listener);
    tokio::pin!(stop);
    let mut delay = FIRST;
    loop {
        let started = Instant::now();
        let result = forward.run(listener.clone(), stop.as_mut(), report).await;
        session.endpoint.close().await;
        if matches!(result, Ok(()) | Err(DENIED)) {
            return result;
        }
        if started.elapsed() > Duration::from_secs(30) {
            delay = FIRST;
        }
        let _ = writeln!(std::io::stderr(), "Connection lost. Reconnecting.");
        (session, forward) = loop {
            let pause = tokio::time::sleep(delay);
            let attempt = async {
                pause.await;
                let next = dial().await?;
                let forward = Forward::prepare(next.connection.clone(), next.host, selector).await;
                Ok::<_, &str>((next, forward))
            };
            tokio::pin!(attempt);
            let attempt = loop {
                tokio::select! {
                    biased;
                    _ = stop.as_mut() => return Ok(()),
                    result = &mut attempt => break result,
                    // Fail fast so the application keeps its own retry schedule.
                    refused = listener.accept() => drop(refused),
                }
            };
            match attempt {
                Ok((next, Ok(forward))) => break (next, forward),
                Ok((next, Err(error))) => {
                    next.endpoint.close().await;
                    if error == DENIED {
                        return Err(DENIED);
                    }
                }
                Err(_) => {}
            }
            delay = (delay * 2).min(Duration::from_secs(10));
        };
        let _ = writeln!(std::io::stderr(), "Reconnected.");
    }
}

pub(crate) struct Forward {
    connection: Connection,
    host: EndpointId,
    selector: Open,
}

impl Forward {
    pub(crate) async fn prepare(
        connection: Connection,
        host: EndpointId,
        selector: Open,
    ) -> Result<Self> {
        // Avoid advertising a stale listener. Each TCP connection still needs
        // its own host authorization, including connections accepted after List.
        if !catalog(&connection)
            .await?
            .iter()
            .any(|(id, _)| *id == selector)
        {
            return Err(DENIED);
        }
        Ok(Self {
            connection,
            host,
            selector,
        })
    }

    pub(crate) async fn run(
        self,
        listener: impl Into<Arc<Listener>>,
        stop: impl Future,
        report: impl Fn(Error),
    ) -> Result<()> {
        let Self {
            connection,
            host,
            selector,
        } = self;
        tokio::pin!(stop);
        // None once this session has retired.
        let mut listener = Some(listener.into());
        let mut conn_closed = false;
        let mut workers = JoinSet::new();
        let result = loop {
            if listener.is_none() && workers.is_empty() {
                if !conn_closed {
                    tokio::select! {
                        biased;
                        _ = &mut stop => break Ok(()),
                        _ = connection.closed() => {}
                        () = forward::wait_pending_acks(&connection) => {
                            connection.close(forward::SESSION_BUDGET_CODE.into(), b"budget");
                        }
                    }
                }
                break Err(SESSION_LIMIT);
            }
            let retired = tokio::select! {
                biased;
                _ = &mut stop => break Ok(()),
                _ = connection.closed(), if !conn_closed => {
                    conn_closed = true;
                    if listener.is_some() && !forward::is_session_limit_close(&connection) {
                        break Err(INTERRUPTED);
                    }
                    #[cfg(all(test, feature = "desktop"))]
                    forward::test_hooks::on_client_budget_close_observed(connection.stable_id());
                    // Keep polling existing workers so any transfer whose
                    // final bytes and FIN are already buffered in QUIC can
                    // finish writing to a paused local TCP application.
                    true
                }
                Some(result) = workers.join_next(), if !workers.is_empty() => {
                    match result {
                        Err(_) => break Err(INTERRUPTED),
                        Ok(Err(Error::SessionLimit)) => true,
                        Ok(result) => {
                            if let Err(error) = result {
                                report(error);
                                if error == Error::Denied {
                                    break Err(DENIED);
                                }
                            }
                            forward::is_client_retired(&connection)
                        }
                    }
                }
                incoming = async { listener.as_ref().unwrap().accept().await }, if listener.is_some() => {
                    let socket = match incoming {
                        Ok(socket) => socket,
                        Err(error) if error.kind() == ErrorKind::ConnectionAborted => continue,
                        Err(_) => break Err("loopback listener interrupted"),
                    };
                    if workers.len() >= forward::SESSION_CREDIT as usize {
                        drop(socket);
                        continue;
                    }
                    let connection = connection.clone();
                    workers.spawn(async move { forward::forward(&connection, host, selector, socket).await });
                    false
                }
            };
            // Say so as soon as the port closes, even when only
            // acknowledgements remain and the exit may still be far off.
            if retired && listener.take().is_some() {
                report(Error::SessionLimit);
            }
        };
        drop(listener);
        workers.shutdown().await;
        result
    }
}

pub(crate) fn fixed_listener(address: SocketAddr) -> Result<Listener> {
    if address.port() == 0 || !address.ip().is_loopback() || !crate::transport::valid_ip(address) {
        return Err("use a loopback address with a fixed port");
    }
    let listener = Listener::bind(address).map_err(|_| UNAVAILABLE)?;
    if listener.local_addr().map_err(|_| UNAVAILABLE)? != address {
        return Err(UNAVAILABLE);
    }
    Ok(listener)
}

async fn next_page(connection: &Connection, after: Option<[u8; 16]>) -> Result<ListReply> {
    let (mut send, recv) = connection.open_bi().await.map_err(|_| INTERRUPTED)?;
    send.write_all(&session::list(after))
        .await
        .map_err(|_| INTERRUPTED)?;
    send.finish().map_err(|_| INTERRUPTED)?;
    ListReply::read(recv).await.map_err(|err| match err {
        FrameError::Interrupted => INTERRUPTED,
        _ => INVALID,
    })
}

async fn catalog(connection: &Connection) -> Result<Vec<(Open, String)>> {
    const TIMED_OUT: &str = "service list timed out";
    timeout(Duration::from_secs(15), async {
        let mut entries = Vec::new();
        let mut grants = HashSet::new();
        let mut names = HashSet::new();
        let mut after = None;
        // Even the shortest YAML destination needs at least eight bytes
        // including its separator. Bound storage across all pages as well.
        let mut remaining = crate::MAX_CONFIG_BYTES;
        loop {
            let reply = timeout(Duration::from_secs(5), next_page(connection, after))
                .await
                .map_err(|_| TIMED_OUT)??;
            let (page, more) = match reply {
                ListReply::Entries(page, more) => (page, more),
                ListReply::Refused(Status::Denied) => return Err(DENIED),
                ListReply::Refused(Status::Busy) => return Err("host busy"),
                ListReply::Refused(_) => return Err(INVALID),
            };
            for (selector, name) in page {
                remaining = remaining.checked_sub(name.len() + 8).ok_or(INVALID)?;
                if after.is_some_and(|id| id >= selector.service)
                    || !grants.insert(selector.grant)
                    || !names.insert(name.clone())
                {
                    return Err(INVALID);
                }
                after = Some(selector.service);
                entries.push((selector, name));
            }
            if !more {
                return Ok(entries);
            }
        }
    })
    .await
    .map_err(|_| TIMED_OUT)?
}

/// Returns only the services advertised to this client on the supplied route.
pub async fn list(
    directory: &Path,
    label: &str,
    bind: IpAddr,
    reach: impl Into<Reach>,
) -> Result<Vec<(Open, String)>> {
    let session = Session::connect(directory, label, bind, &reach.into()).await?;
    let result = catalog(&session.connection).await;
    session.endpoint.close().await;
    result
}

/// Runs a fixed loopback listener until interrupted, reconnecting when the
/// session is lost. The name selects a grant once, at the start.
pub async fn open(
    directory: &Path,
    label: &str,
    bind: IpAddr,
    reach: impl Into<Reach>,
    name: &str,
    listen: SocketAddr,
) -> Result<()> {
    let reach = reach.into();
    let dial = || Session::connect(directory, label, bind, &reach);
    let session = dial().await?;
    let ready = async {
        let entries = catalog(&session.connection).await?;
        let found = entries.into_iter().find(|(_, n)| n == name);
        session.begin(found.ok_or(DENIED)?.0, listen).await
    }
    .await;
    let (forward, listener) = match ready {
        Ok(ready) => ready,
        Err(error) => {
            session.endpoint.close().await;
            return Err(error);
        }
    };
    let mut stop = signal(SignalKind::interrupt()).map_err(|_| INTERRUPTED)?;
    let mut stdout = std::io::stdout();
    writeln!(stdout, "Listening.")
        .and_then(|()| stdout.flush())
        .map_err(|_| INTERRUPTED)?;
    keep(session, forward, listener, dial, stop.recv()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use socket2::SockRef;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn listener_reuses_exact_port_after_sending_the_first_fin() {
        timeout(Duration::from_secs(5), check_fixed_ports())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn incompatible_bind_is_rejected_before_profile_access() {
        for route in ["[::1]:1234", "192.0.2.2:1234"] {
            let error = Session::connect(
                Path::new(""),
                "unused",
                "127.0.0.1".parse().unwrap(),
                &Reach::Direct(route.parse().unwrap()),
            )
            .await
            .err()
            .unwrap();
            assert!(error.contains("--bind"));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn fixed_listener_respects_wildcard_reservations_without_connecting() {
        // Bind only. No service is exposed on any external interface.
        for (any, ip) in [("0.0.0.0:0", "127.0.0.1"), ("[::]:0", "::1")] {
            let any: SocketAddr = any.parse().unwrap();
            let reserved = if any.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            }
            .unwrap();
            reserved.set_reuseaddr(true).unwrap();
            reserved.bind(any).unwrap();
            let address =
                SocketAddr::new(ip.parse().unwrap(), reserved.local_addr().unwrap().port());
            assert_eq!(fixed_listener(address).unwrap_err(), UNAVAILABLE);
            drop(reserved);
            assert!(fixed_listener(address).is_ok());
        }
    }

    async fn check_fixed_ports() {
        for invalid in ["127.0.0.1:0", "0.0.0.0:80", "[::1%2]:80"] {
            assert!(fixed_listener(invalid.parse().unwrap()).is_err());
        }
        for ip in ["127.0.0.1", "::1"] {
            let reserved = TcpListener::bind((ip, 0)).await.unwrap();
            let address = reserved.local_addr().unwrap();
            assert_eq!(fixed_listener(address).unwrap_err(), UNAVAILABLE);
            drop(reserved);
            let listener = fixed_listener(address).unwrap();
            assert_eq!(fixed_listener(address).unwrap_err(), UNAVAILABLE);
            let mut application = TcpStream::connect(address).await.unwrap();
            let mut accepted = listener.accept().await.unwrap();
            // Use the same orderly finish as a successful forward so that
            // the Portchime side enters TIME_WAIT.
            SockRef::from(&accepted).set_linger(None).unwrap();
            accepted.shutdown().await.unwrap();
            assert_eq!(application.read(&mut [0]).await.unwrap(), 0);
            application.shutdown().await.unwrap();
            assert_eq!(accepted.read(&mut [0]).await.unwrap(), 0);
            drop((application, accepted, listener));
            assert_eq!(
                fixed_listener(address).unwrap().local_addr().unwrap(),
                address
            );
        }
    }

    fn entry(id: u128) -> (Open, String) {
        (
            Open {
                service: id.to_be_bytes(),
                grant: (!id).to_be_bytes(),
            },
            format!("service{id}"),
        )
    }

    async fn reply(host: &Connection, after: Option<[u8; 16]>, payload: Vec<u8>) {
        let (mut send, mut recv) = host.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(21).await.unwrap(), session::list(after));
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
    }

    #[tokio::test]
    async fn list_continues_after_the_last_encoded_entry_and_rechecks_uniqueness() {
        timeout(Duration::from_secs(10), check_pages())
            .await
            .unwrap();
    }

    async fn check_pages() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let peer = a.public();
        let route = Route::Direct("127.0.0.1:0".parse().unwrap());
        let host = Endpoint::bind(a, b.public(), route.clone()).await.unwrap();
        let client = Endpoint::bind(b, peer, route).await.unwrap();
        let (caller, server) = tokio::join!(client.connect(host.address()), host.accept());
        let (caller, server) = (caller.unwrap(), server.unwrap());
        let entries: Vec<_> = (0..500).map(entry).collect();
        let first = session::page(&entries);
        assert!(first.len() <= 16 * 1024 + 5);
        assert_eq!(first.last(), Some(&1));
        let count = u16::from_be_bytes([first[5], first[6]]) as usize;
        let cursor = Some(entries[count - 1].0.service);
        let serve = async {
            reply(&server, None, first).await;
            reply(&server, cursor, session::page(&entries[count..])).await;
        };
        let (result, ()) = tokio::join!(catalog(&caller), serve);
        assert!(result.unwrap() == entries);

        let (first, name) = entry(10);
        for duplicate in [
            entry(9),
            (
                Open {
                    service: first.service,
                    ..entry(11).0
                },
                "other".into(),
            ),
            (
                Open {
                    grant: first.grant,
                    ..entry(11).0
                },
                "other".into(),
            ),
            (entry(11).0, name.clone()),
        ] {
            let mut initial = session::page(&[entry(10)]);
            *initial.last_mut().unwrap() = 1;
            let serve = async {
                reply(&server, None, initial).await;
                reply(&server, Some(first.service), session::page(&[duplicate])).await;
            };
            let (result, ()) = tokio::join!(catalog(&caller), serve);
            assert_eq!(result.err(), Some(INVALID));
        }
        let (result, ()) = tokio::join!(
            catalog(&caller),
            reply(&server, None, Status::Denied.encode().to_vec())
        );
        assert_eq!(result.err(), Some(DENIED));

        // Only the current handle may reach the bind step. A live listener
        // makes that step observable without starting a forward.
        let session = Session {
            endpoint: client,
            connection: caller,
            host: peer,
        };
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let current = entry(12).0;
        let stale = Open {
            grant: entry(11).0.grant,
            ..current
        };
        for (selector, expected) in [(stale, DENIED), (current, UNAVAILABLE)] {
            let (result, ()) = tokio::join!(
                session.begin(selector, occupied.local_addr().unwrap()),
                reply(&server, None, session::page(&[entry(12)]))
            );
            assert_eq!(result.err(), Some(expected));
        }
    }
}
