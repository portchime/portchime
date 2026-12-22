//! Pair two protected profiles without sharing either service catalog.

#[cfg(feature = "host")]
mod profile;
#[cfg(all(feature = "host", target_os = "macos"))]
pub use profile::join_with_keychain_prompt;
#[cfg(feature = "host")]
use profile::*;
#[cfg(feature = "host")]
pub use profile::{approve, cancel, invite, join};
#[cfg(feature = "host")]
mod server;
#[cfg(feature = "host")]
pub(crate) use server::Server;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream};
#[cfg(feature = "host")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "host")]
use tokio::net::UnixStream as Admin;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use crate::protocol::pairing::*;
use crate::state::{PEER_CONFLICT, Result};
use crate::transport::pairing::Client;

const CLIENT_STORAGE: &str = "pairing incomplete. The host saved this device, but the client could not save the host. Check client storage and retry with the same profiles and labels";
const INCOMPLETE: &str = "pairing incomplete. The host save is unconfirmed. Check the host and retry with a fresh invitation and the same profiles and labels";
const UNREACHABLE: &str = "invitation not accepted. Could not verify or reach the host. Check the address and whether the invitation is still pending";
const CLAIM_REJECTED: &str = "invitation not accepted. Check the invitation with the host";
const CLIENT_EXPIRED: &str = "invitation expired while waiting for completion. The host save is unconfirmed. Check the host before retrying with the same profiles and labels";
const CLAIM_WAIT: Duration = Duration::from_secs(5);

fn validate(label: &str) -> Result<()> {
    if !(1..=32).contains(&label.len())
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(
            "use 1 to 32 letters, digits, hyphens, underscores, or periods for the local name",
        );
    }
    Ok(())
}

fn close_reason(connection: &Connection) -> Option<Reason> {
    match connection.close_reason()? {
        ConnectionError::ApplicationClosed(close) => Reason::from_code(close.error_code.into()),
        _ => None,
    }
}

fn claim_failure(connection: &Connection) -> &'static str {
    match connection.close_reason() {
        Some(ConnectionError::ApplicationClosed(close))
            if close.error_code == CLAIM_DENIED.into() =>
        {
            CLAIM_REJECTED
        }
        _ => close_reason(connection)
            .unwrap_or(Reason::Disconnected)
            .message(),
    }
}

#[cfg(feature = "host")]
pub(crate) async fn start(
    profile: ClientProfile,
    bind: SocketAddr,
    label: &str,
    invitation: Invitation,
) -> Result<Confirmation> {
    profile
        .state
        .check_peer(invitation.host.as_bytes(), label)?;
    claim(
        profile.key.clone(),
        bind,
        invitation,
        Store::Profile(Box::new(profile), label.to_owned()),
    )
    .await
}

enum Store {
    #[cfg(feature = "host")]
    Profile(Box<ClientProfile>, String),
    #[cfg(feature = "client")]
    Caller(Box<dyn Fn() -> bool + Send>),
}

/// Join from a caller-owned identity. The callback must durably save the checked
/// label and pin before returning true, because the host receives that result.
#[cfg(feature = "client")]
pub async fn join_with_identity(
    key: iroh::SecretKey,
    host: IpAddr,
    label: &str,
    text: &str,
    check: impl FnOnce(iroh::EndpointId) -> bool,
    save: impl Fn(iroh::EndpointId) -> bool + Send + 'static,
) -> Result<Confirmation> {
    validate(label).map_err(|_| INVALID)?;
    let invitation = Invitation::parse(text, host)?;
    let pin = invitation.host;
    if !check(pin) {
        return Err(PEER_CONFLICT);
    }
    let bind = crate::client::source(invitation.address).ok_or(UNREACHABLE)?;
    claim(
        key,
        (bind, 0).into(),
        invitation,
        Store::Caller(Box::new(move || save(pin))),
    )
    .await
}

#[cfg(feature = "client")]
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidInput,
    Expired,
    Unavailable,
    Storage,
    PairingFailed,
}

#[cfg(feature = "client")]
pub fn failure(error: &str) -> Failure {
    match error {
        INVALID | PEER_CONFLICT => Failure::InvalidInput,
        UNREACHABLE => Failure::Unavailable,
        CLIENT_STORAGE => Failure::Storage,
        EXPIRED | CLIENT_EXPIRED => Failure::Expired,
        _ if error == Reason::Expired.message() => Failure::Expired,
        _ => Failure::PairingFailed,
    }
}

async fn claim(
    key: iroh::SecretKey,
    bind: SocketAddr,
    invitation: Invitation,
    store: Store,
) -> Result<Confirmation> {
    let deadline = invitation.deadline;
    if !invitation.live() {
        return Err(EXPIRED);
    }
    timeout_at(deadline, async {
        let (client, connection) =
            Client::connect(key.clone(), bind, invitation.host, invitation.address)
                .await
                .map_err(|_| UNREACHABLE)?;
        let (send, recv) = timeout(CLAIM_WAIT, async {
            let (mut send, mut recv) = connection
                .open_bi()
                .await
                .map_err(|_| claim_failure(&connection))?;
            send.write_all(&invitation.claim[..])
                .await
                .map_err(|_| claim_failure(&connection))?;
            let mut message = [0];
            recv.read_exact(&mut message)
                .await
                .map_err(|_| claim_failure(&connection))?;
            if message != [READY] {
                return Err(INTERRUPTED);
            }
            Ok((send, recv))
        })
        .await
        .map_err(|_| INTERRUPTED)??;
        let code = invitation.comparison(&connection, key.public())?;
        Ok(Confirmation {
            code: display(code),
            deadline,
            side: Side::Guest(Box::new(Guest {
                client: Some(client),
                runtime: tokio::runtime::Handle::current(),
                connection,
                send,
                recv,
                store,
            })),
        })
    })
    .await
    .map_err(|_| EXPIRED)?
}

struct Guest {
    client: Option<Client>,
    runtime: tokio::runtime::Handle,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    store: Store,
}

impl Drop for Guest {
    fn drop(&mut self) {
        // Dropping a stream alone can leave QUIC waiting for the idle timeout.
        // Queue the close synchronously and let the endpoint drain without
        // retaining the profile lock or blocking the caller's runtime.
        if let Some(client) = self.client.take() {
            Reason::Cancelled.close(&self.connection);
            self.runtime.spawn(async move { client.close().await });
        }
    }
}

enum Side {
    #[cfg(feature = "host")]
    Owner(Admin),
    Guest(Box<Guest>),
}

/// A comparison is valid only on this connection. Dropping it closes the
/// owner socket or queues a client cancellation on the original runtime.
/// Await `cancel` before shutting down that runtime to drain the close packet.
pub struct Confirmation {
    code: String,
    deadline: Instant,
    side: Side,
}

impl Confirmation {
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Ends the prompt if the other party cancels, disconnects, or times out.
    pub async fn interrupted(&mut self) -> &'static str {
        tokio::select! {
            biased;
            reason = async {
                match &mut self.side {
                    #[cfg(feature = "host")]
                    Side::Owner(stream) => stream.read_u8().await.ok().and_then(|status| Reason::from_code(status.into())),
                    Side::Guest(guest) => {
                        let _ = guest.recv.read(&mut [0]).await;
                        close_reason(&guest.connection)
                    }
                }
            } => reason.unwrap_or(Reason::Disconnected).message(),
            _ = sleep_until(self.deadline) => {
                match &mut self.side {
                    #[cfg(feature = "host")]
                    Side::Owner(stream) => { let _ = stream.try_write(&[Reason::Expired as u8]); }
                    Side::Guest(guest) => guest.shutdown(Reason::Expired as u32).await,
                }
                EXPIRED
            },
        }
    }

    /// Withdraws an open comparison without reporting a mismatched code.
    pub async fn cancel(self) -> Result<()> {
        self.decide(Err(Reason::Cancelled), std::future::pending())
            .await
    }

    /// Confirms the local comparison and waits for the other device.
    /// Dropping this future after sending approval cannot undo a host commit.
    pub async fn confirm(self, matches: bool) -> Result<()> {
        self.confirm_until(matches, std::future::pending()).await
    }

    /// Withdraws a pending comparison on interruption and flushes the client close.
    pub async fn confirm_until(
        self,
        matches: bool,
        cancelled: impl Future<Output = ()>,
    ) -> Result<()> {
        let decision = if matches {
            Ok(())
        } else {
            Err(Reason::Declined)
        };
        self.decide(decision, cancelled).await
    }

    async fn decide(
        self,
        decision: std::result::Result<(), Reason>,
        cancelled: impl Future<Output = ()>,
    ) -> Result<()> {
        let decision = if Instant::now() >= self.deadline {
            Err(Reason::Expired)
        } else {
            decision
        };
        match self.side {
            #[cfg(feature = "host")]
            Side::Owner(mut stream) => {
                if let Err(reason) = decision {
                    let _ = stream.write_u8(reason as u8).await;
                    return Err(reason.message());
                }
                if stream.write_u8(1).await.is_err() {
                    return Err(stream
                        .read_u8()
                        .await
                        .ok()
                        .and_then(|code| Reason::from_code(code.into()))
                        .unwrap_or(Reason::Disconnected)
                        .message());
                }
                let result = tokio::select! {
                    biased;
                    result = timeout_at(self.deadline + COMPLETION_WAIT, stream.read_u8()) => result,
                    _ = cancelled => return Err(HOST_UNKNOWN),
                };
                match result {
                    Ok(Ok(SAVED)) => (),
                    Ok(Ok(CONFLICT)) => return Err(PEER_CONFLICT),
                    Ok(Ok(status)) if Reason::from_code(status.into()).is_some() => {
                        return Err(terminal_message(status));
                    }
                    Ok(Ok(FAILED)) => return Err(HOST_STORAGE),
                    _ => return Err(HOST_UNKNOWN),
                }
                // Even EOF after SAVED means the host committed. Delivery alone
                // cannot tell the owner whether the client saved its record.
                match timeout(COMPLETION_WAIT + Duration::from_secs(1), stream.read_u8()).await {
                    Ok(Ok(OK)) => Ok(()),
                    Ok(Ok(FAILED)) => Err(CLIENT_FAILURE),
                    Ok(Ok(DELIVERED)) => Err(DELIVERY_ONLY),
                    _ => Err(CLIENT_UNKNOWN),
                }
            }
            Side::Guest(mut guest) => {
                let (result, status) = match decision {
                    Err(reason) => (Err(reason.message()), reason as u32),
                    Ok(()) => tokio::select! {
                        biased;
                        _ = cancelled => (Err(INCOMPLETE), Reason::Cancelled as u32),
                        result = timeout_at(self.deadline, guest.complete()) => match result {
                            // Confirm may already have reached the host. A local
                            // deadline cannot tell us whether the write committed.
                            Err(_) => {
                                #[cfg(all(test, feature = "host"))]
                                deadline::client_expired();
                                (Err(CLIENT_EXPIRED), Reason::Expired as u32)
                            },
                            Ok(Ok(())) => {
                                #[cfg(all(test, feature = "host"))]
                                deadline::record(deadline::Event::ClientSaved);
                                (Ok(()), CLIENT_SAVED)
                            },
                            Ok(Err(CLIENT_STORAGE)) => (Err(CLIENT_STORAGE), CLIENT_FAILED),
                            Ok(Err(error)) => (Err(error), 0),
                        },
                    },
                };
                guest.shutdown(status).await;
                result
            }
        }
    }
}

impl Guest {
    async fn shutdown(&mut self, code: u32) {
        self.connection.close(code.into(), b"");
        if let Some(client) = self.client.take() {
            client.close().await;
        }
    }

    async fn complete(&mut self) -> Result<()> {
        if self.send.write_all(&[CONFIRM]).await.is_err() || self.send.finish().is_err() {
            return Err(close_reason(&self.connection).map_or(INCOMPLETE, Reason::message));
        }
        if !matches!(self.recv.read_to_end(1).await.as_deref(), Ok([COMPLETE])) {
            return Err(close_reason(&self.connection).map_or(INCOMPLETE, Reason::message));
        }
        #[cfg(all(test, feature = "host"))]
        deadline::record(deadline::Event::Received(Instant::now()));
        match &mut self.store {
            #[cfg(feature = "host")]
            Store::Profile(profile, label) => profile
                .state
                .save_peer(self.connection.remote_id().as_bytes(), label)
                .map_err(|_| CLIENT_STORAGE),
            #[cfg(feature = "client")]
            Store::Caller(save) => save().then_some(()).ok_or(CLIENT_STORAGE),
        }
    }
}

#[cfg(all(test, feature = "host"))]
pub(crate) mod deadline {
    use std::sync::Arc;

    use tokio::sync::{Notify, mpsc};

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Event {
        Armed,
        Open,
        ProxyForwarding(bool),
        Confirm,
        Approved,
        Committed,
        OwnerNotified,
        Paused,
        ClientExpired,
        Released,
        Writing,
        Received(Instant),
        ClientSaved,
    }

    #[derive(Clone)]
    pub(crate) struct Probe {
        pub events: mpsc::UnboundedSender<Event>,
        pub release: Option<Arc<Notify>>,
    }

    // Scope observations to the two futures for this invitation. Other
    // pairings in the same test process must neither wait nor signal.
    tokio::task_local!(pub(crate) static PROBE: Probe);

    pub(crate) fn record(event: Event) {
        let _ = PROBE.try_with(|probe| probe.events.send(event).unwrap());
    }

    pub(crate) async fn observe_host<T>(probe: Option<Probe>, serve: impl Future<Output = T>) -> T {
        let Some(probe) = probe else {
            return serve.await;
        };
        let armed = probe.release.is_some();
        PROBE
            .scope(probe, async {
                record(if armed { Event::Armed } else { Event::Open });
                serve.await
            })
            .await
    }

    pub(crate) fn client_expired() {
        record(Event::ClientExpired);
        let _ = PROBE.try_with(|probe| {
            if let Some(release) = &probe.release {
                release.notify_one();
            }
        });
    }

    pub(crate) async fn before_complete() {
        if let Ok(Some(release)) = PROBE.try_with(|probe| probe.release.clone()) {
            record(Event::Paused);
            // Bound the wait on the host runtime even if the client task stalls.
            timeout(Duration::from_secs(5), release.notified())
                .await
                .expect("host timed out waiting for the Complete barrier release");
            record(Event::Released);
        }
    }
}

#[cfg(all(test, feature = "host", feature = "client"))]
mod portable_tests {
    use super::*;
    use crate::transport::pairing::Listener;
    use iroh::SecretKey;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn caller_storage_controls_the_completion_report() {
        timeout(Duration::from_secs(15), async {
            for saved in [false, true] {
                let host = SecretKey::generate();
                let pin = host.public();
                let phone = SecretKey::generate();
                let local = Ipv4Addr::LOCALHOST;
                let mut listener = Listener::bind(host, (local, 0).into()).await.unwrap();
                let invitation = Invitation::issue(pin, listener.address()).unwrap();
                let token = invitation.encode();
                let wrote = Arc::new(AtomicBool::new(false));
                let write = wrote.clone();
                let compare = join_with_identity(
                    phone,
                    local.into(),
                    "mac",
                    &token,
                    move |key| key == pin,
                    move |key| {
                        assert_eq!(key, pin);
                        write.store(true, Ordering::SeqCst);
                        saved
                    },
                );
                let owner = async {
                    let connection = listener.accept().await.unwrap();
                    connection.set_max_concurrent_bi_streams(1u32.into());
                    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                    let mut claim = Claim::default();
                    recv.read_exact(&mut claim[..]).await.unwrap();
                    assert!(invitation.matches(&claim));
                    send.write_all(&[READY]).await.unwrap();
                    (connection, send, recv)
                };
                let (guest, (connection, mut send, mut recv)) = tokio::join!(compare, owner);
                let guest = guest.unwrap();
                let expected = invitation
                    .comparison(&connection, connection.remote_id())
                    .unwrap();
                assert!(guest.code() == display(expected));
                let owner = async {
                    assert_eq!(recv.read_to_end(1).await.unwrap(), [CONFIRM]);
                    assert!(!wrote.load(Ordering::SeqCst));
                    send.write_all(&[COMPLETE]).await.unwrap();
                    send.finish().unwrap();
                    let ConnectionError::ApplicationClosed(close) = connection.closed().await
                    else {
                        panic!("missing completion report")
                    };
                    assert!(wrote.load(Ordering::SeqCst));
                    let code = if saved { CLIENT_SAVED } else { CLIENT_FAILED };
                    assert_eq!(close.error_code, code.into());
                };
                let (result, ()) = tokio::join!(guest.confirm(true), owner);
                assert_eq!(result.is_ok(), saved);
                if !saved {
                    assert_eq!(failure(result.unwrap_err()), Failure::Storage);
                }
                listener.close().await;
            }
        })
        .await
        .unwrap();
    }
}
