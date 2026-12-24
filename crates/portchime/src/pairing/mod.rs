//! Pair two protected profiles without sharing either service catalog.

mod server;
pub(crate) use server::Server;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream as Admin;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::host::{ClientProfile, admin};
use crate::protocol::pairing::*;
use crate::state::{PEER_CONFLICT, Result};
use crate::transport::{pairing::Client, valid_ip};

const INVITE: u8 = 3;
const APPROVE: u8 = 4;
const CANCEL: u8 = 5;
const OK: u8 = 0;
const CONFLICT: u8 = 1;
const FAILED: u8 = 2;
const SAVED: u8 = 3;
const DELIVERED: u8 = 4;
const UNKNOWN: u8 = 5;
const COMPLETED: u8 = 6;
const CLIENT_WRITE_FAILED: u8 = 7;
const NOT_ISSUED: u8 = 8;
const HOST_WRITE_FAILED: u8 = 9;
const COMPLETION_WAIT: Duration = Duration::from_secs(3);
const ALREADY_SAVED: &str = "the host already saved this peer. Delivery and client save are unconfirmed. Resume the client and check its result before retrying. No services granted";
const BOTH_SAVED: &str = "pairing already completed. The host saved the peer and the client reported saving the host. No services granted";
const HOST_STORAGE: &str = "could not save pairing. Check host storage";
const HOST_UNKNOWN: &str = "host save status unknown. Check both devices before retrying with the same profiles and labels";
const CLIENT_UNKNOWN: &str = "host saved the peer. Delivery and client save are unconfirmed. Resume the client and check its result before retrying. No services granted";
const DELIVERY_ONLY: &str = "host saved the peer. Completion delivered, client save unconfirmed. Resume the client and check its result before retrying. No services granted";
const CLIENT_FAILURE: &str = "host saved the peer. The client reported a storage failure. Check client storage and retry with the same profiles and labels. No services granted";
const CLIENT_STORAGE: &str = "pairing incomplete. The host saved this device, but the client could not save the host. Check client storage and retry with the same profiles and labels";
const UNAVAILABLE: &str =
    "pairing unavailable. Check that the host is running with host and network enabled";
const NO_PENDING: &str = "no pending invitation. Request a new invitation";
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

fn request(dir: &Path, op: u8, arg: &str) -> Result<UnixStream> {
    let mut stream = admin(dir)?;
    stream
        .write_all(&[op, arg.len() as u8])
        .and_then(|()| stream.write_all(arg.as_bytes()))
        .map_err(|_| UNAVAILABLE)?;
    Ok(stream)
}

/// Returns a single-use secret for display on the owner's private terminal.
pub fn invite(dir: &Path, bind: IpAddr) -> Result<Zeroizing<String>> {
    let mut stream = request(dir, INVITE, &bind.to_string())?;
    let mut status = [0];
    stream.read_exact(&mut status).map_err(|_| UNAVAILABLE)?;
    match status[0] {
        CONFLICT => return Err("invitation already pending. Run 'pair cancel' to start over"),
        OK => (),
        _ => return Err("could not issue invitation. Check the local address"),
    }
    let mut token = Zeroizing::new([0; TOKEN_LEN]);
    stream.read_exact(&mut token[..]).map_err(|_| UNAVAILABLE)?;
    Ok(Zeroizing::new(
        std::str::from_utf8(&token[..])
            .map_err(|_| UNAVAILABLE)?
            .to_owned(),
    ))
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

fn terminal_message(status: u8) -> &'static str {
    match status {
        NOT_ISSUED => NO_PENDING,
        SAVED => ALREADY_SAVED,
        DELIVERED => {
            "the host already saved this peer. Completion delivered, client save unconfirmed. Resume the client and check its result before retrying. No services granted"
        }
        CLIENT_WRITE_FAILED => {
            "the host already saved this peer. The client reported a storage failure. Check storage and retry with the same profiles and labels. No services granted"
        }
        COMPLETED => BOTH_SAVED,
        HOST_WRITE_FAILED => HOST_STORAGE,
        FAILED => HOST_UNKNOWN,
        _ => Reason::from_code(status.into()).map_or(NO_PENDING, Reason::message),
    }
}

/// Cancels the current invitation and waits for its listener to stop.
pub fn cancel(dir: &Path) -> Result<()> {
    let mut stream = request(dir, CANCEL, "")?;
    let mut response = [0];
    stream.read_exact(&mut response).map_err(|_| UNAVAILABLE)?;
    match response[0] {
        OK => Ok(()),
        status => Err(terminal_message(status)),
    }
}

fn asynchronous(stream: UnixStream) -> Result<Admin> {
    stream.set_nonblocking(true).map_err(|_| UNAVAILABLE)?;
    Admin::from_std(stream).map_err(|_| UNAVAILABLE)
}

/// Waits for the sole claimant. The local label is never sent to the other device.
pub async fn approve(dir: &Path, label: &str) -> Result<Confirmation> {
    validate(label)?;
    let mut stream = asynchronous(request(dir, APPROVE, label)?)?;
    let deadline = Instant::now() + LIFETIME;
    let mut code = [0; 4];
    timeout_at(deadline, async {
        match stream.read_u8().await.map_err(|_| INTERRUPTED)? {
            OK => (),
            CONFLICT => {
                return Err(
                    "no pending invitation or approval already in progress. Check the host",
                );
            }
            status => return Err(terminal_message(status)),
        }
        stream
            .read_exact(&mut code)
            .await
            .map_err(|_| INTERRUPTED)?;
        Ok(())
    })
    .await
    .map_err(|_| EXPIRED)??;
    Ok(Confirmation {
        code: display(code),
        deadline,
        side: Side::Owner(stream),
    })
}

/// Pins the host and route before sending a claim. Creating a profile is explicit
/// because a lost or locked key must never be replaced on a retry.
pub async fn join(
    dir: &Path,
    create_profile: bool,
    bind: IpAddr,
    host: IpAddr,
    label: &str,
    invitation: &str,
) -> Result<Confirmation> {
    begin(bind, host, label, invitation, || {
        ClientProfile::open(dir, create_profile)
    })
    .await
}

/// Allows macOS to prompt for an existing client's key. This path cannot create a profile.
#[cfg(target_os = "macos")]
pub async fn join_with_keychain_prompt(
    dir: &Path,
    bind: IpAddr,
    host: IpAddr,
    label: &str,
    invitation: &str,
) -> Result<Confirmation> {
    begin(bind, host, label, invitation, || {
        ClientProfile::retry_with_prompt(dir)
    })
    .await
}

async fn begin(
    bind: IpAddr,
    host: IpAddr,
    label: &str,
    invitation: &str,
    load: impl FnOnce() -> Result<ClientProfile>,
) -> Result<Confirmation> {
    validate(label)?;
    let invitation = Invitation::parse(invitation, host)?;
    let bind = SocketAddr::new(bind, 0);
    if !valid_ip(bind) || bind.is_ipv4() != host.is_ipv4() {
        return Err(INVALID);
    }
    let profile = load()?;
    start(profile, bind, label, invitation).await
}

pub(crate) async fn start(
    profile: ClientProfile,
    bind: SocketAddr,
    label: &str,
    invitation: Invitation,
) -> Result<Confirmation> {
    profile
        .state
        .check_peer(invitation.host.as_bytes(), label)?;
    let deadline = invitation.deadline;
    if !invitation.live() {
        return Err(EXPIRED);
    }
    timeout_at(deadline, async {
        let (client, connection) = Client::connect(
            profile.key.clone(),
            bind,
            invitation.host,
            invitation.address,
        )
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
        let code = invitation.comparison(&connection, profile.key.public())?;
        Ok(Confirmation {
            code: display(code),
            deadline,
            side: Side::Guest(Box::new(Guest {
                client: Some(client),
                runtime: tokio::runtime::Handle::current(),
                connection,
                send,
                recv,
                profile,
                label: label.to_owned(),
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
    profile: ClientProfile,
    label: String,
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
                    Side::Owner(stream) => stream.read_u8().await.ok().and_then(|status| Reason::from_code(status.into())),
                    Side::Guest(guest) => {
                        let _ = guest.recv.read(&mut [0]).await;
                        close_reason(&guest.connection)
                    }
                }
            } => reason.unwrap_or(Reason::Disconnected).message(),
            _ = sleep_until(self.deadline) => {
                match &mut self.side {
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
                                #[cfg(test)]
                                deadline::client_expired();
                                (Err(CLIENT_EXPIRED), Reason::Expired as u32)
                            },
                            Ok(Ok(())) => {
                                #[cfg(test)]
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
        #[cfg(test)]
        deadline::record(deadline::Event::Received(Instant::now()));
        self.profile
            .state
            .save_peer(self.connection.remote_id().as_bytes(), &self.label)
            .map_err(|_| CLIENT_STORAGE)
    }
}

#[cfg(test)]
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
