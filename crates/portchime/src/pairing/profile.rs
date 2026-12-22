//! Local host administration and desktop profile access.

use super::*;
pub(super) use crate::host::ClientProfile;
use crate::host::admin;
use crate::transport::valid_ip;
use std::io::{Read, Write};
pub(super) use std::os::unix::net::UnixStream;
use std::path::Path;
use zeroize::Zeroizing;

pub(super) const INVITE: u8 = 3;
pub(super) const APPROVE: u8 = 4;
pub(super) const CANCEL: u8 = 5;
pub(super) const OK: u8 = 0;
pub(super) const CONFLICT: u8 = 1;
pub(super) const FAILED: u8 = 2;
pub(super) const SAVED: u8 = 3;
pub(super) const DELIVERED: u8 = 4;
pub(super) const UNKNOWN: u8 = 5;
pub(super) const COMPLETED: u8 = 6;
pub(super) const CLIENT_WRITE_FAILED: u8 = 7;
pub(super) const NOT_ISSUED: u8 = 8;
pub(super) const HOST_WRITE_FAILED: u8 = 9;
pub(super) const COMPLETION_WAIT: Duration = Duration::from_secs(3);
pub(super) const ALREADY_SAVED: &str = "the host already saved this peer. Delivery and client save are unconfirmed. Resume the client and check its result before retrying. No services granted";
pub(super) const BOTH_SAVED: &str = "pairing already completed. The host saved the peer and the client reported saving the host. No services granted";
pub(super) const HOST_STORAGE: &str = "could not save pairing. Check host storage";
pub(super) const HOST_UNKNOWN: &str = "host save status unknown. Check both devices before retrying with the same profiles and labels";
pub(super) const CLIENT_UNKNOWN: &str = "host saved the peer. Delivery and client save are unconfirmed. Resume the client and check its result before retrying. No services granted";
pub(super) const DELIVERY_ONLY: &str = "host saved the peer. Completion delivered, client save unconfirmed. Resume the client and check its result before retrying. No services granted";
pub(super) const CLIENT_FAILURE: &str = "host saved the peer. The client reported a storage failure. Check client storage and retry with the same profiles and labels. No services granted";
pub(super) const UNAVAILABLE: &str =
    "pairing unavailable. Check that the host is running with host and network enabled";
pub(super) const NO_PENDING: &str = "no pending invitation. Request a new invitation";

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

pub(super) fn terminal_message(status: u8) -> &'static str {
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

pub(super) fn asynchronous(stream: UnixStream) -> Result<Admin> {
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
