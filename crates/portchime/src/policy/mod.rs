//! One lock serializes profile mutations, admission, and promotion.

use std::collections::HashMap;
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use iroh::endpoint::Connection;
use tokio::sync::oneshot;

use crate::forward::Open;
use crate::protocol::session::{FULL, Status, UNPAIRED, page};
use crate::state::{Catalog, PEER_CONFLICT, Preview, Result, STALE, State};

pub(crate) const STOPPED: &str = "the host could not save a change and stopped serving. Check storage, run portchime host stop, start the host without --session, and verify status before repeating the change";
const TEARDOWN: Duration = Duration::from_millis(1500);
const HOST_LIMIT: usize = 128;
const PEER_LIMIT: usize = 32;
// Sessions beyond these serve only control requests. Each CLI invocation opens
// a separate connection, so a device with four forwards can still use List.
const HOST_SESSIONS: usize = 64;
const PEER_SESSIONS: usize = 4;
type Key = [u8; 32];

pub(crate) struct Policy {
    owner: Mutex<Owner>,
    drained: Condvar,
    #[cfg(test)]
    hold: Mutex<Option<DialGate>>,
}

pub(crate) struct Owner {
    pub state: State,
    stopped: bool,
    pending: Option<([u8; 16], Preview)>,
    sessions: HashMap<u64, Connection>,
    streams: HashMap<u64, Work>,
    next: u64,
}

struct Work {
    peer: Key,
    selector: Open,
    active: bool,
    cancel: Option<oneshot::Sender<()>>,
}

impl Work {
    fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

impl Owner {
    pub fn save_peer(&mut self, peer: &Key, label: &str) -> Result<bool> {
        let saved = self.state.save_peer(peer, label);
        if !matches!(saved, Ok(_) | Err(PEER_CONFLICT)) {
            self.stop();
            return Err(STOPPED);
        }
        saved
    }

    fn stop(&mut self) {
        self.stopped = true;
        self.pending = None;
        for work in self.streams.values_mut() {
            work.cancel();
        }
        for (_, connection) in self.sessions.drain() {
            Refusal::Stopped.close(&connection);
        }
    }

    /// Whether a session is among the oldest that can forward. Ask at each
    /// Open rather than at admission. A device that reconnects after a network
    /// change is admitted beside the sessions it lost, which stay registered
    /// until they time out, and it must not remain limited after they end.
    fn can_forward(&self, id: u64, peer: &Key) -> bool {
        let older = self.sessions.iter().filter(|(other, _)| **other < id);
        let same = |(_, c): &(&u64, &Connection)| c.remote_id().as_bytes() == peer;
        older.clone().count() < HOST_SESSIONS && older.filter(same).count() < PEER_SESSIONS
    }

    fn invalidate(&mut self) -> Result<()> {
        for work in self.streams.values_mut() {
            if self.state.authorize(&work.peer, work.selector)?.is_none() {
                work.cancel();
            }
        }
        Ok(())
    }
}

impl Policy {
    pub fn new(state: State) -> Self {
        Self {
            owner: Mutex::new(Owner {
                state,
                stopped: false,
                pending: None,
                sessions: HashMap::new(),
                streams: HashMap::new(),
                next: 0,
            }),
            drained: Condvar::new(),
            #[cfg(test)]
            hold: Mutex::new(None),
        }
    }

    pub fn lock(&self) -> Result<MutexGuard<'_, Owner>> {
        let owner = self.owner.lock().map_err(|_| STOPPED)?;
        if owner.stopped {
            return Err(STOPPED);
        }
        Ok(owner)
    }

    // The prompt cannot hold the administration socket while the owner
    // compares devices. Only the latest preview can survive until confirmation.
    pub fn preview(&self, label: &str, name: &str) -> Result<([u8; 16], SocketAddr, i64)> {
        let mut owner = self.lock()?;
        let preview = owner.state.preview(label, name)?;
        let mut token = [0; 16];
        getrandom::fill(&mut token).map_err(|_| STALE)?;
        owner.pending = Some((token, preview));
        Ok((token, preview.target, preview.revision))
    }

    /// The owner approved this exact preview. Pairing already verified the device.
    pub fn allow(&self, label: &str, name: &str, token: [u8; 16]) -> Result<Open> {
        self.change(|owner| {
            let (issued, preview) = owner.pending.take().ok_or(STALE)?;
            if token != issued {
                return Err(STALE);
            }
            owner.state.grant(label, name, preview)
        })
    }

    pub fn revoke(&self, label: &str, name: &str) -> Result<bool> {
        self.change(|owner| Ok(owner.state.revoke(label, name)?.is_some()))
    }

    pub fn unpair(&self, label: &str) -> Result<bool> {
        self.change(|owner| {
            let Some(peer) = owner.state.unpair(label)? else {
                return Ok(false);
            };
            owner.sessions.retain(|_, connection| {
                if connection.remote_id().as_bytes() == &peer {
                    Refusal::Unpaired.close(connection);
                    return false;
                }
                true
            });
            Ok(true)
        })
    }

    pub fn apply(&self, catalog: &Catalog, first: Option<&std::path::Path>) -> Result<usize> {
        self.change(|owner| match first {
            Some(path) => owner.state.activate_first(path, catalog),
            None => owner.state.activate(catalog),
        })
    }

    // The administration thread is independent of the session runtime. Keep
    // admission closed through COMMIT and cancellation, then release the lock
    // so workers can report teardown even when a TCP reader remains stalled.
    fn change<T>(&self, write: impl FnOnce(&mut Owner) -> Result<T>) -> Result<T> {
        let mut owner = self.lock()?;
        let result = write(&mut owner);
        owner.pending = None;
        if matches!(result, Err(STALE)) {
            return result;
        }
        if result.is_err() || owner.invalidate().is_err() {
            owner.stop();
        }
        let pending = |owner: &mut Owner| owner.streams.values().any(|work| work.cancel.is_none());
        let (mut owner, _) = self
            .drained
            .wait_timeout_while(owner, TEARDOWN, pending)
            .map_err(|_| STOPPED)?;
        if pending(&mut owner) {
            owner.stop();
        }
        if owner.stopped {
            return Err(STOPPED);
        }
        result
    }

    pub fn status(&self) -> Result<String> {
        let owner = self.lock()?;
        let mut report = String::new();
        for device in owner.state.status()? {
            // Separate forwards to the same device can select different paths.
            let (mut direct, mut relayed) = (false, false);
            for connection in owner
                .sessions
                .values()
                .filter(|c| c.remote_id().as_bytes() == &device.peer && c.close_reason().is_none())
            {
                for path in connection.paths().iter().filter(|path| path.is_selected()) {
                    direct |= path.is_ip();
                    relayed |= path.is_relay();
                }
            }
            let path = match (direct, relayed) {
                (true, true) => "Direct and relayed",
                (true, false) => "Direct",
                (false, true) => "Relayed",
                (false, false) => "Disconnected",
            };
            writeln!(
                report,
                "{} ({path}), {} grants",
                device.label,
                device.grants.len()
            )
            .unwrap();
            for (selector, name) in device.grants {
                let mut opening = 0;
                let mut active = 0;
                for work in owner.streams.values().filter(|w| w.selector == selector) {
                    if work.active {
                        active += 1;
                    } else {
                        opening += 1;
                    }
                }
                writeln!(report, "  {name} ({opening} opening, {active} active)").unwrap();
            }
        }
        Ok(report)
    }

    pub fn admit(
        self: &Arc<Self>,
        connection: &Connection,
    ) -> std::result::Result<Session, Refusal> {
        let mut owner = self.lock().map_err(|_| Refusal::Stopped)?;
        let peer = connection.remote_id();
        match owner.state.paired(peer.as_bytes()) {
            Ok(true) => {}
            Ok(false) => return Err(Refusal::Unpaired),
            // Unreadable storage does not mean that the device was removed.
            Err(_) => return Err(Refusal::Stopped),
        }
        let count = owner
            .sessions
            .values()
            .filter(|c| c.remote_id() == peer)
            .count();
        if owner.sessions.len() >= HOST_SESSIONS + 8 || count > PEER_SESSIONS {
            return Err(Refusal::Full);
        }
        // A detached worker can outlive the transport after unpair. Its
        // registration must not remove a later connection at the same address.
        let id = owner.next;
        owner.next += 1;
        owner.sessions.insert(id, connection.clone());
        Ok(Session {
            policy: self.clone(),
            id,
            peer: *peer.as_bytes(),
        })
    }
}

/// Why the host ended or refused a session. A reconnecting device gives up
/// only after `Unpaired`, so nothing temporary may use that code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Unpaired,
    Full,
    Stopped,
}

impl Refusal {
    pub fn close(self, connection: &Connection) {
        let (code, reason) = match self {
            Self::Unpaired => (UNPAIRED, &b"unpaired"[..]),
            Self::Full => (FULL, &b"full"[..]),
            Self::Stopped => (1, &b"stopped"[..]),
        };
        connection.close(code.into(), reason);
    }
}

pub(crate) struct Session {
    policy: Arc<Policy>,
    id: u64,
    peer: Key,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut owner) = self.policy.owner.lock() {
            owner.sessions.remove(&self.id);
        }
    }
}

pub(crate) enum OpenError {
    Status(Status),
    Retired,
}

impl Session {
    fn owner(&self) -> std::result::Result<MutexGuard<'_, Owner>, Status> {
        let owner = self.policy.lock().map_err(|_| Status::Denied)?;
        if !owner.sessions.contains_key(&self.id) {
            return Err(Status::Denied);
        }
        Ok(owner)
    }

    pub fn list(&self, after: Option<[u8; 16]>) -> std::result::Result<Vec<u8>, Status> {
        let owner = self.owner()?;
        let entries = owner
            .state
            .list(&self.peer, after)
            .map_err(|_| Status::Denied)?;
        Ok(page(&entries))
    }

    /// Authorize an Open, then claim the connection's stop-notification entry
    /// and the forwarding slot under one policy lock. The first refusal that
    /// applies wins: Denied, Busy on a session that cannot forward, then Retired
    /// or Busy from `reserve`, and Busy when no slot is free. A retired connection
    /// must refuse as retired even when every slot is taken, because waiting
    /// for a slot there cannot help.
    pub fn open_checked<P>(
        &self,
        selector: Open,
        reserve: impl FnOnce() -> std::result::Result<P, OpenError>,
    ) -> std::result::Result<(Opening, oneshot::Receiver<()>, P), OpenError> {
        let mut owner = self.owner().map_err(OpenError::Status)?;
        let target = owner
            .state
            .authorize(&self.peer, selector)
            .ok()
            .flatten()
            .ok_or(OpenError::Status(Status::Denied))?;
        if !owner.can_forward(self.id, &self.peer) {
            return Err(OpenError::Status(Status::Busy));
        }
        let permit = reserve()?;
        if owner.streams.len() >= HOST_LIMIT
            || owner
                .streams
                .values()
                .filter(|w| w.peer == self.peer)
                .count()
                >= PEER_LIMIT
        {
            drop(permit);
            return Err(OpenError::Status(Status::Busy));
        }
        let id = owner.next;
        owner.next += 1;
        let (cancel, cancelled) = oneshot::channel();
        owner.streams.insert(
            id,
            Work {
                peer: self.peer,
                selector,
                active: false,
                cancel: Some(cancel),
            },
        );
        Ok((
            Opening {
                policy: self.policy.clone(),
                id,
                target,
            },
            cancelled,
            permit,
        ))
    }
}

pub(crate) struct Opening {
    policy: Arc<Policy>,
    id: u64,
    pub target: SocketAddr,
}

impl Opening {
    pub fn promote(&self) -> bool {
        let Ok(mut owner) = self.policy.lock() else {
            return false;
        };
        let Some(work) = owner.streams.get(&self.id) else {
            return false;
        };
        if work.active
            || work.cancel.is_none()
            || owner.state.authorize(&work.peer, work.selector) != Ok(Some(self.target))
        {
            return false;
        }
        owner.streams.get_mut(&self.id).unwrap().active = true;
        true
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        if let Ok(mut owner) = self.policy.owner.lock() {
            owner.streams.remove(&self.id);
            self.policy.drained.notify_all();
        }
    }
}

#[cfg(test)]
struct DialGate {
    connected: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

#[cfg(test)]
impl Policy {
    pub fn hold_next_dial(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (connected, ready) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        *self.hold.lock().unwrap() = Some(DialGate { connected, release });
        (ready, resume)
    }

    pub fn service_id(&self, label: &str, name: &str) -> [u8; 16] {
        self.lock()
            .unwrap()
            .state
            .preview(label, name)
            .unwrap()
            .service
    }

    pub fn fail_revoke_commit(&self) {
        self.lock().unwrap().state.fail_revoke_commit();
    }
}

#[cfg(test)]
impl Opening {
    pub async fn after_connect(&self) {
        let gate = self.policy.hold.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.connected.send(()).unwrap();
            let _ = gate.release.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Profile;

    fn held_worker() -> (tempfile::TempDir, Opening, oneshot::Receiver<()>) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("db");
        std::fs::File::create_new(&path).unwrap();
        let mut state = State::open(&path).unwrap();
        state
            .initialize(
                &root,
                &root.join("services.yaml"),
                &Profile {
                    id: "a".repeat(32),
                    public_key: [1; 32],
                },
            )
            .unwrap();
        let catalog = crate::parse_services("services:\n  code: 127.0.0.1:3773").unwrap();
        state.activate(&catalog).unwrap();
        let peer = [2; 32];
        state.save_peer(&peer, "phone").unwrap();
        let policy = Arc::new(Policy::new(state));
        let (token, target, _) = policy.preview("phone", "code").unwrap();
        let selector = policy.allow("phone", "code", token).unwrap();
        // Keep the registration alive independently of the cancellation
        // signal. A fast real socket close could otherwise hide an early ACK.
        let (cancel, cancelled) = oneshot::channel();
        policy.lock().unwrap().streams.insert(
            0,
            Work {
                peer,
                selector,
                active: false,
                cancel: Some(cancel),
            },
        );
        let opening = Opening {
            policy: policy.clone(),
            id: 0,
            target,
        };
        (dir, opening, cancelled)
    }

    #[test]
    fn teardown_timeout_stops_the_profile_even_after_removal_commits() {
        let (_dir, opening, cancelled) = held_worker();
        let policy = opening.policy.clone();
        let start = std::time::Instant::now();
        assert_eq!(policy.revoke("phone", "code"), Err(STOPPED));
        assert!(start.elapsed() >= TEARDOWN);
        cancelled.blocking_recv().unwrap();
        assert!(!opening.promote());
        drop(opening);
        assert!(matches!(policy.preview("phone", "code"), Err(STOPPED)));
        assert!(matches!(policy.status(), Err(STOPPED)));
    }

    #[test]
    fn a_cancelled_worker_cannot_promote_or_release_the_owner_before_teardown() {
        let (_dir, opening, cancelled) = held_worker();
        let policy = opening.policy.clone();
        let (peer, selector) = {
            let owner = policy.lock().unwrap();
            let work = &owner.streams[&opening.id];
            (work.peer, work.selector)
        };
        let owner = policy.clone();
        let worker = std::thread::spawn(move || owner.revoke("phone", "code"));
        cancelled.blocking_recv().unwrap();
        assert!(!opening.promote());
        assert_eq!(
            policy.lock().unwrap().state.authorize(&peer, selector),
            Ok(None)
        );
        assert!(!worker.is_finished());
        drop(opening);
        assert_eq!(worker.join().unwrap(), Ok(true));
    }
}
