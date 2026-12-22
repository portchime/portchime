//! Owner-only requests on the profile's authenticated Unix socket.

use super::*;
use crate::forward::StopLimits;
use crate::policy::{STOPPED, WRONG_KEY};
use crate::state::{STALE, UNCONFIGURED, UNCONFIRMED, WRONG_BINDING};
use crate::transport::Sessions;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::thread;
use tokio::sync::oneshot;

pub(super) const PREVIEW: u8 = 6;
const GRANT: u8 = 7;
const REVOKE: u8 = 8;
const UNPAIR: u8 = 9;
const APPLY: u8 = 10;
pub(super) const REPORT: u8 = 11;
pub(super) const ALLOW: u8 = 12;
const LIMIT: usize = 16 * 1024 * 1024;
const INTERRUPTED: &str = "local request interrupted. Check host status before retrying";
const INVALID: &str = "invalid local device or service name";
pub(super) const CONFLICT: &str = "loopback address already assigned to a service or forward";
pub(super) const UNAPPLIED: &str = "configuration changed or invalid. The previous catalog remains active. Fix the file and run config apply, or use host stop";

pub(super) struct Listener {
    #[cfg(test)]
    endpoint: crate::transport::SessionClient,
    #[cfg(test)]
    pub(super) runtime: tokio::runtime::Handle,
    forwards: HashMap<SocketAddr, Forward>,
    cancel: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

struct Forward {
    cancel: Option<oneshot::Sender<()>>,
    worker: tokio::task::JoinHandle<Result<()>>,
}

impl Listener {
    fn reap_finished(&mut self) {
        self.forwards
            .retain(|_, forward| !forward.worker.is_finished());
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        for forward in self.forwards.values_mut() {
            forward.cancel.take();
        }
        self.cancel.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn unconfigured_error(error: &'static str) -> &'static str {
    #[cfg(target_os = "macos")]
    if error == identity::KEYCHAIN_DENIED {
        return "Keychain access denied for this build. If you trust it, retry with Host::start_unconfigured_with_keychain_prompt";
    }
    error
}

/// Creates a protected profile before the owner has chosen any services.
pub fn setup_unconfigured(directory: &Path) -> Result<()> {
    initialize(
        directory,
        Path::new(UNCONFIGURED),
        identity::Identity::store,
        identity::load,
    )
    .map_err(unconfigured_error)
}

impl Host {
    /// Opens only a profile that has never had a configuration binding.
    pub fn start_unconfigured(directory: &Path) -> Result<Self> {
        Self::open_profile(directory, None, identity::load, catalog).map_err(unconfigured_error)
    }

    /// Allows macOS to request approval for this build to read an existing
    /// unconfigured identity. The Keychain must already be unlocked.
    #[cfg(target_os = "macos")]
    pub fn start_unconfigured_with_keychain_prompt(directory: &Path) -> Result<Self> {
        Self::open_profile(directory, None, identity::load_with_prompt, catalog)
    }

    /// Commits the first catalog and its canonical path together. Subsequent
    /// starts must supply that path, even if no services are currently in use.
    pub fn activate_first(&mut self, path: &Path) -> Result<()> {
        if self.config.is_some() {
            return Err(WRONG_BINDING);
        }
        let path = path.canonicalize().map_err(|_| CONFIG)?;
        let result = self.apply_catalog(Some(path)).map(drop);
        if result == Err(STOPPED) {
            // Unlike serve(), this caller retains the owner after a failed
            // commit. A socket request must send the error before teardown.
            self.sessions.take();
            self.pairing.stop();
        }
        result
    }

    // The same exclusive owner checks for overlaps and publishes both kinds
    // of change. A target need not be listening when its service is configured.
    pub(super) fn apply_catalog(&mut self, first: Option<PathBuf>) -> Result<usize> {
        let services = match &first {
            Some(path) => catalog(path)?,
            None => catalog(self.config.as_deref().ok_or(UNAPPLIED)?).map_err(|_| UNAPPLIED)?,
        };
        if let Some(sessions) = &mut self.sessions {
            sessions.reap_finished();
            if services
                .values()
                .any(|target| sessions.forwards.contains_key(target))
            {
                return Err(CONFLICT);
            }
        }
        let removed = self.pairing.state.apply(&services, first.as_deref())?;
        if first.is_some() {
            self.config = first;
        }
        self.services = services;
        Ok(removed)
    }

    /// Session and invitation endpoints share the verified identity. The
    /// invitation can exhaust its own budget and close without stopping TCP.
    pub fn enable_sessions(&mut self, address: SocketAddr) -> Result<()> {
        self.enable_sessions_inner(address, None, StopLimits::PRODUCTION)
    }

    /// Also accepts paired devices through a relay, which sees no session contents.
    pub fn enable_sessions_via(
        &mut self,
        address: SocketAddr,
        relay: iroh::RelayUrl,
    ) -> Result<()> {
        self.enable_sessions_inner(address, Some(relay), StopLimits::PRODUCTION)
    }

    #[cfg(test)]
    pub(crate) fn enable_sessions_with_limits(
        &mut self,
        address: SocketAddr,
        limits: StopLimits,
    ) -> Result<()> {
        self.enable_sessions_inner(address, None, limits)
    }

    fn enable_sessions_inner(
        &mut self,
        address: SocketAddr,
        relay: Option<iroh::RelayUrl>,
        limits: StopLimits,
    ) -> Result<()> {
        drop(self.pairing.state.lock()?);
        if self.sessions.is_some() || address.port() == 0 {
            return Err("specify one fixed UDP session port");
        }
        let key = self.pairing.key.clone();
        let policy = self.pairing.state.clone();
        let (cancel, stop) = oneshot::channel();
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    let Ok(listener) = Sessions::bind(key, address, relay).await else {
                        return;
                    };
                    #[cfg(test)]
                    let client = (listener.client(), tokio::runtime::Handle::current());
                    #[cfg(not(test))]
                    let client = ();
                    if ready.send(client).is_ok() {
                        crate::forward::desktop::run(listener, policy, stop, limits).await;
                    }
                });
            })
            .map_err(|_| "could not start session runtime")?;
        let Ok(_client) = started.recv() else {
            let _ = worker.join();
            return Err("requested session address or relay unavailable");
        };
        self.sessions = Some(Listener {
            #[cfg(test)]
            endpoint: _client.0,
            #[cfg(test)]
            runtime: _client.1,
            forwards: HashMap::new(),
            cancel: Some(cancel),
            worker: Some(worker),
        });
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn connect(
        &self,
        peer: iroh::EndpointId,
        route: SocketAddr,
    ) -> Result<iroh::endpoint::Connection> {
        let sessions = self.sessions.as_ref().ok_or(OFFLINE)?;
        // Iroh starts connection tasks on the calling runtime. They must
        // finish with the owner, even when the caller outlives the profile.
        let endpoint = sessions.endpoint.clone();
        let mut pending = tokio::task::JoinSet::new();
        pending.spawn_on(
            async move { endpoint.connect(peer, route).await },
            &sessions.runtime,
        );
        pending
            .join_next()
            .await
            .ok_or(INTERRUPTED)?
            .map_err(|_| INTERRUPTED)?
            .map_err(|_| INTERRUPTED)
    }

    #[cfg(test)]
    pub(super) async fn start_forward(
        &mut self,
        peer: iroh::EndpointId,
        route: SocketAddr,
        selector: crate::forward::Open,
        listen: SocketAddr,
    ) -> Result<()> {
        let sessions = self.sessions.as_mut().ok_or(OFFLINE)?;
        sessions.reap_finished();
        if sessions.forwards.contains_key(&listen)
            || self.services.values().any(|target| *target == listen)
        {
            return Err(CONFLICT);
        }
        let connection = self.connect(peer, route).await?;
        let forward = crate::client::Forward::prepare(connection, peer, selector).await?;
        let sessions = self.sessions.as_mut().ok_or(OFFLINE)?;
        // No detached bind or await between taking the port and recording it.
        // Cancelling preparation can never publish a listener behind the owner.
        let _runtime = sessions.runtime.enter();
        let listener = crate::client::fixed_listener(listen)?;
        let (cancel, stop) = oneshot::channel();
        let worker = sessions.runtime.spawn(forward.run(listener, stop, |_| {}));
        sessions.forwards.insert(
            listen,
            Forward {
                cancel: Some(cancel),
                worker,
            },
        );
        Ok(())
    }

    /// Stops only this listener and waits for its accepted sockets to close.
    #[cfg(test)]
    pub(super) async fn stop_forward(&mut self, listen: SocketAddr) -> Result<bool> {
        let Some(sessions) = &mut self.sessions else {
            return Ok(false);
        };
        let Some(forward) = sessions.forwards.get_mut(&listen) else {
            return Ok(false);
        };
        // Keep the address reserved even if the caller cancels this wait.
        forward.cancel.take();
        let result = (&mut forward.worker).await;
        sessions.forwards.remove(&listen);
        result.map_err(|_| INTERRUPTED)??;
        Ok(true)
    }

    pub(super) fn manage(&mut self, op: u8, mut stream: UnixStream) -> Result<()> {
        let reply = self.execute(op, &mut stream);
        let (code, bytes) = match &reply {
            Ok(bytes) if bytes.len() <= LIMIT => (0, bytes.as_slice()),
            Err(STALE) => (1, &[][..]),
            Err(STOPPED) => (2, &[][..]),
            Err(UNAPPLIED | CONFLICT) => (3, &[][..]),
            Err(WRONG_KEY) => (5, &[][..]),
            Err(UNCONFIRMED) => (6, &[][..]),
            _ => (4, &[][..]),
        };
        let _ = stream
            .write_all(&[code])
            .and_then(|()| stream.write_all(&(bytes.len() as u32).to_be_bytes()))
            .and_then(|()| stream.write_all(bytes));
        if code == 2 {
            return Err(STOPPED);
        }
        Ok(())
    }

    fn execute(&mut self, op: u8, stream: &mut UnixStream) -> Result<Vec<u8>> {
        let policy = self.pairing.state.clone();
        match op {
            REPORT => {
                let transport = if self.sessions.is_some() {
                    "Direct sessions enabled."
                } else {
                    "Service sessions disabled."
                };
                let mut result = format!(
                    "Host running ({} services). {transport}\n",
                    self.services.len()
                );
                if self.unapplied() {
                    result.push_str(UNAPPLIED);
                    result.push('\n');
                }
                result.push_str(&policy.status()?);
                Ok(result.into_bytes())
            }
            APPLY => {
                let removed = self.apply_catalog(None)?;
                Ok(format!("Applied. Removed {removed} grants.").into_bytes())
            }
            _ => {
                let label = field(stream)?;
                if op == UNPAIR {
                    // An earlier pairing vote must not recreate a removed key.
                    self.pairing.stop();
                    return Ok(vec![u8::from(policy.unpair(&label)?)]);
                }
                let name = field(stream)?;
                if op == REVOKE {
                    return Ok(vec![u8::from(policy.revoke(&label, &name)?)]);
                }
                if self.unapplied() {
                    return Err(UNAPPLIED);
                }
                if op == PREVIEW {
                    let (token, target, revision) = policy.preview(&label, &name)?;
                    let mut bytes = token.to_vec();
                    bytes.extend(revision.to_be_bytes());
                    bytes.extend(target.to_string().bytes());
                    Ok(bytes)
                } else {
                    let mut token = [0; 16];
                    let mut key = [0; 32];
                    stream.read_exact(&mut token).map_err(|_| INTERRUPTED)?;
                    if op == ALLOW {
                        policy.allow(&label, &name, token)?;
                        return Ok(Vec::new());
                    }
                    stream.read_exact(&mut key).map_err(|_| INTERRUPTED)?;
                    policy.grant(&label, &name, token, key)?;
                    Ok(Vec::new())
                }
            }
        }
    }
}

fn field(stream: &mut UnixStream) -> Result<String> {
    let mut len = [0];
    stream.read_exact(&mut len).map_err(|_| INTERRUPTED)?;
    let mut bytes = vec![0; len[0] as usize];
    stream.read_exact(&mut bytes).map_err(|_| INTERRUPTED)?;
    String::from_utf8(bytes).map_err(|_| INVALID)
}

fn call(directory: &Path, op: u8, names: &[&str], proof: &[u8]) -> Result<Vec<u8>> {
    let mut request = vec![op];
    for name in names {
        if name.is_empty() {
            return Err(INVALID);
        }
        request.push(name.len().try_into().map_err(|_| INVALID)?);
        request.extend(name.bytes());
    }
    request.extend(proof);
    let mut stream = admin(directory)?;
    let mut header = [0; 5];
    stream
        .write_all(&request)
        .and_then(|()| stream.read_exact(&mut header))
        .map_err(|_| INTERRUPTED)?;
    let [code, a, b, c, d] = header;
    let len = u32::from_be_bytes([a, b, c, d]) as usize;
    match code {
        0 if len <= LIMIT => {
            let mut bytes = vec![0; len];
            stream.read_exact(&mut bytes).map_err(|_| INTERRUPTED)?;
            Ok(bytes)
        }
        1 => Err(STALE),
        2 => Err(STOPPED),
        3 => Err(UNAPPLIED),
        5 => Err(WRONG_KEY),
        6 => Err(UNCONFIRMED),
        _ => Err(INTERRUPTED),
    }
}

pub fn preview(dir: &Path, label: &str, name: &str) -> Result<([u8; 16], SocketAddr, i64)> {
    let bytes = call(dir, PREVIEW, &[label, name], &[])?;
    let (token, rest) = bytes.split_first_chunk().ok_or(INTERRUPTED)?;
    let (revision, rest) = rest.split_first_chunk().ok_or(INTERRUPTED)?;
    let target = std::str::from_utf8(rest)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(INTERRUPTED)?;
    Ok((*token, target, i64::from_be_bytes(*revision)))
}

pub fn grant(dir: &Path, label: &str, name: &str, token: [u8; 16], key: [u8; 32]) -> Result<()> {
    let mut proof = token.to_vec();
    proof.extend(key);
    call(dir, GRANT, &[label, name], &proof).map(drop)
}

/// Approves the exact preview behind this single-use token.
pub fn allow(dir: &Path, label: &str, name: &str, token: [u8; 16]) -> Result<()> {
    call(dir, ALLOW, &[label, name], &token).map(drop)
}

pub fn revoke(dir: &Path, label: &str, name: &str) -> Result<bool> {
    Ok(call(dir, REVOKE, &[label, name], &[])? == [1])
}

pub fn unpair(dir: &Path, label: &str) -> Result<bool> {
    Ok(call(dir, UNPAIR, &[label], &[])? == [1])
}

pub fn apply(dir: &Path) -> Result<String> {
    String::from_utf8(call(dir, APPLY, &[], &[])?).map_err(|_| INTERRUPTED)
}

pub fn report(dir: &Path) -> Result<String> {
    String::from_utf8(call(dir, REPORT, &[], &[])?).map_err(|_| INTERRUPTED)
}

pub fn identity(dir: &Path) -> Result<[u8; 32]> {
    Ok(*ClientProfile::open(dir, false)?.key.public().as_bytes())
}
