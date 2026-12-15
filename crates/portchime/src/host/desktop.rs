//! Owner-only requests on the profile's authenticated Unix socket.

use super::*;
use crate::policy::{STOPPED, WRONG_KEY};
use crate::state::{STALE, UNCONFIRMED};
use crate::transport::Sessions;
use std::net::SocketAddr;
use std::thread;
use tokio::sync::oneshot;

pub(super) const PREVIEW: u8 = 6;
const GRANT: u8 = 7;
const REVOKE: u8 = 8;
const UNPAIR: u8 = 9;
const APPLY: u8 = 10;
pub(super) const REPORT: u8 = 11;
const LIMIT: usize = 16 * 1024 * 1024;
const INTERRUPTED: &str = "local request interrupted. Check host status before retrying";
const INVALID: &str = "invalid local device or service name";
const UNAPPLIED: &str = "configuration changed or invalid. The previous catalog remains active. Fix the file and run config apply, or use host stop";

pub(super) struct Listener {
    cancel: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.cancel.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Host {
    /// Session and invitation endpoints share the verified identity. The
    /// invitation can exhaust its own budget and close without stopping TCP.
    pub fn enable_sessions(&mut self, address: SocketAddr) -> Result<()> {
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
                    let Ok(listener) = Sessions::bind(key, address).await else {
                        return;
                    };
                    if ready.send(()).is_ok() {
                        crate::forward::desktop::run(listener, policy, stop).await;
                    }
                });
            })
            .map_err(|_| "could not start session runtime")?;
        let listener = Listener {
            cancel: Some(cancel),
            worker: Some(worker),
        };
        started
            .recv()
            .map_err(|_| "requested session address unavailable")?;
        self.sessions = Some(listener);
        Ok(())
    }

    pub(super) fn manage(&mut self, op: u8, mut stream: UnixStream) -> Result<()> {
        let reply = self.execute(op, &mut stream);
        let (code, bytes) = match &reply {
            Ok(bytes) if bytes.len() <= LIMIT => (0, bytes.as_slice()),
            Err(STALE) => (1, &[][..]),
            Err(STOPPED) => (2, &[][..]),
            Err(UNAPPLIED) => (3, &[][..]),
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
                if catalog(&self.config).as_ref() != Ok(&self.services) {
                    result.push_str(UNAPPLIED);
                    result.push('\n');
                }
                result.push_str(&policy.status()?);
                Ok(result.into_bytes())
            }
            APPLY => {
                let catalog = catalog(&self.config).map_err(|_| UNAPPLIED)?;
                let removed = policy.apply(&catalog)?;
                self.services = catalog;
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
                if catalog(&self.config).as_ref() != Ok(&self.services) {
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
                    stream
                        .read_exact(&mut token)
                        .and_then(|()| stream.read_exact(&mut key))
                        .map_err(|_| INTERRUPTED)?;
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
