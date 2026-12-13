use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

use iroh::{EndpointId, SecretKey};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::*;
use crate::state::State;
use crate::transport::{Error, pairing::Listener};

type Approval = (UnixStream, String);
type Prompt = (Admin, String);

// Retain only the most recent result, without the invitation or peer identity.
// A cancel command can succeed only if it actually stopped a pending invitation.
#[derive(Clone, Copy)]
enum Outcome {
    Withdrawn,
    Ended(Reason),
    Saved(u8),
    Failed,
}

impl Outcome {
    fn status(self) -> u8 {
        match self {
            Self::Withdrawn => Reason::Cancelled as u8,
            Self::Ended(reason) => reason as u8,
            Self::Saved(OK) => COMPLETED,
            Self::Saved(FAILED) => CLIENT_WRITE_FAILED,
            Self::Saved(DELIVERED) => DELIVERED,
            Self::Saved(_) => SAVED,
            Self::Failed => FAILED,
        }
    }
}

pub(crate) struct Server {
    key: SecretKey,
    state: Arc<Mutex<State>>,
    pending: Option<Pending>,
    last: Option<Outcome>,
    #[cfg(test)]
    pub(crate) lifetime: Duration,
}

// Keep the single owner socket responsive to status, stop, and cancel while
// a remote handshake or either terminal is waiting for input.
struct Pending {
    approval: mpsc::Sender<Approval>,
    cancel: oneshot::Sender<()>,
    worker: thread::JoinHandle<Outcome>,
}

impl Server {
    pub fn new(key: SecretKey, state: State) -> Self {
        Self {
            key,
            state: Arc::new(Mutex::new(state)),
            pending: None,
            last: None,
            #[cfg(test)]
            lifetime: LIFETIME,
        }
    }

    pub fn handle(&mut self, op: u8, mut stream: UnixStream) {
        if !matches!(op, INVITE | APPROVE | CANCEL) {
            return;
        }
        let mut buffer = [0; 45];
        let mut len = [0];
        if stream.read_exact(&mut len).is_err() {
            return;
        }
        let Some(arg) = buffer.get_mut(..len[0] as usize) else {
            return;
        };
        if stream.read_exact(arg).is_err() {
            return;
        }
        let Ok(arg) = std::str::from_utf8(arg) else {
            return;
        };
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.cancel.is_closed() || p.worker.is_finished())
        {
            self.stop();
        }
        match op {
            INVITE if self.pending.is_none() => {
                if let Ok(bind) = arg.parse::<IpAddr>() {
                    self.issue(bind, stream);
                    return;
                }
                let _ = stream.write_all(&[FAILED]);
            }
            APPROVE if validate(arg).is_ok() => {
                let Some(pending) = &self.pending else {
                    let status = self.last.map_or(CONFLICT, Outcome::status);
                    let _ = stream.write_all(&[status]);
                    return;
                };
                if let Err(error) = pending.approval.try_send((stream, arg.to_owned())) {
                    let _ = error.into_inner().0.write_all(&[CONFLICT]);
                }
            }
            CANCEL if arg.is_empty() => {
                let status = self.stop();
                let _ = stream.write_all(&[status]);
            }
            _ => {
                let _ = stream.write_all(&[CONFLICT]);
            }
        }
    }

    fn issue(&mut self, bind: IpAddr, stream: UnixStream) {
        let (approval, rx) = mpsc::channel(1);
        #[cfg(test)]
        let lifetime = self.lifetime;
        let (cancel, cancelled) = oneshot::channel();
        let state = self.state.clone();
        let key = self.key.clone();
        let worker = thread::Builder::new().spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return Outcome::Failed;
            };
            runtime.block_on(async move {
                let Ok(mut listener) = Listener::bind(key.clone(), SocketAddr::new(bind, 0)).await
                else {
                    let mut stream = stream;
                    let _ = stream.write_all(&[FAILED]);
                    return Outcome::Failed;
                };
                let Ok(invitation) = Invitation::issue(key.public(), listener.address()) else {
                    return Outcome::Failed;
                };
                #[cfg(test)]
                let invitation = {
                    let mut invitation = invitation;
                    invitation.deadline = Instant::now() + lifetime;
                    invitation
                };
                let outcome = serve(&mut listener, invitation, stream, rx, cancelled, &state).await;
                // Drain the close packet while the runtime can still drive the socket.
                listener.close().await;
                outcome
            })
        });
        if let Ok(worker) = worker {
            self.last = None;
            self.pending = Some(Pending {
                approval,
                cancel,
                worker,
            });
        }
    }

    fn stop(&mut self) -> u8 {
        let Some(pending) = self.pending.take() else {
            return self.last.map_or(CONFLICT, Outcome::status);
        };
        let _ = pending.cancel.send(());
        let outcome = pending.worker.join().unwrap_or(Outcome::Failed);
        self.last = Some(outcome);
        match outcome {
            Outcome::Withdrawn => OK,
            other => other.status(),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Join before releasing SQLite and the directory lock, including on STOP.
        self.stop();
    }
}

async fn serve(
    listener: &mut Listener,
    invitation: Invitation,
    mut stream: UnixStream,
    mut approvals: mpsc::Receiver<Approval>,
    mut cancelled: oneshot::Receiver<()>,
    state: &Mutex<State>,
) -> Outcome {
    if stream
        .write_all(&[OK])
        .and_then(|()| stream.write_all(invitation.encode().as_bytes()))
        .is_err()
    {
        return Outcome::Failed;
    }
    drop(stream);
    let mut waiting = None;
    let mut request = None;
    let comparison = async {
        let winner = wait_for_claim(listener, &invitation, &mut approvals, &mut waiting).await?;
        let active = request.insert(winner);
        listener.stop_accepting().await;
        ceremony(active, &invitation, &mut waiting, approvals).await
    };
    let decision = tokio::select! {
        biased;
        _ = invitation.expired() => Err(Outcome::Ended(Reason::Expired)),
        _ = &mut cancelled => Err(Outcome::Withdrawn),
        result = comparison => result.map_err(Outcome::Ended),
    };
    if let Err(outcome) = decision {
        let reason = match outcome {
            Outcome::Ended(reason) => reason,
            _ => Reason::Cancelled,
        };
        if let Some(request) = request {
            reason.close(&request.connection);
        }
        if let Some((mut owner, _)) = waiting {
            let _ = owner.write_u8(reason as u8).await;
        }
        return outcome;
    }
    let (Some(mut request), Some((mut owner, label))) = (request, waiting) else {
        return Outcome::Failed;
    };
    let result = {
        let Ok(mut state) = state.lock() else {
            return Outcome::Failed;
        };
        if !invitation.live() {
            Err(Reason::Expired as u8)
        } else if request.connection.close_reason().is_some() {
            Err(Reason::Disconnected as u8)
        } else {
            state
                .save_peer(request.connection.remote_id().as_bytes(), &label)
                .map_err(|err| {
                    if err == PEER_CONFLICT {
                        CONFLICT
                    } else {
                        FAILED
                    }
                })
        }
    };
    if let Err(status) = result {
        let reason = Reason::from_code(status.into()).unwrap_or(Reason::Declined);
        reason.close(&request.connection);
        let _ = owner.write_u8(status).await;
        return Outcome::Ended(reason);
    }
    // Neither cancellation nor the invitation deadline can undo this write.
    // Report it before waiting on the peer, even if delivery will fail.
    let _ = owner.write_u8(SAVED).await;
    let status = request.finish(cancelled).await;
    let _ = owner.write_u8(status).await;
    Outcome::Saved(status)
}

// The owner can start approving before a claim. A dead prompt can be replaced
// only until a claimant is selected, after which disconnect consumes the claim.
async fn wait_for_claim(
    listener: &mut Listener,
    invitation: &Invitation,
    approvals: &mut mpsc::Receiver<Approval>,
    waiting: &mut Option<Prompt>,
) -> std::result::Result<Request, Reason> {
    let claim = reserve(listener, invitation);
    tokio::pin!(claim);
    loop {
        tokio::select! {
            biased;
            _ = async { waiting.as_mut().unwrap().0.read_u8().await }, if waiting.is_some() => *waiting = None,
            Some((mut stream, label)) = approvals.recv() => {
                if waiting.is_some() {
                    let _ = stream.write_all(&[CONFLICT]);
                } else {
                    *waiting = Some((asynchronous(stream).map_err(|_| Reason::Disconnected)?, label));
                }
            }
            result = &mut claim => return result.map_err(|_| Reason::Disconnected),
        }
    }
}

struct Request {
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
}

async fn claim(connection: Connection) -> Result<(Request, Claim)> {
    connection.set_max_concurrent_bi_streams(1u32.into());
    let (send, mut recv) = connection.accept_bi().await.map_err(|_| INTERRUPTED)?;
    let mut bytes = Claim::default();
    recv.read_exact(&mut bytes[..])
        .await
        .map_err(|_| INTERRUPTED)?;
    Ok((
        Request {
            connection,
            send,
            recv,
        },
        bytes,
    ))
}

async fn reserve(listener: &mut Listener, invitation: &Invitation) -> Result<Request> {
    let mut attempts = HashMap::<EndpointId, u8>::new();
    let mut claims = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            result = claims.join_next(), if !claims.is_empty() => {
                if let Some(Ok(Ok(Ok((request, bytes))))) = result {
                    // Only this task can move the invitation past Issued.
                    // Dropping the set cancels every other candidate.
                    if invitation.matches(&bytes) {
                        return Ok(request);
                    }
                    request.connection.close(1u32.into(), b"denied");
                }
            }
            result = listener.accept() => {
                let connection = match result {
                    Ok(connection) => connection,
                    Err(Error::Closed) => return Err(INTERRUPTED),
                    Err(_) => continue,
                };
                let count = attempts.entry(connection.remote_id()).or_default();
                if *count >= 3 || claims.len() >= 8 {
                    connection.close(1u32.into(), b"denied");
                    continue;
                }
                *count += 1;
                claims.spawn(timeout(CLAIM_WAIT, claim(connection)));
            }
        }
    }
}

async fn ceremony(
    request: &mut Request,
    invitation: &Invitation,
    waiting: &mut Option<Prompt>,
    mut approvals: mpsc::Receiver<Approval>,
) -> std::result::Result<(), Reason> {
    let Request {
        connection,
        send,
        recv,
    } = request;
    let peer = connection.remote_id();
    let code = invitation
        .comparison(connection, peer)
        .map_err(|_| Reason::Disconnected)?;
    send.write_all(&[READY])
        .await
        .map_err(|_| Reason::Disconnected)?;

    let owner = async {
        if waiting.is_none() {
            let (stream, label) = approvals.recv().await.ok_or(Reason::Disconnected)?;
            *waiting = Some((
                asynchronous(stream).map_err(|_| Reason::Disconnected)?,
                label,
            ));
        }
        let (stream, _) = waiting.as_mut().ok_or(Reason::Disconnected)?;
        approvals.close();
        stream
            .write_u8(OK)
            .await
            .map_err(|_| Reason::Disconnected)?;
        stream
            .write_all(&code)
            .await
            .map_err(|_| Reason::Disconnected)?;
        match stream.read_u8().await {
            Ok(1) => Ok(stream),
            Ok(0) => Err(Reason::Declined),
            Ok(code) => Err(Reason::from_code(code.into()).unwrap_or(Reason::Disconnected)),
            Err(_) => Err(Reason::Disconnected),
        }
    };
    let guest = async {
        if !matches!(recv.read_to_end(1).await.as_deref(), Ok([CONFIRM])) {
            return Err(close_reason(connection).unwrap_or(Reason::Disconnected));
        }
        Ok(())
    };
    let confirmations = async {
        tokio::pin!(owner, guest);
        tokio::select! {
            result = &mut guest => {
                result?;
                owner.await.map(|_| ())
            }
            result = &mut owner => {
                let stream = result?;
                // Closing the owner prompt while the client is still comparing
                // must withdraw even an affirmative response.
                tokio::select! {
                    biased;
                    _ = stream.read_u8() => Err(Reason::Disconnected),
                    result = guest => result,
                }
            }
        }
    };
    tokio::select! {
        biased;
        _ = connection.closed() => Err(close_reason(connection).unwrap_or(Reason::Disconnected)),
        _ = send.stopped() => Err(close_reason(connection).unwrap_or(Reason::Disconnected)),
        result = confirmations => result,
    }
}

impl Request {
    async fn finish(&mut self, cancelled: oneshot::Receiver<()>) -> u8 {
        let mut delivered = false;
        let report = async {
            self.send.write_all(&[COMPLETE]).await.ok()?;
            self.send.finish().ok()?;
            delivered = matches!(self.send.stopped().await, Ok(None));
            match self.connection.closed().await {
                ConnectionError::ApplicationClosed(close)
                    if close.error_code == CLIENT_SAVED.into() =>
                {
                    Some(OK)
                }
                ConnectionError::ApplicationClosed(close)
                    if close.error_code == CLIENT_FAILED.into() =>
                {
                    Some(FAILED)
                }
                _ => None,
            }
        };
        let outcome = tokio::select! {
            result = report => result,
            _ = cancelled => None,
            _ = tokio::time::sleep(COMPLETION_WAIT) => None,
        };
        outcome.unwrap_or(if delivered { DELIVERED } else { UNKNOWN })
    }
}
