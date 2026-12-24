//! The policy slot covers the whole dial, status reply, and both copy directions.

use super::*;
use crate::policy::{OpenError, Policy, Session};
use crate::protocol::session::Request;
use crate::transport::Sessions;
use tokio::sync::oneshot;

pub(crate) async fn run(
    mut listener: Sessions,
    policy: Arc<Policy>,
    mut stop: oneshot::Receiver<()>,
    limits: StopLimits,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            _ = connections.join_next(), if !connections.is_empty() => (),
            result = listener.accept() => {
                let connection = match result {
                    Ok(connection) => connection,
                    Err(crate::transport::Error::Closed) => break,
                    Err(_) => continue,
                };
                let session = match policy.admit(&connection) {
                    Ok(session) => Arc::new(session),
                    Err(refusal) => {
                        refusal.close(&connection);
                        continue;
                    }
                };
                connections.spawn(serve_connection_with_limits(
                    connection,
                    move |stream| handle(stream, session.clone()),
                    limits,
                ));
            }
        }
    }
    connections.shutdown().await;
    listener.close().await;
}

impl From<Refused> for OpenError {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Retired => Self::Retired,
            Refused::Busy => Self::Status(Status::Busy),
        }
    }
}

async fn handle(mut stream: Stream, session: Arc<Session>) -> Result<(), Error> {
    let request = match timeout(CONTROL, Request::read(&mut stream.recv)).await {
        Ok(Ok(request)) => request,
        Ok(Err(FrameError::Interrupted)) => return Err(Error::Interrupted),
        error => {
            stream.reject(Status::Invalid).await;
            return match error {
                Ok(Err(FrameError::Unsupported)) => Ok(()),
                Err(_) => Err(Error::TimedOut),
                _ => Err(Error::Invalid),
            };
        }
    };
    let selector = match request {
        Request::List(after) => {
            let reply = session
                .list(after)
                .unwrap_or_else(|status| status.encode().to_vec());
            timeout(CONTROL, stream.send.write_all(&reply))
                .await
                .map_err(|_| Error::TimedOut)?
                .map_err(|_| Error::Interrupted)?;
            stream.complete = stream.send.finish().is_ok();
            return Ok(());
        }
        Request::Open(selector) => selector,
    };
    let admit = || stream.budget.try_admit().map_err(OpenError::from);
    let (opening, cancelled, admission) = match session.open_checked(selector, admit) {
        Ok(work) => work,
        Err(OpenError::Retired) => return Err(stream.reject_budget()),
        Err(OpenError::Status(status)) => {
            stream.reject(status).await;
            return Err(if status == Status::Busy {
                Error::Busy
            } else {
                Error::Denied
            });
        }
    };
    // The inner future owns both sockets. Even if the entire connection
    // disappears, it must drop before the registration wakes the owner.
    let registration = &opening;
    #[cfg(test)]
    let dialed = Arc::new(std::sync::Mutex::new(None));
    #[cfg(test)]
    let dialed_ref = dialed.clone();
    #[cfg(test)]
    let leg_record: Arc<std::sync::Mutex<Option<Arc<test_hooks::LegRecord>>>> =
        Arc::new(std::sync::Mutex::new(None));
    #[cfg(test)]
    let leg_record_ref = leg_record.clone();
    let transfer = async move {
        let target = registration.target;
        let connect = async {
            let socket = dial(target).await?;
            #[cfg(test)]
            {
                *dialed_ref.lock().unwrap() = socket.local_addr().ok().zip(socket.peer_addr().ok());
            }
            #[cfg(test)]
            registration.after_connect().await;
            Ok(socket)
        };
        stream
            .connect_admitted(target, connect, admission, || {
                #[cfg(test)]
                if let Some(pair) = *dialed_ref.lock().unwrap() {
                    *leg_record_ref.lock().unwrap() = test_hooks::active_record(pair);
                }
                registration.promote()
            })
            .await
    };
    tokio::select! {
        biased;
        _ = cancelled => {
            #[cfg(test)]
            if let Some(record) = leg_record.lock().unwrap().as_ref() {
                record.on_cancelled();
            }
            Err(Error::Interrupted)
        }
        result = transfer => result,
    }
}
