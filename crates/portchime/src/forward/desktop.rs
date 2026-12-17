//! The policy slot covers the whole dial, status reply, and both copy directions.

use super::*;
use crate::policy::{Policy, Session};
use crate::protocol::session::Request;
use crate::transport::Sessions;
use tokio::sync::oneshot;

pub(crate) async fn run(
    mut listener: Sessions,
    policy: Arc<Policy>,
    mut stop: oneshot::Receiver<()>,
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
                let Some(session) = policy.admit(&connection) else {
                    connection.close(1u32.into(), b"denied");
                    continue;
                };
                let session = Arc::new(session);
                connections.spawn(serve_connection(connection, move |stream| {
                    handle(stream, session.clone())
                }));
            }
        }
    }
    connections.shutdown().await;
    listener.close().await;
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
    let (opening, cancelled) = match session.open(selector) {
        Ok(work) => work,
        Err(status) => {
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
            .connect_checked(target, connect, || {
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
