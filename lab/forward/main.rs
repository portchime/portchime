//! Disposable process pair. Only the private controller pipes carry setup data.

mod diagnostic;

use std::io::{ErrorKind, IsTerminal};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    ConnectError, ConnectingError, Connection, ConnectionError, TransportErrorCode, presets,
};
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use portchime::forward::{Error as ForwardError, Listener, Open, SESSION_CREDIT, Service, forward};
use portchime::transport::{Endpoint, Error, Route, negotiated_group};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::{AlertDescription, NamedGroup};
use tokio::io::{AsyncBufReadExt, BufReader, Lines, Stdin};
use tokio::task::JoinSet;
use tokio::time::timeout;

type Input = Lines<BufReader<Stdin>>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SESSION: &[u8] = b"portchime/session/1";

fn check(connection: &Connection, peer: EndpointId) -> Result<()> {
    if connection.remote_id() != peer
        || connection.alpn() != SESSION
        || negotiated_group(connection) != Some(NamedGroup::X25519MLKEM768)
        || !connection
            .paths()
            .iter()
            .any(|p| p.is_selected() && p.is_ip())
    {
        return Err("unexpected session".into());
    }
    Ok(())
}

async fn host(
    input: &mut Input,
    key: SecretKey,
    peer: EndpointId,
    bind: SocketAddr,
    mut selector: Open,
    target: SocketAddr,
) -> Result<()> {
    let catalog = format!("services:\n  web: \"{target}\"");
    let mut service = Arc::new(Service::new(peer, selector, &catalog)?);
    let endpoint = Endpoint::bind(key, peer, Route::Direct(bind)).await?;
    let TransportAddr::Ip(address) = endpoint.address() else {
        return Err("route".into());
    };
    println!("{address}");
    let mut tasks = JoinSet::new();
    let mut rejected = 0u64;
    let mut timeouts = 0u64;
    loop {
        tokio::select! {
            line = input.next_line() => {
                let command = line?.ok_or("missing host command")?;
                if command == "stop" {
                    println!("Rejected {rejected}");
                    break;
                }
                if command == "timeouts" {
                    println!("{timeouts}");
                    continue;
                }
                let grant = command.strip_prefix("replace ").ok_or("host command")?;
                // Replace the entire immutable fixture between connections.
                // No session operation can create or update a grant.
                tasks.shutdown().await;
                selector.grant = grant.parse::<u128>()?.to_be_bytes();
                service = Arc::new(Service::new(peer, selector, &catalog)?);
                println!("Replaced");
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => result?,
            result = endpoint.accept() => match result {
                Ok(connection) => {
                    check(&connection, peer)?;
                    if tasks.len() >= 4 {
                        connection.close(1u32.into(), b"busy");
                        continue;
                    }
                    println!("Direct X25519MLKEM768");
                    let service = service.clone();
                    tasks.spawn(async move { let _ = service.serve(connection).await; });
                }
                Err(Error::TimedOut) => {
                    rejected += 1;
                    timeouts += 1;
                }
                Err(Error::Handshake | Error::WrongPeer | Error::WrongGroup | Error::WrongProtocol) => rejected += 1,
                Err(e) => return Err(e.into()),
            }
        }
    }
    tasks.shutdown().await;
    endpoint.close().await;
    Ok(())
}

async fn reject_handshakes(
    key: &SecretKey,
    peer: EndpointId,
    bind: SocketAddr,
    address: SocketAddr,
) -> Result<()> {
    let hint = TransportAddr::Ip(address);
    let wrong = Endpoint::bind(SecretKey::generate(), peer, Route::Direct(bind)).await?;
    let conn = wrong.connect(hint.clone()).await?;
    if !matches!(
        conn.open_bi().await,
        Err(ConnectionError::ApplicationClosed(_))
    ) || conn.stats().frame_tx.stream != 0
    {
        return Err("unknown client admitted".into());
    }
    wrong.close().await;

    let wrong = Endpoint::bind(
        key.clone(),
        SecretKey::generate().public(),
        Route::Direct(bind),
    )
    .await?;
    if !matches!(wrong.connect(hint.clone()).await, Err(Error::Handshake)) {
        return Err("wrong host control".into());
    }
    wrong.close().await;

    // A timeout would also pass a generic connection failure check. Require
    // the TLS alert for the specific group or protocol under test.
    for (group, protocol, alert) in [
        (
            aws_lc_rs::kx_group::X25519,
            SESSION,
            AlertDescription::HandshakeFailure,
        ),
        (
            aws_lc_rs::kx_group::X25519MLKEM768,
            b"portchime/session/2",
            AlertDescription::NoApplicationProtocol,
        ),
    ] {
        let client = iroh::Endpoint::builder(presets::Empty)
            .secret_key(key.clone())
            .clear_ip_transports()
            .bind_addr(bind)?
            .crypto_provider(Arc::new(CryptoProvider {
                kx_groups: vec![group],
                ..aws_lc_rs::default_provider()
            }))
            .bind()
            .await?;
        let target = EndpointAddr::from_parts(peer, [hint.clone()]);
        let Err(ConnectError::Connecting {
            source:
                ConnectingError::ConnectionError {
                    source: ConnectionError::ConnectionClosed(close),
                    ..
                },
            ..
        }) = client.connect(target, protocol).await
        else {
            return Err("missing TLS alert".into());
        };
        if close.error_code != TransportErrorCode::crypto(alert.into()) {
            return Err("unexpected TLS alert".into());
        }
        client.close().await;
    }
    Ok(())
}

fn request(open: Open) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 32];
    frame.extend(open.service);
    frame.extend(open.grant);
    frame
}

async fn reject(conn: &Connection, request: &[u8], status: u8) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(request).await?;
    send.finish()?;
    if recv.read_to_end(5).await? != [status, 0, 0, 0, 0] {
        return Err("unexpected reply".into());
    }
    Ok(())
}

async fn reject_requests(conn: &Connection, open: Open) -> Result<()> {
    let mut unknown = request(open);
    unknown[5] ^= 1;
    reject(conn, &unknown, 1).await?;
    let mut extra = request(open);
    extra[4] = 33;
    extra.push(0);
    reject(conn, &extra, 2).await?;
    reject(conn, &[2, 255, 255, 255, 255], 2).await
}

#[derive(Default)]
struct Outcomes {
    failed: u64,
    busy: u64,
    interrupted: u64,
}

impl Outcomes {
    fn record(&mut self, result: std::result::Result<(), ForwardError>) {
        if let Err(error) = result {
            self.failed += 1;
            self.busy += u64::from(error == ForwardError::Busy);
            self.interrupted += u64::from(error == ForwardError::Interrupted);
        }
    }
}

async fn client(
    input: &mut Input,
    key: SecretKey,
    peer: EndpointId,
    bind: SocketAddr,
    mut selector: Open,
    address: SocketAddr,
) -> Result<()> {
    timeout(
        Duration::from_secs(30),
        reject_handshakes(&key, peer, bind, address),
    )
    .await??;
    let endpoint = Endpoint::bind(key, peer, Route::Direct(bind)).await?;
    let connect = || endpoint.connect(TransportAddr::Ip(address));
    let mut connection = connect().await?;
    check(&connection, peer)?;
    timeout(
        Duration::from_secs(5),
        reject_requests(&connection, selector),
    )
    .await??;
    let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0).into())?;
    let local = listener.local_addr()?;
    if !local.ip().is_loopback() || local.port() == 0 {
        return Err("loopback".into());
    }
    println!("Direct X25519MLKEM768 {}", local.port());
    let mut tasks = JoinSet::new();
    let mut outcomes = Outcomes::default();
    loop {
        tokio::select! {
            line = input.next_line() => match line?.as_deref() {
                Some("stop") => break,
                Some("busy") => println!("{}", outcomes.busy),
                Some("interrupted") => println!("{}", outcomes.interrupted),
                Some("second") => {
                    // Every connection from this peer shares the forwarding
                    // slots, so a full session must refuse this one as well.
                    let other = connect().await?;
                    check(&other, peer)?;
                    let frame = request(selector);
                    let refused = timeout(Duration::from_secs(5), reject(&other, &frame, 4)).await;
                    other.close(0u32.into(), b"");
                    let busy = matches!(refused, Ok(Ok(())));
                    println!("{}", if busy { "Busy" } else { "Unexpected" });
                }
                Some("drain") => {
                    while let Some(result) = tasks.join_next().await {
                        outcomes.record(result?);
                    }
                    println!("Failed {}", outcomes.failed);
                }
                Some("interrupt") => {
                    connection.close(1u32.into(), b"interrupted");
                    tasks.shutdown().await;
                    println!("Interrupted");
                    let recovery = input.next_line().await?.ok_or("missing recovery")?;
                    let grant = recovery.strip_prefix("recover ").ok_or("recovery command")?;
                    connection = connect().await?;
                    check(&connection, peer)?;
                    timeout(Duration::from_secs(5), reject(&connection, &request(selector), 1)).await??;
                    selector.grant = grant.parse::<u128>()?.to_be_bytes();
                    println!("Direct X25519MLKEM768 {}", local.port());
                }
                _ => return Err("client command".into()),
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                outcomes.record(result?);
            }
            accepted = listener.accept(), if tasks.len() < SESSION_CREDIT as usize => {
                let socket = match accepted {
                    Ok(socket) => socket,
                    Err(e) if matches!(e.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset) => {
                        outcomes.record(Err(ForwardError::Interrupted));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let conn = connection.clone();
                tasks.spawn(async move { forward(&conn, peer, selector, socket).await });
            }
        }
    }
    drop(listener);
    tasks.shutdown().await;
    endpoint.close().await;
    Ok(())
}

async fn run() -> Result<()> {
    if std::io::stdin().is_terminal() || std::io::stdout().is_terminal() {
        return Err("private pipes required".into());
    }
    let key = SecretKey::generate();
    println!("{}", key.public());
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let line = input.next_line().await?.ok_or("missing setup")?;
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    if let ["diagnostic", pin, ip, role] = fields.as_slice() {
        let bind = SocketAddr::new(ip.parse()?, 0);
        return diagnostic::run(input, key, pin.parse()?, bind, role).await;
    }
    let [role, pin, ip, service, grant, address] = fields.as_slice() else {
        return Err("setup".into());
    };
    let bind = SocketAddr::new(ip.parse::<IpAddr>()?, 0);
    let peer = pin.parse()?;
    let selector = Open {
        service: service.parse::<u128>()?.to_be_bytes(),
        grant: grant.parse::<u128>()?.to_be_bytes(),
    };
    let address = address.parse()?;
    match *role {
        "host" => host(&mut input, key, peer, bind, selector, address).await,
        "client" => client(&mut input, key, peer, bind, selector, address).await,
        _ => Err("role".into()),
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> std::process::ExitCode {
    if run().await.is_err() {
        eprintln!("Forward lab failed");
        return std::process::ExitCode::FAILURE;
    }
    println!("Stopped");
    std::process::ExitCode::SUCCESS
}
