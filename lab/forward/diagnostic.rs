//! Measure the admitted transport without session framing or either TCP leg.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{EndpointId, SecretKey, TransportAddr};
use portchime::transport::{Endpoint, Route};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use super::{Input, Result, check};

const SIZE: usize = 64 << 20;
const CHUNK: usize = 16 << 10;
const DEADLINE: Duration = Duration::from_secs(15);

async fn send(tx: &mut SendStream, bytes: &[u8]) -> Result<()> {
    for chunk in bytes.chunks(CHUNK) {
        tx.write_all(chunk).await?;
    }
    tx.finish()?;
    Ok(())
}

async fn receive(rx: &mut RecvStream, bytes: &mut [u8]) -> Result<()> {
    for chunk in bytes.chunks_mut(CHUNK) {
        rx.read_exact(chunk).await?;
    }
    if rx.read(&mut [0]).await?.is_some() {
        return Err("extra bytes".into());
    }
    Ok(())
}

async fn host(conn: &Connection, payload: &[u8], received: &mut [u8], upload: bool) -> Result<()> {
    let (mut tx, mut rx) = conn.accept_bi().await?;
    let mut op = [0];
    rx.read_exact(&mut op).await?;
    if op != [u8::from(upload)] {
        return Err("unexpected direction".into());
    }
    if upload {
        receive(&mut rx, received).await?;
        tx.write_all(b"received\n").await?;
        if received != payload {
            return Err("upload mismatch".into());
        }
        send(&mut tx, b"verified\n").await?;
    } else {
        receive(&mut rx, &mut []).await?;
        send(&mut tx, payload).await?;
    }
    Ok(())
}

async fn client(
    conn: &Connection,
    payload: &[u8],
    received: &mut [u8],
    upload: bool,
) -> Result<f64> {
    let start = Instant::now();
    let (mut tx, mut rx) = conn.open_bi().await?;
    tx.write_all(&[u8::from(upload)]).await?;
    let elapsed = if upload {
        send(&mut tx, payload).await?;
        let mut receipt = [0; 9];
        rx.read_exact(&mut receipt).await?;
        let elapsed = start.elapsed();
        if &receipt != b"received\n" || rx.read_to_end(9).await? != b"verified\n" {
            return Err("upload receipt".into());
        }
        elapsed
    } else {
        tx.finish()?;
        receive(&mut rx, received).await?;
        let elapsed = start.elapsed();
        if received != payload {
            return Err("download mismatch".into());
        }
        elapsed
    };
    Ok(64.0 / elapsed.as_secs_f64())
}

pub(super) async fn run(
    input: Input,
    key: SecretKey,
    peer: EndpointId,
    bind: SocketAddr,
    role: &str,
) -> Result<()> {
    // Both controllers supply the same fixture bytes locally before timing.
    let mut payload = vec![0; SIZE];
    input.into_inner().read_exact(&mut payload).await?;
    let mut received = vec![0; SIZE];
    let endpoint = Endpoint::bind(key, peer, Route::Direct(bind)).await?;
    let serving = role == "host";
    let conn = if serving {
        let TransportAddr::Ip(address) = endpoint.address() else {
            return Err("route".into());
        };
        println!("{address}");
        timeout(Duration::from_secs(30), endpoint.accept()).await??
    } else {
        endpoint.connect(TransportAddr::Ip(role.parse()?)).await?
    };
    check(&conn, peer)?;
    for upload in [false, true] {
        for run in 0..=5 {
            if serving {
                timeout(DEADLINE, host(&conn, &payload, &mut received, upload)).await??;
            } else {
                let rate =
                    timeout(DEADLINE, client(&conn, &payload, &mut received, upload)).await??;
                if run != 0 {
                    println!("{rate:.6}");
                }
            }
        }
    }
    if serving {
        timeout(DEADLINE, conn.closed()).await?;
    } else {
        conn.close(0u32.into(), b"");
    }
    endpoint.close().await;
    Ok(())
}
