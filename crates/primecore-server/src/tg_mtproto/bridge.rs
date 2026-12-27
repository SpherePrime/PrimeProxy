use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::handshake::CryptoCtx;
use super::splitter::MsgSplitter;
use super::ws_conn::{WsReader, WsWriter};
use super::TunnelStats;

const READ_CHUNK: usize = 64 * 1024;

pub async fn bridge_ws(
    client: TcpStream,
    mut reader: WsReader,
    writer: WsWriter,
    ctx: CryptoCtx,
    mut splitter: Option<MsgSplitter>,
    stats: Arc<TunnelStats>,
    phone: Option<std::net::IpAddr>,
) -> bool {
    let (mut client_read, mut client_write) = client.into_split();
    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ctx;
    let up_stats = stats.clone();
    let up_writer = writer.clone();

    let upstream = async move {
        let mut buffer = vec![0_u8; READ_CHUNK];
        loop {
            let read = match client_read.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    if let Some(tail) = splitter.as_mut().and_then(MsgSplitter::flush) {
                        let _ = up_writer.send(&tail).await;
                    }
                    break;
                }
                Ok(read) => read,
            };
            up_stats.bytes_up.fetch_add(read as u64, Ordering::Relaxed);
            let plain = clt_dec.update(&buffer[..read]);
            let cipher = tg_enc.update(&plain);
            let sent = match splitter.as_mut() {
                Some(splitter) => {
                    let parts = splitter.split(&cipher, &plain);
                    match parts.len() {
                        0 => Ok(()),
                        1 => up_writer.send(&parts[0]).await,
                        _ => up_writer.send_many(&parts).await,
                    }
                }
                None => up_writer.send(&cipher).await,
            };
            if sent.is_err() {
                break;
            }
        }
    };

    let mut replied = false;
    let downstream = async {
        loop {
            let data = if phone.is_some() && !replied {
                tokio::time::timeout(super::PHONE_REPLY_TIMEOUT, reader.recv()).await.ok().and_then(Result::ok).flatten()
            } else {
                reader.recv().await.ok().flatten()
            };
            let Some(data) = data else { break };
            stats.bytes_down.fetch_add(data.len() as u64, Ordering::Relaxed);
            let plain = tg_dec.update(&data);
            let cipher = clt_enc.update(&plain);
            if client_write.write_all(&cipher).await.is_err() {
                break;
            }
            if let Some(ip) = phone.filter(|_| !replied && !cipher.is_empty()) {
                stats.track_device(ip, super::PhoneStage::Forwarding, 1);
                stats.phone_active.fetch_add(1, Ordering::Relaxed);
                replied = true;
            }
        }
        let _ = client_write.shutdown().await;
    };

    tokio::select! {
        () = upstream => {}
        () = downstream => {}
    }
    if let Some(ip) = phone.filter(|_| replied) {
        stats.track_device(ip, super::PhoneStage::Disconnected, -1);
        stats.phone_active.fetch_sub(1, Ordering::Relaxed);
    }
    writer.close().await;
    replied
}

pub async fn bridge_tcp(client: TcpStream, remote: TcpStream, ctx: CryptoCtx, stats: Arc<TunnelStats>, phone: Option<std::net::IpAddr>) -> bool {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut remote_read, mut remote_write) = remote.into_split();
    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ctx;
    let up_stats = stats.clone();

    let upstream = async move {
        let mut buffer = vec![0_u8; READ_CHUNK];
        while let Ok(read) = client_read.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            up_stats.bytes_up.fetch_add(read as u64, Ordering::Relaxed);
            let cipher = tg_enc.update(&clt_dec.update(&buffer[..read]));
            if remote_write.write_all(&cipher).await.is_err() {
                break;
            }
        }
        let _ = remote_write.shutdown().await;
    };

    let mut replied = false;
    let downstream = async {
        let mut buffer = vec![0_u8; READ_CHUNK];
        loop {
            let read = if phone.is_some() && !replied {
                tokio::time::timeout(super::PHONE_REPLY_TIMEOUT, remote_read.read(&mut buffer)).await.ok().and_then(Result::ok)
            } else {
                remote_read.read(&mut buffer).await.ok()
            };
            let Some(read) = read else { break };
            if read == 0 {
                break;
            }
            stats.bytes_down.fetch_add(read as u64, Ordering::Relaxed);
            let cipher = clt_enc.update(&tg_dec.update(&buffer[..read]));
            if client_write.write_all(&cipher).await.is_err() {
                break;
            }
            if let Some(ip) = phone.filter(|_| !replied && !cipher.is_empty()) {
                stats.track_device(ip, super::PhoneStage::Forwarding, 1);
                stats.phone_active.fetch_add(1, Ordering::Relaxed);
                replied = true;
            }
        }
        let _ = client_write.shutdown().await;
    };

    tokio::select! {
        () = upstream => {}
        () = downstream => {}
    }
    if let Some(ip) = phone.filter(|_| replied) {
        stats.track_device(ip, super::PhoneStage::Disconnected, -1);
        stats.phone_active.fetch_sub(1, Ordering::Relaxed);
    }
    replied
}
