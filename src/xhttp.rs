//! XHTTP "stream-one" transport (as in Xray-core): each proxied connection is
//! one HTTP/2 POST, and many of them share a single REALITY connection. A
//! censor therefore sees one long TLS connection instead of a burst of them.

use crate::reality::Session;
use crate::server::Server;
use crate::stream::{Reader, TlsReader, TlsWriter, Writer};
use crate::{relay, vless};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use http::{Method, Request, Response, StatusCode};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinSet;

const BUFFER: usize = 64 * 1024;
const MAX_STREAMS: u32 = 128;
/// A connection with no open request is closed after this long.
const IDLE: Duration = Duration::from_secs(300);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Accepted `x_padding` length, the Xray default.
const PADDING: std::ops::RangeInclusive<usize> = 100..=1000;

/// Moves bytes between the TLS session and the pipe HTTP/2 runs over.
pub async fn pump(mut reader: TlsReader, mut writer: TlsWriter, pipe: DuplexStream, first: Vec<u8>) -> Result<()> {
    let (mut from_h2, mut to_h2) = tokio::io::split(pipe);
    let inbound = async {
        to_h2.write_all(&first).await?;
        while let Some(data) = reader.read().await? {
            to_h2.write_all(data).await?;
        }
        to_h2.shutdown().await?;
        anyhow::Ok(())
    };
    let outbound = async {
        let mut buf = vec![0u8; BUFFER];
        loop {
            let n = from_h2.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            writer.write(&buf[..n]).await?;
        }
        writer.close_notify().await?;
        anyhow::Ok(())
    };
    tokio::try_join!(inbound, outbound)?;
    Ok(())
}

pub async fn serve(server: Arc<Server>, session: Session, first: Vec<u8>) -> Result<()> {
    let (pipe, h2_side) = tokio::io::duplex(BUFFER);
    let pump = pump(session.reader, session.writer, pipe, first);
    let http = async move {
        let mut builder = h2::server::Builder::new();
        builder
            .max_concurrent_streams(MAX_STREAMS)
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .max_header_list_size(16 * 1024);
        let mut connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, builder.handshake::<_, Bytes>(h2_side))
            .await
            .context("HTTP/2 handshake timeout")??;
        // Dropping the set cancels every request when the connection ends.
        let mut requests = JoinSet::new();
        loop {
            tokio::select! {
                accepted = connection.accept() => {
                    let Some(accepted) = accepted else { break };
                    let (request, respond) = accepted?;
                    let server = server.clone();
                    requests.spawn(async move {
                        if let Err(e) = handle(server, request, respond).await {
                            crate::log_debug!("xhttp: {e:#}");
                        }
                    });
                }
                Some(_) = requests.join_next() => {}
                _ = tokio::time::sleep(IDLE), if requests.is_empty() => break,
            }
        }
        anyhow::Ok(())
    };
    tokio::pin!(pump, http);
    tokio::select! {
        r = &mut pump => r,
        r = &mut http => r,
    }
}

fn refuse(respond: &mut SendResponse<Bytes>, status: StatusCode) -> Result<()> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    respond.send_response(response, true)?;
    Ok(())
}

/// Length of the `x_padding` value the client hides in the Referer header.
fn padding_length(request: &Request<RecvStream>) -> usize {
    let referer = request
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let query = referer.split_once('?').map_or("", |(_, q)| q);
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix("x_padding="))
        .map_or(0, str::len)
}

async fn handle(server: Arc<Server>, request: Request<RecvStream>, mut respond: SendResponse<Bytes>) -> Result<()> {
    if request.method() != Method::POST || !request.uri().path().starts_with(&server.xhttp_path) {
        return refuse(&mut respond, StatusCode::NOT_FOUND);
    }
    if !PADDING.contains(&padding_length(&request)) {
        return refuse(&mut respond, StatusCode::BAD_REQUEST);
    }
    let mut random = [0u8; 2];
    let _ = getrandom::fill(&mut random);
    let span = PADDING.end() - PADDING.start() + 1;
    let padding = PADDING.start() + u16::from_le_bytes(random) as usize % span;
    let response = Response::builder()
        .status(StatusCode::OK)
        .header("access-control-allow-origin", "*")
        .header("x-padding", "X".repeat(padding))
        .header("x-accel-buffering", "no")
        .header("cache-control", "no-store")
        .header("content-type", "text/event-stream")
        .body(())?;
    let writer = Writer::H2(respond.send_response(response, false)?);
    let mut reader = Reader::H2(request.into_body(), Bytes::new());

    let (request, early) = server.read_request(&mut reader, Vec::new()).await?;
    if !request.flow.is_empty() {
        bail!("XHTTP clients must leave the flow empty");
    }
    if let Some(upstream) = &server.upstream {
        let remote = upstream.open(request.command, request.target.as_ref()).await?;
        relay::plain(reader, writer, remote, early).await
    } else if request.command == vless::CMD_TCP {
        let remote = server.dial(request.target).await?.into();
        relay::plain(reader, writer, remote, early).await
    } else {
        server.udp(reader, writer, request, early, false).await
    }
}
