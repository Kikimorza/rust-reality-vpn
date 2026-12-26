//! Cascade mode: every client stream is carried on to another server as an
//! XHTTP request. A few long-lived REALITY connections are shared by all of
//! them, so between the servers there is no burst of handshakes to notice.

use crate::client::{self, Params};
use crate::net::{Host, Target};
use crate::relay::Remote;
use crate::stream::{Reader, Writer};
use crate::{config, vless, xhttp};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use h2::{Ping, RecvStream};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PING_EVERY: Duration = Duration::from_secs(20);
/// Unused connections are dropped before the server would drop them.
const IDLE: Duration = Duration::from_secs(200);
/// Open another connection once all have this many streams.
const STREAMS_PER_CONNECTION: usize = 16;
const USUAL_CONNECTIONS: usize = 4;
/// Beyond the usual number, more are opened only when these are nearly full.
const CROWDED: usize = 96;
const MAX_CONNECTIONS: usize = 32;
/// After a failed handshake, waiting streams fail at once for this long.
const RETRY_AFTER: Duration = Duration::from_secs(2);

struct Connection {
    sender: SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    streams: Arc<AtomicUsize>,
}

/// Counts a stream against its connection for as long as it lives.
struct StreamGuard(Arc<AtomicUsize>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub struct Upstream {
    host: String,
    port: u16,
    uuid: [u8; 16],
    path: String,
    params: Params,
    pool: Mutex<Pool>,
}

#[derive(Default)]
struct Pool {
    connections: Vec<Connection>,
    failed: Option<Instant>,
}

fn percent_decode(s: &str) -> Result<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next().context("bad escape")?, bytes.next().context("bad escape")?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex)?, 16)?);
        } else {
            out.push(b);
        }
    }
    Ok(String::from_utf8(out)?)
}

impl Upstream {
    /// Parses the `vless://` XHTTP link printed by the exit server.
    pub fn new(link: &str) -> Result<Self> {
        let rest = link
            .trim()
            .strip_prefix("vless://")
            .context("the link must start with vless://")?;
        let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
        let (authority, query) = rest.split_once('?').context("the link has no parameters")?;
        let (uuid, address) = authority.split_once('@').context("the link has no user id")?;
        let (host, port) = address.rsplit_once(':').context("the link has no port")?;
        let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let mut q = HashMap::new();
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').context("bad parameter")?;
            q.insert(k, percent_decode(v)?);
        }
        let get = |k: &str| q.get(k).map(String::as_str).filter(|v| !v.is_empty());
        if get("security") != Some("reality") || get("type") != Some("xhttp") {
            bail!("an XHTTP + REALITY link is required (the one named ...-xhttp-...)");
        }
        let path = get("path").context("the link has no path")?;
        if !path.starts_with('/') {
            bail!("bad path in the link");
        }
        Ok(Self {
            host,
            port: port.parse().context("bad port")?,
            uuid: config::parse_uuid(uuid)?,
            path: path.to_string(),
            params: Params {
                server_name: get("sni").context("the link has no sni")?.to_string(),
                public_key: config::parse_key(get("pbk").context("the link has no pbk")?)?,
                short_id: config::parse_short_id(get("sid").unwrap_or(""))?,
            },
            pool: Mutex::new(Pool::default()),
        })
    }

    async fn connect(&self) -> Result<Connection> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .with_context(|| format!("cannot reach {}:{}", self.host, self.port))?;
        let (reader, writer) = client::connect(tcp, &self.params).await?;
        let (pipe, h2_side) = tokio::io::duplex(256 * 1024);
        let pump = tokio::spawn(xhttp::pump(reader, writer, pipe, Vec::new()));
        let (sender, mut connection) = h2::client::Builder::new()
            .initial_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(64 * 1024 * 1024)
            .handshake::<_, Bytes>(h2_side)
            .await?;
        let mut ping = connection.ping_pong().context("no ping support")?;
        let alive = Arc::new(AtomicBool::new(true));
        let streams = Arc::new(AtomicUsize::new(0));
        let (flag, open) = (alive.clone(), streams.clone());
        tokio::spawn(async move {
            // Ends the connection when the path is dead or nobody needs it.
            let watch = async {
                let mut idle_since = Instant::now();
                loop {
                    let mut random = [0u8; 2];
                    let _ = getrandom::fill(&mut random);
                    let jitter = u64::from(u16::from_le_bytes(random)) % 10_000;
                    tokio::time::sleep(PING_EVERY + Duration::from_millis(jitter)).await;
                    if open.load(Relaxed) > 0 {
                        idle_since = Instant::now();
                    } else if idle_since.elapsed() >= IDLE {
                        break;
                    }
                    if !matches!(timeout(CONNECT_TIMEOUT, ping.ping(Ping::opaque())).await, Ok(Ok(_))) {
                        break;
                    }
                }
            };
            let abort = pump.abort_handle();
            tokio::select! {
                _ = connection => {}
                _ = watch => {}
                _ = pump => {}
            }
            flag.store(false, Relaxed);
            abort.abort();
        });
        Ok(Connection { sender, alive, streams })
    }

    /// Picks the least busy connection, opening one when needed.
    async fn sender(&self) -> Result<(SendRequest<Bytes>, StreamGuard)> {
        let mut pool = self.pool.lock().await;
        pool.connections.retain(|c| c.alive.load(Relaxed));
        let count = pool.connections.len();
        let full = if count < USUAL_CONNECTIONS {
            STREAMS_PER_CONNECTION
        } else {
            CROWDED
        };
        let busy = pool.connections.iter().all(|c| c.streams.load(Relaxed) >= full);
        let failing = pool.failed.is_some_and(|at| at.elapsed() < RETRY_AFTER);
        if busy && count < MAX_CONNECTIONS && !failing {
            match timeout(CONNECT_TIMEOUT, self.connect())
                .await
                .context("upstream timeout")
                .and_then(|r| r)
            {
                Ok(c) => {
                    pool.connections.push(c);
                    pool.failed = None;
                }
                Err(e) => {
                    pool.failed = Some(Instant::now());
                    if pool.connections.is_empty() {
                        return Err(e);
                    }
                    crate::log_debug!("upstream: {e:#}");
                }
            }
        }
        let c = pool
            .connections
            .iter()
            .min_by_key(|c| c.streams.load(Relaxed))
            .context("the exit server is unreachable")?;
        c.streams.fetch_add(1, Relaxed);
        Ok((c.sender.clone(), StreamGuard(c.streams.clone())))
    }

    fn request(&self) -> Result<http::Request<()>> {
        let mut random = [0u8; 2];
        let _ = getrandom::fill(&mut random);
        let padding = "X".repeat(100 + u16::from_le_bytes(random) as usize % 901);
        let url = format!("https://{}{}", self.params.server_name, self.path);
        Ok(http::Request::post(&url)
            .header(
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            )
            .header("referer", format!("{url}?x_padding={padding}"))
            .header("content-type", "application/grpc")
            .body(())?)
    }

    fn header(&self, command: u8, target: Option<&Target>) -> Result<Vec<u8>> {
        let mut h = vec![0];
        h.extend_from_slice(&self.uuid);
        h.extend_from_slice(&[0, command]);
        if command != vless::CMD_MUX {
            let target = target.context("missing destination")?;
            h.extend_from_slice(&target.port.to_be_bytes());
            match &target.host {
                Host::Ip(IpAddr::V4(ip)) => {
                    h.push(1);
                    h.extend_from_slice(&ip.octets());
                }
                Host::Ip(IpAddr::V6(ip)) => {
                    h.push(3);
                    h.extend_from_slice(&ip.octets());
                }
                Host::Name(name) => {
                    h.extend_from_slice(&[2, u8::try_from(name.len()).context("name too long")?]);
                    h.extend_from_slice(name.as_bytes());
                }
            }
        }
        Ok(h)
    }

    /// Opens a stream to `target` through the next server.
    pub async fn open(&self, command: u8, target: Option<&Target>) -> Result<Remote> {
        let header = self.header(command, target)?;
        let mut last = None;
        // A pooled connection may have just died; one retry gets a fresh one.
        for _ in 0..2 {
            let (sender, guard) = self.sender().await?;
            let opened = async {
                let mut sender = sender.ready().await?;
                anyhow::Ok(sender.send_request(self.request()?, false)?)
            };
            match timeout(CONNECT_TIMEOUT, opened)
                .await
                .context("upstream timeout")
                .and_then(|r| r)
            {
                Ok((response, stream)) => {
                    let mut writer = Writer::H2(stream);
                    writer.write(&header).await?;
                    let tunnel = Tunnel {
                        response: Some(response),
                        body: None,
                        current: Bytes::new(),
                        header: ResponseHeader::Start,
                        _guard: guard,
                    };
                    return Ok(Remote {
                        reader: Reader::Tunnel(Box::new(tunnel)),
                        writer,
                    });
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.context("upstream unavailable")?)
    }

    /// Fetches the headers of a well-known page through the whole cascade.
    pub async fn test(&self) -> Result<Duration> {
        let started = Instant::now();
        let target = Target {
            host: Host::Name("example.com".into()),
            port: 80,
        };
        let mut remote = self.open(vless::CMD_TCP, Some(&target)).await?;
        let run = async {
            remote
                .writer
                .write(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                .await?;
            let refused = "the exit server refused the request or has no internet access \
                           (is the user from the link still there?)";
            let reply = remote.reader.read().await.context(refused)?.context(refused)?;
            if !reply.starts_with(b"HTTP/") {
                bail!("unexpected answer through the exit server");
            }
            anyhow::Ok(())
        };
        timeout(CONNECT_TIMEOUT, run)
            .await
            .context("no answer through the exit server")??;
        Ok(started.elapsed())
    }
}

enum ResponseHeader {
    /// Version byte and addons length still to come.
    Start,
    AddonsLength,
    Skip(usize),
    Done,
}

/// Receiving side of one stream through the next server.
pub struct Tunnel {
    response: Option<ResponseFuture>,
    body: Option<RecvStream>,
    current: Bytes,
    header: ResponseHeader,
    _guard: StreamGuard,
}

impl Tunnel {
    pub async fn read(&mut self) -> Result<Option<&[u8]>> {
        if let Some(response) = &mut self.response {
            let response = response.await?;
            self.response = None;
            if !response.status().is_success() {
                bail!("the exit server answered {}", response.status());
            }
            self.body = Some(response.into_body());
        }
        let body = self.body.as_mut().context("upstream stream already failed")?;
        loop {
            let Some(chunk) = body.data().await else {
                return Ok(None);
            };
            let mut chunk = chunk?;
            body.flow_control().release_capacity(chunk.len())?;
            // Strip the VLESS response header from the start of the stream.
            while !chunk.is_empty() {
                match self.header {
                    ResponseHeader::Start => {
                        let _version = chunk.split_to(1);
                        self.header = ResponseHeader::AddonsLength;
                    }
                    ResponseHeader::AddonsLength => {
                        self.header = ResponseHeader::Skip(chunk.split_to(1)[0] as usize);
                    }
                    ResponseHeader::Skip(n) if n > 0 => {
                        let used = n.min(chunk.len());
                        let _ = chunk.split_to(used);
                        self.header = ResponseHeader::Skip(n - used);
                    }
                    ResponseHeader::Skip(_) => self.header = ResponseHeader::Done,
                    ResponseHeader::Done => break,
                }
            }
            if !chunk.is_empty() {
                self.current = chunk;
                return Ok(Some(&self.current));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xhttp_links_only() {
        let link = "vless://11111111-2222-4333-8444-555555555555@[2001:db8::1]:8443?encryption=none&security=reality\
                    &sni=example.com&fp=firefox&pbk=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTI&sid=ab12\
                    &type=xhttp&path=%2Fabc%2F&mode=stream-one#x";
        let u = Upstream::new(link).unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("2001:db8::1", 8443, "/abc/")
        );
        assert!(Upstream::new(&link.replace("type=xhttp", "type=tcp")).is_err());
        assert!(Upstream::new("https://example.com").is_err());
    }
}
