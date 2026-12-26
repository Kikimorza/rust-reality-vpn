//! Accept loop and request dispatch.

use crate::config::{self, Config};
use crate::net::{Policy, Target};
use crate::reality::{Reality, Session};
use crate::stream::{Reader, Writer};
use crate::upstream::Upstream;
use crate::{relay, udp, vless, xhttp};
use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const MAX_CONNECTIONS: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const PROBE_INTERVAL: Duration = Duration::from_secs(6 * 3600);

pub struct Server {
    pub upstream: Option<Upstream>,
    pub xhttp_path: String,
    reality: Reality,
    users: HashSet<[u8; 16]>,
    policy: Policy,
}

fn raise_fd_limit() {
    // SAFETY: get/setrlimit on a local, correctly sized struct.
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            lim.rlim_cur = lim.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

/// `[::]` also accepts IPv4; hosts without IPv6 fall back to `0.0.0.0`.
fn listener(listen: &str) -> Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let addr: SocketAddr = listen.parse().with_context(|| format!("bad listen address {listen}"))?;
    let open = |addr: SocketAddr| -> std::io::Result<std::net::TcpListener> {
        let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        if addr.is_ipv6() && addr.ip().is_unspecified() {
            s.set_only_v6(false)?;
        }
        s.set_reuse_address(true)?;
        s.bind(&addr.into())?;
        s.listen(4096)?;
        s.set_nonblocking(true)?;
        Ok(s.into())
    };
    let std = match open(addr) {
        Ok(l) => l,
        Err(e) if addr.is_ipv6() && addr.ip().is_unspecified() && e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            open(SocketAddr::from(([0, 0, 0, 0], addr.port())))?
        }
        Err(e) => return Err(e).with_context(|| format!("cannot listen on {listen}")),
    };
    Ok(TcpListener::from_std(std)?)
}

impl Server {
    fn new(cfg: &Config) -> Result<Self> {
        let short_ids = cfg
            .short_ids
            .iter()
            .map(|s| config::parse_short_id(s))
            .collect::<Result<Vec<_>>>()?;
        let users = cfg
            .users
            .iter()
            .map(|u| config::parse_uuid(&u.id))
            .collect::<Result<HashSet<_>>>()?;
        if short_ids.is_empty() || users.is_empty() || cfg.server_names.is_empty() {
            bail!("short_ids, users and server_names must not be empty");
        }
        Ok(Self {
            xhttp_path: cfg.xhttp_path.clone(),
            upstream: match cfg.upstream.as_str() {
                "" => None,
                link => Some(Upstream::new(link).context("upstream link")?),
            },
            reality: Reality::new(
                config::parse_key(&cfg.private_key)?,
                cfg.dest.clone(),
                cfg.server_names.clone(),
                short_ids,
                cfg.max_time_diff,
            )?,
            users,
            policy: Policy {
                block_private: cfg.block_private,
                blocked_ports: cfg.blocked_ports.clone(),
                own: cfg.addresses.iter().filter_map(|a| a.parse().ok()).collect(),
            },
        })
    }

    async fn serve(self: Arc<Self>, client: TcpStream) -> Result<()> {
        let Some(mut session) = self.reality.accept(client).await? else {
            return Ok(());
        };

        // The first byte tells the transports apart: VLESS version 0 for raw
        // TCP, the "PRI * HTTP/2.0" preface for XHTTP.
        let first = timeout(REQUEST_TIMEOUT, session.reader.read())
            .await
            .context("request timeout")??;
        let first = first.context("closed before the request")?.to_vec();
        if first.starts_with(b"P") {
            if self.xhttp_path.is_empty() {
                bail!("XHTTP is disabled");
            }
            return xhttp::serve(self, session, first).await;
        }

        let Session { reader, writer } = session;
        let mut reader = Reader::Tls(reader);
        let (request, early) = self.read_request(&mut reader, first).await?;
        let vision = match request.flow.as_slice() {
            vless::FLOW_VISION => true,
            [] => false,
            other => bail!("unsupported flow {}", String::from_utf8_lossy(other)),
        };
        if request.command == vless::CMD_TCP && !vision {
            bail!("client must use flow xtls-rprx-vision");
        }
        if let Some(upstream) = &self.upstream {
            // Cascade: everything, UDP included, travels on unchanged.
            if vision && request.command == vless::CMD_UDP {
                bail!("unsupported command");
            }
            let remote = upstream.open(request.command, request.target.as_ref()).await?;
            let Reader::Tls(reader) = reader else {
                bail!("Vision needs raw TCP")
            };
            if vision {
                return relay::vision(Session { reader, writer }, remote, request.uuid, early).await;
            }
            return relay::plain(Reader::Tls(reader), Writer::Tls(writer), remote, early).await;
        }
        if request.command == vless::CMD_TCP {
            let Reader::Tls(reader) = reader else {
                bail!("Vision needs raw TCP")
            };
            let remote = self.dial(request.target).await?.into();
            return relay::vision(Session { reader, writer }, remote, request.uuid, early).await;
        }
        self.udp(reader, Writer::Tls(writer), request, early, vision).await
    }

    /// Reads and authorises the VLESS header; returns any bytes that follow it.
    pub async fn read_request(&self, reader: &mut Reader, mut head: Vec<u8>) -> Result<(vless::Request, Vec<u8>)> {
        let (request, used) = timeout(REQUEST_TIMEOUT, async {
            loop {
                match vless::parse(&head) {
                    vless::Parsed::Ok(r, used) => return anyhow::Ok((r, used)),
                    vless::Parsed::Invalid => bail!("invalid VLESS request"),
                    vless::Parsed::NeedMore => match reader.read().await? {
                        Some(data) if head.len() + data.len() < 64 * 1024 => head.extend_from_slice(data),
                        _ => bail!("closed before the request"),
                    },
                }
            }
        })
        .await
        .context("request timeout")??;
        if !self.users.contains(&request.uuid) {
            bail!("unknown user");
        }
        let early = head.split_off(used);
        Ok((request, early))
    }

    pub async fn dial(&self, target: Option<Target>) -> Result<TcpStream> {
        let target = target.context("missing destination")?;
        crate::log_debug!("tcp {target:?}");
        self.policy.connect(&target).await
    }

    pub async fn udp(
        &self,
        reader: Reader,
        writer: Writer,
        request: vless::Request,
        early: Vec<u8>,
        vision: bool,
    ) -> Result<()> {
        match (request.command, request.target) {
            (vless::CMD_UDP, Some(target)) if !vision => {
                crate::log_debug!("udp {target:?}");
                udp::plain(reader, writer, target, self.policy.clone(), early).await
            }
            (vless::CMD_MUX, _) => {
                udp::mux(
                    reader,
                    writer,
                    vision.then_some(request.uuid),
                    self.policy.clone(),
                    early,
                )
                .await
            }
            _ => bail!("unsupported command"),
        }
    }
}

pub fn run(cfg: Config) -> Result<()> {
    raise_fd_limit();
    let server = Arc::new(Server::new(&cfg)?);
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async move {
        let listener = listener(&cfg.listen)?;
        crate::log_info!(
            "rrvpn {} listening on {}, borrowing {}",
            env!("CARGO_PKG_VERSION"),
            listener.local_addr()?,
            cfg.dest
        );

        // Keep the knowledge about the destination fresh.
        let prober = server.clone();
        let names = cfg.server_names.clone();
        tokio::spawn(async move {
            let mut retry = Duration::from_secs(5);
            loop {
                let (s, n) = (prober.clone(), names.clone());
                let learned = tokio::task::spawn_blocking(move || s.reality.shapes.learn(&s.reality.dest, &n)).await;
                if matches!(learned, Ok(true)) {
                    retry = Duration::from_secs(5);
                    tokio::time::sleep(PROBE_INTERVAL).await;
                } else {
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(PROBE_INTERVAL);
                }
            }
        });

        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            let next = async {
                let permit = limit.clone().acquire_owned().await?;
                anyhow::Ok((permit, listener.accept().await))
            };
            let (permit, accepted) = tokio::select! {
                n = next => n?,
                _ = term.recv() => return Ok(()),
                _ = tokio::signal::ctrl_c() => return Ok(()),
            };
            match accepted {
                Ok((stream, peer)) => {
                    let server = server.clone();
                    tokio::spawn(async move {
                        if let Err(e) = server.serve(stream).await {
                            crate::log_debug!("{peer}: {e:#}");
                        }
                        drop(permit);
                    });
                }
                Err(e) => {
                    crate::log_info!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    })
}
