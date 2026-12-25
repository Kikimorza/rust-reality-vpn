//! UDP over the tunnel: plain VLESS UDP (length-prefixed datagrams) and XUDP,
//! the multiplexed form Vision clients use.

use crate::hello::Reader;
use crate::net::{Host, Policy, Target};
use crate::relay::Activity;
use crate::stream::{Reader as Source, Writer as Sink};
use crate::vision::{Padder, Phase, TlsFilter, Unpadder};
use crate::vless::read_host;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

const IDLE: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 256;
const MAX_DATAGRAM: usize = 65535;
const DNS_CACHE: usize = 512;
/// The client drops the whole mux connection on anything larger.
const MAX_MUX_DATAGRAM: usize = 8192;

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const OPT_DATA: u8 = 1;
const NET_UDP: u8 = 2;

/// A socket able to reach both address families (where the host can).
async fn bind() -> Result<(Arc<UdpSocket>, bool)> {
    let v6 = || -> std::io::Result<std::net::UdpSocket> {
        use socket2::{Domain, Socket, Type};
        let s = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        s.set_only_v6(false)?;
        s.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
        s.set_nonblocking(true)?;
        Ok(s.into())
    };
    match v6() {
        Ok(s) => Ok((Arc::new(UdpSocket::from_std(s)?), true)),
        Err(_) => Ok((Arc::new(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?), false)),
    }
}

async fn send(socket: &UdpSocket, v6: bool, to: SocketAddr, data: &[u8]) {
    let to = match to.ip() {
        IpAddr::V4(ip) if v6 => SocketAddr::new(ip.to_ipv6_mapped().into(), to.port()),
        _ => to,
    };
    // UDP is lossy by nature; an unreachable destination is not an error here.
    let _ = socket.send_to(data, to).await;
}

struct Resolver {
    policy: Policy,
    cache: HashMap<(String, u16), SocketAddr>,
}

impl Resolver {
    async fn resolve(&mut self, target: &Target, have_v6: bool) -> Option<SocketAddr> {
        let key = match &target.host {
            Host::Name(n) => Some((n.clone(), target.port)),
            Host::Ip(_) => None,
        };
        if let Some(addr) = key.as_ref().and_then(|k| self.cache.get(k)) {
            return Some(*addr);
        }
        let addrs = self.policy.resolve(target).await.ok()?;
        // IPv4 first for UDP: there is no connection race to detect broken IPv6.
        let addr = addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.iter().find(|_| have_v6))
            .copied()?;
        if let Some(k) = key {
            if self.cache.len() >= DNS_CACHE {
                self.cache.clear();
            }
            self.cache.insert(k, addr);
        }
        Some(addr)
    }
}

/// Everything the client side of the tunnel needs to receive downstream data.
struct Downlink {
    writer: Sink,
    padder: Option<Padder>,
    header_sent: bool,
}

impl Downlink {
    async fn send(&mut self, data: &[u8], filter: &Mutex<TlsFilter>) -> Result<()> {
        let mut blocks = match &mut self.padder {
            Some(p) if p.is_active() => {
                let mut f = filter.lock().unwrap_or_else(|e| e.into_inner());
                f.inspect(data);
                p.pad(data, &f).blocks
            }
            _ => data.chunks(8192).map(<[u8]>::to_vec).collect(),
        };
        if !self.header_sent {
            self.header_sent = true;
            match blocks.first_mut() {
                Some(first) => {
                    first.splice(0..0, [0, 0]);
                }
                None => blocks.push(vec![0, 0]),
            }
        }
        self.writer.write_records(&blocks).await
    }
}

/// Client stream with Vision padding removed.
struct Uplink {
    reader: Source,
    unpadder: Option<Unpadder>,
    buf: Vec<u8>,
}

impl Uplink {
    fn feed(&mut self, data: &[u8], filter: &Mutex<TlsFilter>) -> Result<()> {
        let start = self.buf.len();
        match &mut self.unpadder {
            Some(u) => {
                if u.feed(data, &mut self.buf) == Phase::Raw {
                    bail!("direct copy is not possible for UDP");
                }
                filter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .inspect(&self.buf[start..]);
            }
            None => self.buf.extend_from_slice(data),
        }
        Ok(())
    }

    async fn fill(&mut self, filter: &Mutex<TlsFilter>) -> Result<bool> {
        let Some(data) = self.reader.read().await? else {
            return Ok(false);
        };
        let data = data.to_vec();
        self.feed(&data, filter)?;
        Ok(true)
    }
}

fn length_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// `vless`: datagrams for one fixed destination.
pub async fn plain(reader: Source, writer: Sink, target: Target, policy: Policy, early: Vec<u8>) -> Result<()> {
    let (socket, v6) = bind().await?;
    let mut resolver = Resolver {
        policy,
        cache: HashMap::new(),
    };
    let addr = resolver.resolve(&target, v6).await.context("destination not allowed")?;
    let filter = Mutex::new(TlsFilter::default());
    let activity = Activity::new();
    let mut up = Uplink {
        reader,
        unpadder: None,
        buf: early,
    };
    let mut down = Downlink {
        writer,
        padder: None,
        header_sent: false,
    };

    let upload = async {
        loop {
            while up.buf.len() >= 2 {
                let len = u16::from_be_bytes([up.buf[0], up.buf[1]]) as usize;
                if up.buf.len() < 2 + len {
                    break;
                }
                send(&socket, v6, addr, &up.buf[2..2 + len]).await;
                up.buf.drain(..2 + len);
                activity.touch();
            }
            if !up.fill(&filter).await? {
                return anyhow::Ok(());
            }
        }
    };
    let download = async {
        let mut datagram = vec![0u8; MAX_DATAGRAM];
        let mut frame = Vec::new();
        loop {
            let (n, from) = socket.recv_from(&mut datagram).await?;
            if from.ip().to_canonical() != addr.ip() || from.port() != addr.port() {
                continue;
            }
            frame.clear();
            length_prefixed(&mut frame, &datagram[..n]);
            down.send(&frame, &filter).await?;
            activity.touch();
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    tokio::select! {
        r = upload => r,
        r = download => r,
        _ = activity.expired(IDLE) => Ok(()),
    }
}

struct MuxSession {
    socket: Arc<UdpSocket>,
    v6: bool,
    default: SocketAddr,
    receiver: AbortHandle,
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.receiver.abort();
    }
}

/// Builds a downstream frame carrying a datagram received from `from`.
fn keep_frame(id: u16, from: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut meta = Vec::with_capacity(24);
    meta.extend_from_slice(&id.to_be_bytes());
    meta.extend_from_slice(&[KEEP, OPT_DATA, NET_UDP]);
    meta.extend_from_slice(&from.port().to_be_bytes());
    match from.ip().to_canonical() {
        IpAddr::V4(ip) => {
            meta.push(1);
            meta.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            meta.push(3);
            meta.extend_from_slice(&ip.octets());
        }
    }
    let mut frame = Vec::with_capacity(4 + meta.len() + data.len());
    length_prefixed(&mut frame, &meta);
    length_prefixed(&mut frame, data);
    frame
}

struct Frame {
    id: u16,
    status: u8,
    network: u8,
    target: Option<Target>,
    data: Vec<u8>,
}

/// Takes one complete frame off the front of `buf`.
fn next_frame(buf: &mut Vec<u8>) -> Result<Option<Frame>> {
    let mut r = Reader::new(buf);
    let Some(meta_len) = r.u16() else { return Ok(None) };
    if !(4..=512).contains(&meta_len) {
        bail!("bad mux frame");
    }
    let Some(meta) = r.take(meta_len as usize) else {
        return Ok(None);
    };
    let mut m = Reader::new(meta);
    let (Some(id), Some(status), Some(option)) = (m.u16(), m.u8(), m.u8()) else {
        bail!("bad mux frame")
    };
    let mut network = 0;
    let mut target = None;
    if !m.is_empty() && (status == NEW || status == KEEP) {
        network = m.u8().unwrap_or(0);
        if let (Some(port), Some(Some(host))) = (m.u16(), read_host(&mut m)) {
            target = Some(Target { host, port });
        }
    }
    let mut data = Vec::new();
    if option & OPT_DATA != 0 {
        let Some(d) = r.vec16() else { return Ok(None) };
        data = d.to_vec();
    }
    let used = r.pos();
    buf.drain(..used);
    Ok(Some(Frame {
        id,
        status,
        network,
        target,
        data,
    }))
}

/// `vless` command "mux", restricted to UDP sessions.
pub async fn mux(reader: Source, writer: Sink, uuid: Option<[u8; 16]>, policy: Policy, early: Vec<u8>) -> Result<()> {
    let filter = Arc::new(Mutex::new(TlsFilter::default()));
    let activity = Activity::new();
    let mut up = Uplink {
        reader,
        unpadder: uuid.map(Unpadder::new),
        buf: Vec::new(),
    };
    let mut down = Downlink {
        writer,
        padder: uuid.map(Padder::new),
        header_sent: false,
    };
    up.feed(&early, &filter)?;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

    let download = async {
        while let Some(frame) = rx.recv().await {
            down.send(&frame, &filter).await?;
        }
        anyhow::Ok(())
    };

    let upload = async {
        let mut sessions: HashMap<u16, MuxSession> = HashMap::new();
        let mut receivers = JoinSet::new();
        let mut resolver = Resolver {
            policy,
            cache: HashMap::new(),
        };
        loop {
            while let Some(frame) = next_frame(&mut up.buf)? {
                activity.touch();
                match frame.status {
                    NEW => {
                        sessions.remove(&frame.id);
                        while receivers.try_join_next().is_some() {}
                        let mut opened = None;
                        if frame.network == NET_UDP && sessions.len() < MAX_SESSIONS {
                            if let Some(target) = &frame.target {
                                let (socket, v6) = bind().await?;
                                if let Some(default) = resolver.resolve(target, v6).await {
                                    let (s, tx, id, act) = (socket.clone(), tx.clone(), frame.id, activity.clone());
                                    let receiver = receivers.spawn(async move {
                                        let mut datagram = vec![0u8; MAX_DATAGRAM];
                                        while let Ok((n, from)) = s.recv_from(&mut datagram).await {
                                            act.touch();
                                            if n > MAX_MUX_DATAGRAM {
                                                continue;
                                            }
                                            if tx.send(keep_frame(id, from, &datagram[..n])).await.is_err() {
                                                break;
                                            }
                                        }
                                    });
                                    opened = Some(MuxSession {
                                        socket,
                                        v6,
                                        default,
                                        receiver,
                                    });
                                }
                            }
                        }
                        match opened {
                            Some(s) => {
                                if !frame.data.is_empty() {
                                    send(&s.socket, s.v6, s.default, &frame.data).await;
                                }
                                sessions.insert(frame.id, s);
                            }
                            None => {
                                let id = frame.id.to_be_bytes();
                                let _ = tx.send(vec![0, 4, id[0], id[1], END, 0]).await;
                            }
                        }
                    }
                    KEEP => {
                        if let Some(s) = sessions.get(&frame.id) {
                            let to = match &frame.target {
                                Some(t) => resolver.resolve(t, s.v6).await,
                                None => Some(s.default),
                            };
                            if let Some(to) = to {
                                if !frame.data.is_empty() {
                                    send(&s.socket, s.v6, to, &frame.data).await;
                                }
                            }
                        }
                    }
                    END => {
                        sessions.remove(&frame.id);
                    }
                    _ => {} // keep-alive
                }
            }
            if !up.fill(&filter).await? {
                return anyhow::Ok(());
            }
        }
    };

    tokio::select! {
        r = upload => r,
        r = download => r,
        _ = activity.expired(IDLE) => Ok(()),
    }
}
