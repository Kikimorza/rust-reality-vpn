//! TCP forwarding. Once no encryption is needed, data moves between sockets
//! inside the kernel with `splice(2)` and never reaches user space.

use crate::reality::Session;
use crate::stream::{Reader, Writer};
use crate::vision::{Padder, Phase, TlsFilter, Unpadder};
use anyhow::Result;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;

const PIPE_SIZE: libc::c_int = 128 * 1024;
/// Kernels budget pipe memory per user, so idle connections give theirs back.
const PIPE_KEEP: Duration = Duration::from_secs(1);
/// How long the other direction may stay silent after one side has closed.
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(60);
pub const TCP_IDLE: Duration = Duration::from_secs(1800);

pub struct Activity {
    start: Instant,
    last: AtomicU64,
    half_closed: AtomicBool,
}

impl Activity {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            last: AtomicU64::new(0),
            half_closed: AtomicBool::new(false),
        })
    }
    pub fn touch(&self) {
        self.last.store(self.start.elapsed().as_millis() as u64, Relaxed);
    }
    pub fn half_close(&self) {
        self.half_closed.store(true, Relaxed);
        self.touch();
    }
    /// Resolves when the connection has been idle for too long.
    pub async fn expired(&self, idle: Duration) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let quiet = self
                .start
                .elapsed()
                .saturating_sub(Duration::from_millis(self.last.load(Relaxed)));
            let limit = if self.half_closed.load(Relaxed) {
                HALF_CLOSE_IDLE.min(idle)
            } else {
                idle
            };
            if quiet >= limit {
                return;
            }
        }
    }
}

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds: [RawFd; 2] = [0; 2];
        // SAFETY: pipe2 writes two descriptors into the array, which we then own.
        unsafe {
            if libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Best effort; unprivileged processes may be capped.
            libc::fcntl(fds[1], libc::F_SETPIPE_SZ, PIPE_SIZE);
            Ok(Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            })
        }
    }
}

fn splice_once(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    // SAFETY: both descriptors are open for the duration of the call and the
    // offset pointers are null as required for sockets and pipes.
    let n = unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            len,
            libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn shutdown_write(s: &TcpStream) {
    // SAFETY: plain shutdown on a descriptor borrowed from a live socket.
    unsafe {
        libc::shutdown(s.as_raw_fd(), libc::SHUT_WR);
    }
}

/// Moves everything from `src` to `dst` until EOF, then half-closes `dst`.
pub async fn splice(src: &TcpStream, dst: &TcpStream, activity: &Activity) -> io::Result<()> {
    let mut pipe: Option<Pipe> = None;
    loop {
        if pipe.is_some() && tokio::time::timeout(PIPE_KEEP, src.readable()).await.is_err() {
            pipe = None; // always empty here
        }
        src.readable().await?;
        let current = match pipe.take() {
            Some(p) => p,
            None => Pipe::new()?,
        };
        let moved = src.try_io(Interest::READABLE, || {
            splice_once(src.as_raw_fd(), current.write.as_raw_fd(), PIPE_SIZE as usize)
        });
        let pipe = &*pipe.insert(current);
        let mut pending = match moved {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        while pending > 0 {
            dst.writable().await?;
            match dst.try_io(Interest::WRITABLE, || {
                splice_once(pipe.read.as_raw_fd(), dst.as_raw_fd(), pending)
            }) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    pending -= n;
                    activity.touch();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
    shutdown_write(dst);
    activity.half_close();
    Ok(())
}

pub async fn splice_both(a: TcpStream, b: TcpStream, idle: Duration) -> io::Result<()> {
    let activity = Activity::new();
    tokio::select! {
        r = async { tokio::try_join!(splice(&a, &b, &activity), splice(&b, &a, &activity)) } => r.map(|_| ()),
        _ = activity.expired(idle) => Ok(()),
    }
}

/// Where a client's stream goes.
pub struct Remote {
    pub reader: Reader,
    pub writer: Writer,
}

impl From<TcpStream> for Remote {
    fn from(stream: TcpStream) -> Self {
        let (rd, wr) = stream.into_split();
        Self {
            reader: Reader::Tcp(rd, Vec::new()),
            writer: Writer::Tcp(wr),
        }
    }
}

/// Copies plain bytes until EOF and passes the half-close on; uses `splice`
/// when the other side is a socket too.
async fn copy_to_remote(client: &TcpStream, remote: &mut Writer, activity: &Activity) -> Result<()> {
    if let Some(socket) = remote.tcp() {
        splice(client, socket, activity).await?;
        return Ok(());
    }
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        client.readable().await?;
        match client.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                remote.write(&buf[..n]).await?;
                activity.touch();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
    }
    remote.close().await?;
    activity.half_close();
    Ok(())
}

async fn copy_to_client(remote: &mut Reader, client: &mut OwnedWriteHalf, activity: &Activity) -> Result<()> {
    if let Reader::Tcp(socket, buf) = remote {
        *buf = Vec::new(); // not needed any more
        splice(socket.as_ref(), client.as_ref(), activity).await?;
        return Ok(());
    }
    while let Some(data) = remote.read().await? {
        client.write_all(data).await?;
        activity.touch();
    }
    client.shutdown().await?;
    activity.half_close();
    Ok(())
}

/// Relays one stream of a Vision client.
pub async fn vision(session: Session, remote: Remote, uuid: [u8; 16], early: Vec<u8>) -> Result<()> {
    let Session { mut reader, mut writer } = session;
    let Remote {
        reader: mut remote_rd,
        writer: mut remote_wr,
    } = remote;
    let filter = Mutex::new(TlsFilter::default());
    let inspect = |data: &[u8]| filter.lock().unwrap_or_else(|e| e.into_inner()).inspect(data);
    let activity = Activity::new();

    let up = async {
        let mut unpadder = Unpadder::new(uuid);
        let mut out = Vec::new();
        let mut phase = unpadder.feed(&early, &mut out);
        loop {
            if !out.is_empty() {
                inspect(&out);
                remote_wr.write(&out).await?;
                out.clear();
                activity.touch();
            }
            if phase == Phase::Raw {
                break;
            }
            match reader.read().await? {
                Some(data) => phase = unpadder.feed(data, &mut out),
                None => {
                    remote_wr.close().await?;
                    activity.half_close();
                    return anyhow::Ok(());
                }
            }
        }
        let (leftover, client_rd) = reader.into_raw();
        if !leftover.is_empty() {
            remote_wr.write(&leftover).await?;
        }
        copy_to_remote(client_rd.as_ref(), &mut remote_wr, &activity).await
    };

    let down = async {
        let mut padder = Padder::new(uuid);
        // VLESS response header, sent together with the first data.
        let mut header: &[u8] = &[0, 0];
        while let Some(data) = remote_rd.read().await? {
            activity.touch();
            inspect(data);
            if padder.is_active() {
                let mut padded = {
                    let f = filter.lock().unwrap_or_else(|e| e.into_inner());
                    padder.pad(data, &f)
                };
                if let Some(first) = padded.blocks.first_mut() {
                    first.splice(0..0, header.iter().copied());
                    header = &[];
                }
                writer.write_records(&padded.blocks).await?;
                if let Some(from) = padded.direct_from {
                    let mut client_wr = writer.into_raw();
                    client_wr.write_all(&data[from..]).await?;
                    copy_to_client(&mut remote_rd, &mut client_wr, &activity).await?;
                    // Keep the socket open until the uplink finishes too.
                    return anyhow::Ok(Some(client_wr));
                }
            } else {
                writer.write(data).await?;
            }
        }
        if !header.is_empty() {
            writer.write(header).await?;
        }
        writer.close_notify().await?;
        activity.half_close();
        Ok(None)
    };

    tokio::select! {
        r = async { tokio::try_join!(up, down) } => r.map(|_| ()),
        _ = activity.expired(TCP_IDLE) => Ok(()),
    }
}

/// Relays one stream without Vision.
pub async fn plain(mut reader: Reader, mut writer: Writer, remote: Remote, early: Vec<u8>) -> Result<()> {
    let Remote {
        reader: mut remote_rd,
        writer: mut remote_wr,
    } = remote;
    let activity = Activity::new();

    let up = async {
        if !early.is_empty() {
            remote_wr.write(&early).await?;
        }
        while let Some(data) = reader.read().await? {
            remote_wr.write(data).await?;
            activity.touch();
        }
        remote_wr.close().await?;
        activity.half_close();
        anyhow::Ok(())
    };
    let down = async {
        // VLESS response header.
        writer.write(&[0, 0]).await?;
        while let Some(data) = remote_rd.read().await? {
            writer.write(data).await?;
            activity.touch();
        }
        writer.close().await?;
        activity.half_close();
        anyhow::Ok(())
    };

    tokio::select! {
        r = async { tokio::try_join!(up, down) } => r.map(|_| ()),
        _ = activity.expired(TCP_IDLE) => Ok(()),
    }
}
