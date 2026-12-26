//! Application-data view of an established TLS 1.3 connection. Both halves can
//! be turned back into raw TCP, which Vision uses once the inner connection is
//! itself TLS 1.3.

use crate::tls13::{CT_ALERT, CT_APPDATA, Crypter, MAX_CIPHERTEXT, MAX_PLAINTEXT};
use crate::upstream::Tunnel;
use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use std::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const READ_CHUNK: usize = 32 * 1024;

/// Buffered reader of whole TLS records.
pub struct RecordBuf {
    buf: Vec<u8>,
    start: usize,
}

impl RecordBuf {
    pub fn new(initial: Vec<u8>) -> Self {
        Self { buf: initial, start: 0 }
    }

    /// Returns the range of the next complete record (header included), or
    /// `None` on a clean EOF at a record boundary.
    pub async fn next<R: AsyncReadExt + Unpin>(&mut self, rd: &mut R) -> Result<Option<(usize, usize)>> {
        loop {
            let avail = self.buf.len() - self.start;
            let mut need = 5;
            if avail >= 5 {
                let len = u16::from_be_bytes([self.buf[self.start + 3], self.buf[self.start + 4]]) as usize;
                if len > MAX_CIPHERTEXT {
                    bail!("oversized record");
                }
                need = 5 + len;
                if avail >= need {
                    let range = (self.start, self.start + need);
                    self.start += need;
                    return Ok(Some(range));
                }
            }
            if self.start > 0 {
                self.buf.drain(..self.start);
                self.start = 0;
            }
            self.buf.reserve(READ_CHUNK.max(need - avail));
            if rd.read_buf(&mut self.buf).await? == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("connection closed inside a record");
            }
        }
    }

    pub fn slice_mut(&mut self, range: (usize, usize)) -> &mut [u8] {
        &mut self.buf[range.0..range.1]
    }

    pub fn into_remaining(mut self) -> Vec<u8> {
        self.buf.drain(..self.start);
        self.buf
    }
}

pub struct TlsReader {
    pub rd: OwnedReadHalf,
    pub records: RecordBuf,
    pub crypter: Crypter,
}

impl TlsReader {
    /// Next non-empty chunk of application data; `None` once the peer is done.
    pub async fn read(&mut self) -> Result<Option<&[u8]>> {
        loop {
            let Some(range) = self.records.next(&mut self.rd).await? else {
                return Ok(None);
            };
            let rec = self.records.slice_mut(range);
            if rec[0] != CT_APPDATA {
                bail!("unexpected record type {}", rec[0]);
            }
            let header: [u8; 5] = [rec[0], rec[1], rec[2], rec[3], rec[4]];
            let (content_type, len) = self.crypter.open(header, &mut rec[5..])?;
            match content_type {
                CT_APPDATA if len == 0 => continue,
                CT_APPDATA => {
                    let start = range.0 + 5;
                    return Ok(Some(self.records.slice_mut((start, start + len))));
                }
                CT_ALERT => return Ok(None),
                other => bail!("unexpected inner content type {other}"),
            }
        }
    }

    /// Stops decrypting: returns bytes already received but not yet consumed
    /// together with the socket.
    pub fn into_raw(self) -> (Vec<u8>, OwnedReadHalf) {
        (self.records.into_remaining(), self.rd)
    }
}

pub struct TlsWriter {
    pub wr: OwnedWriteHalf,
    pub crypter: Crypter,
    out: Vec<u8>,
}

impl TlsWriter {
    pub fn new(wr: OwnedWriteHalf, crypter: Crypter) -> Self {
        Self {
            wr,
            crypter,
            out: Vec::new(),
        }
    }

    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.out.clear();
        for chunk in data.chunks(MAX_PLAINTEXT) {
            self.crypter.seal(CT_APPDATA, chunk, 0, &mut self.out)?;
        }
        self.wr.write_all(&self.out).await?;
        Ok(())
    }

    /// Sends each block as a record of its own, in a single write.
    pub async fn write_records(&mut self, blocks: &[Vec<u8>]) -> Result<()> {
        self.out.clear();
        for block in blocks {
            self.crypter.seal(CT_APPDATA, block, 0, &mut self.out)?;
        }
        self.wr.write_all(&self.out).await?;
        Ok(())
    }

    pub async fn close_notify(&mut self) -> Result<()> {
        self.out.clear();
        self.crypter.seal(CT_ALERT, &[1, 0], 0, &mut self.out)?;
        self.wr.write_all(&self.out).await?;
        self.wr.shutdown().await?;
        Ok(())
    }

    pub fn into_raw(self) -> OwnedWriteHalf {
        self.wr
    }
}

/// Client byte stream of one request, whichever transport carries it.
pub enum Reader {
    Tls(TlsReader),
    /// One HTTP/2 request body (XHTTP) and the chunk last handed out.
    H2(h2::RecvStream, Bytes),
    /// The destination itself, and the read buffer.
    Tcp(OwnedReadHalf, Vec<u8>),
    /// A stream through the next server of a cascade.
    Tunnel(Box<Tunnel>),
}

impl Reader {
    pub async fn read(&mut self) -> Result<Option<&[u8]>> {
        match self {
            Reader::Tls(r) => r.read().await,
            Reader::H2(body, current) => loop {
                let Some(chunk) = body.data().await else {
                    return Ok(None);
                };
                *current = chunk?;
                body.flow_control().release_capacity(current.len())?;
                if !current.is_empty() {
                    return Ok(Some(current));
                }
            },
            Reader::Tcp(rd, buf) => {
                buf.resize(32 * 1024, 0);
                let n = rd.read(buf).await?;
                Ok((n > 0).then_some(&buf[..n]))
            }
            Reader::Tunnel(t) => t.read().await,
        }
    }
}

pub enum Writer {
    Tls(TlsWriter),
    /// One HTTP/2 response body (XHTTP).
    H2(h2::SendStream<Bytes>),
    Tcp(OwnedWriteHalf),
}

impl Writer {
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Writer::Tls(w) => w.write(data).await,
            Writer::H2(stream) => {
                let mut rest = Bytes::copy_from_slice(data);
                while !rest.is_empty() {
                    stream.reserve_capacity(rest.len());
                    let n = poll_fn(|cx| stream.poll_capacity(cx))
                        .await
                        .ok_or_else(|| anyhow!("stream closed"))??;
                    stream.send_data(rest.split_to(n.min(rest.len())), false)?;
                }
                Ok(())
            }
            Writer::Tcp(wr) => Ok(wr.write_all(data).await?),
        }
    }

    pub fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Writer::Tcp(wr) => Some(wr.as_ref()),
            _ => None,
        }
    }

    /// One TLS record per block; HTTP/2 has no use for the distinction.
    pub async fn write_records(&mut self, blocks: &[Vec<u8>]) -> Result<()> {
        match self {
            Writer::Tls(w) => w.write_records(blocks).await,
            _ => self.write(&blocks.concat()).await,
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        match self {
            Writer::Tls(w) => w.close_notify().await,
            Writer::H2(stream) => Ok(stream.send_data(Bytes::new(), true)?),
            Writer::Tcp(wr) => Ok(wr.shutdown().await?),
        }
    }
}
