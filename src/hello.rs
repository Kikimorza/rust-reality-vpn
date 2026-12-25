//! Parsing of ClientHello / ServerHello. Every byte here is attacker
//! controlled, so all access goes through the bounds-checked `Reader`.

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;

/// Upper bound for a ClientHello handshake message.
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.data.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn u24(&mut self) -> Option<usize> {
        let b = self.take(3)?;
        Some((b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize)
    }
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

pub enum Collect {
    NeedMore,
    /// Not something we can treat as a TLS ClientHello.
    Invalid,
    /// The complete handshake message and the number of stream bytes used.
    Complete(Vec<u8>, usize),
}

/// Reassembles a ClientHello that may be split over several TLS records.
pub fn collect_client_hello(stream: &[u8]) -> Collect {
    let mut msg = Vec::new();
    let mut pos = 0;
    loop {
        let rest = &stream[pos..];
        if rest.first().is_some_and(|&b| b != 22) || rest.get(1).is_some_and(|&b| b != 3) {
            return Collect::Invalid;
        }
        if rest.len() < 5 {
            return Collect::NeedMore;
        }
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if len == 0 || len > 16384 {
            return Collect::Invalid;
        }
        if rest.len() < 5 + len {
            return Collect::NeedMore;
        }
        msg.extend_from_slice(&rest[5..5 + len]);
        pos += 5 + len;
        if msg[0] != 1 {
            return Collect::Invalid;
        }
        if msg.len() >= 4 {
            let total = 4 + ((msg[1] as usize) << 16 | (msg[2] as usize) << 8 | msg[3] as usize);
            if total > MAX_CLIENT_HELLO || msg.len() > total {
                return Collect::Invalid;
            }
            if msg.len() == total {
                return Collect::Complete(msg, pos);
            }
        }
    }
}

pub struct ClientHello<'a> {
    pub random: &'a [u8],
    pub session_id: &'a [u8],
    pub cipher_suites: Vec<u16>,
    pub server_name: Option<&'a str>,
    pub alpn: Vec<&'a [u8]>,
    pub key_shares: Vec<(u16, &'a [u8])>,
    pub tls13: bool,
}

/// `msg` is the handshake message including its 4-byte header.
pub fn parse_client_hello(msg: &[u8]) -> Option<ClientHello<'_>> {
    let mut r = Reader::new(msg);
    if r.u8()? != 1 {
        return None;
    }
    r.u24()?;
    r.u16()?;
    let random = r.take(32)?;
    let session_id = r.vec8()?;
    let cipher_suites = r
        .vec16()?
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    r.vec8()?; // compression methods
    let mut hello = ClientHello {
        random,
        session_id,
        cipher_suites,
        server_name: None,
        alpn: Vec::new(),
        key_shares: Vec::new(),
        tls13: false,
    };
    let mut exts = Reader::new(r.vec16()?);
    while !exts.is_empty() {
        let ty = exts.u16()?;
        let mut e = Reader::new(exts.vec16()?);
        match ty {
            0 => {
                let mut list = Reader::new(e.vec16()?);
                if list.u8()? == 0 {
                    hello.server_name = std::str::from_utf8(list.vec16()?).ok();
                }
            }
            16 => {
                let mut list = Reader::new(e.vec16()?);
                while !list.is_empty() {
                    hello.alpn.push(list.vec8()?);
                }
            }
            43 => hello.tls13 = e.vec8()?.chunks_exact(2).any(|v| v == [3, 4]),
            51 => {
                let mut list = Reader::new(e.vec16()?);
                while !list.is_empty() {
                    let group = list.u16()?;
                    hello.key_shares.push((group, list.vec16()?));
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

pub struct ServerHello {
    pub suite: u16,
    pub group: u16,
    /// Offset and length of the key_exchange bytes inside the message.
    pub key_offset: usize,
    pub key_len: usize,
}

/// Parses the real destination's ServerHello. Returns `None` for anything that
/// is not a plain TLS 1.3 ServerHello we know how to imitate.
pub fn parse_server_hello(msg: &[u8]) -> Option<ServerHello> {
    let mut r = Reader::new(msg);
    if r.u8()? != 2 {
        return None;
    }
    if r.u24()? + 4 != msg.len() {
        return None;
    }
    r.u16()?;
    let random = r.take(32)?;
    // HelloRetryRequest is a ServerHello with this well-known random.
    if random.starts_with(&[0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11]) {
        return None;
    }
    r.vec8()?;
    let suite = r.u16()?;
    r.u8()?;
    let ext_len = r.u16()? as usize;
    let ext_end = r.pos().checked_add(ext_len)?;
    if ext_end != msg.len() {
        return None;
    }
    let mut tls13 = false;
    let mut share = None;
    while r.pos() < ext_end {
        let ty = r.u16()?;
        let len = r.u16()? as usize;
        let start = r.pos();
        let body = r.take(len)?;
        match ty {
            43 => tls13 = body == [3, 4],
            51 => {
                let mut e = Reader::new(body);
                let group = e.u16()?;
                let key = e.vec16()?;
                share = Some((group, start + 4, key.len()));
            }
            // pre_shared_key or anything unexpected: do not imitate.
            _ => return None,
        }
    }
    let (group, key_offset, key_len) = share?;
    let expected = match group {
        GROUP_X25519 => 32,
        GROUP_X25519_MLKEM768 => MLKEM768_CT_LEN + 32,
        _ => return None,
    };
    (tls13 && key_len == expected).then_some(ServerHello {
        suite,
        group,
        key_offset,
        key_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_never_panics() {
        let mut data = vec![22, 3, 1, 0, 60, 1, 0, 0, 56];
        data.extend((0..56).map(|i| (i * 37) as u8));
        for i in 0..data.len() {
            for v in [0u8, 1, 127, 255] {
                let mut d = data.clone();
                d[i] = v;
                if let Collect::Complete(m, _) = collect_client_hello(&d) {
                    let _ = parse_client_hello(&m);
                    let _ = parse_server_hello(&m);
                }
            }
            let _ = collect_client_hello(&data[..i]);
        }
    }

    #[test]
    fn http_request_is_invalid() {
        assert!(matches!(collect_client_hello(b"GET / HTTP/1.1\r\n"), Collect::Invalid));
        assert!(matches!(collect_client_hello(&[22, 3]), Collect::NeedMore));
    }
}
