//! XTLS Vision ("xtls-rprx-vision"): hides the TLS-in-TLS handshake pattern by
//! padding the first packets, then lets an inner TLS 1.3 stream pass through
//! unwrapped.
//!
//! Padding block: `[uuid, first block only] command(1) content_len(2)
//! padding_len(2) content padding`.

const CMD_CONTINUE: u8 = 0;
const CMD_END: u8 = 1;
const CMD_DIRECT: u8 = 2;

/// Largest content of one block (the peer uses 8 KiB buffers).
const MAX_CONTENT: usize = 8192 - 21;

fn random_below(n: u32) -> u32 {
    let mut b = [0u8; 4];
    // Padding length only; a failing RNG just means minimal padding.
    let _ = getrandom::fill(&mut b);
    u32::from_le_bytes(b) % n
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Still inside padding blocks.
    Padded,
    /// Padding finished, the TLS tunnel carries plain data.
    Plain,
    /// The peer now writes directly to TCP.
    Raw,
}

enum State {
    Start(Vec<u8>),
    Header([u8; 5], usize),
    Content {
        command: u8,
        content: usize,
        padding: usize,
    },
    Done(Phase),
}

/// Removes padding from the client's stream.
pub struct Unpadder {
    uuid: [u8; 16],
    state: State,
}

impl Unpadder {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            state: State::Start(Vec::new()),
        }
    }

    /// Appends the real payload of `input` to `out`.
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Phase {
        loop {
            match &mut self.state {
                State::Done(phase) => {
                    out.extend_from_slice(input);
                    return *phase;
                }
                State::Start(seen) => {
                    let n = input.len().min(16 - seen.len());
                    seen.extend_from_slice(&input[..n]);
                    input = &input[n..];
                    if !self.uuid.starts_with(seen) {
                        out.extend_from_slice(seen);
                        self.state = State::Done(Phase::Plain);
                    } else if seen.len() == 16 {
                        self.state = State::Header([0; 5], 0);
                    } else {
                        return Phase::Padded;
                    }
                }
                State::Header(header, have) => {
                    let n = input.len().min(5 - *have);
                    header[*have..*have + n].copy_from_slice(&input[..n]);
                    *have += n;
                    input = &input[n..];
                    if *have < 5 {
                        return Phase::Padded;
                    }
                    let h = *header;
                    self.state = State::Content {
                        command: h[0],
                        content: u16::from_be_bytes([h[1], h[2]]) as usize,
                        padding: u16::from_be_bytes([h[3], h[4]]) as usize,
                    };
                }
                State::Content {
                    command,
                    content,
                    padding,
                } => {
                    let n = input.len().min(*content);
                    out.extend_from_slice(&input[..n]);
                    *content -= n;
                    input = &input[n..];
                    let n = input.len().min(*padding);
                    *padding -= n;
                    input = &input[n..];
                    if *content > 0 || *padding > 0 {
                        return Phase::Padded;
                    }
                    self.state = match *command {
                        CMD_CONTINUE => State::Header([0; 5], 0),
                        CMD_DIRECT => State::Done(Phase::Raw),
                        _ => State::Done(Phase::Plain),
                    };
                }
            }
        }
    }
}

/// What we have learned about the inner connection; shared by both directions.
#[derive(Debug)]
pub struct TlsFilter {
    packets_left: u32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    remaining_server_hello: i64,
}

impl Default for TlsFilter {
    fn default() -> Self {
        Self {
            packets_left: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: 0,
        }
    }
}

impl TlsFilter {
    pub fn inspect(&mut self, b: &[u8]) {
        if self.packets_left == 0 || b.is_empty() {
            return;
        }
        self.packets_left -= 1;
        if b.len() >= 6 {
            if b.starts_with(&[0x16, 0x03, 0x03]) && b[5] == 2 {
                self.remaining_server_hello = i64::from(u16::from_be_bytes([b[3], b[4]])) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if b.len() >= 79 && self.remaining_server_hello >= 79 {
                    let at = 44 + b[43] as usize;
                    if let Some(c) = b.get(at..at + 2) {
                        self.cipher = u16::from_be_bytes([c[0], c[1]]);
                    }
                }
            } else if b.starts_with(&[0x16, 0x03]) && b[5] == 1 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(b.len());
            self.remaining_server_hello -= b.len() as i64;
            if b[..end].windows(6).any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]) {
                self.enable_xtls = matches!(self.cipher, 0x1301..=0x1304);
                self.packets_left = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_left = 0;
            }
        }
    }
}

pub struct Padded {
    /// Blocks to send through TLS, one record each.
    pub blocks: Vec<Vec<u8>>,
    /// Set when the stream switches to raw TCP: the offset in the input of the
    /// bytes that must already be written raw.
    pub direct_from: Option<usize>,
}

/// Pads the stream going back to the client.
pub struct Padder {
    uuid: Option<[u8; 16]>,
    active: bool,
    record_remaining: usize,
    record_type: u8,
}

impl Padder {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid: Some(uuid),
            active: true,
            record_remaining: 0,
            record_type: 0,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Walks `b` as TLS records and returns where the last complete application
    /// data record ends (0: none, or a handshake record is present).
    fn record_end(&mut self, b: &[u8]) -> usize {
        let skip = self.record_remaining;
        let mut typ = self.record_type;
        let mut i = skip;
        let mut handshake = skip > 0 && typ == 0x16;
        let mut end = if skip > 0 && typ == 0x17 && i <= b.len() {
            skip
        } else {
            0
        };
        while i + 5 <= b.len() {
            typ = b[i];
            if !(0x14..=0x17).contains(&typ) || b[i + 1] != 3 {
                self.record_remaining = 0;
                self.record_type = 0;
                return 0;
            }
            handshake |= typ == 0x16;
            let next = i + 5 + u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
            if typ == 0x17 && next <= b.len() {
                end = next;
            }
            i = next;
        }
        if i < b.len() {
            // Ends inside a record header: position unknown.
            self.record_remaining = 0;
            self.record_type = 0;
        } else {
            self.record_remaining = i - b.len();
            self.record_type = typ;
        }
        if handshake { 0 } else { end }
    }

    fn block(&mut self, content: &[u8], command: u8, long: bool) -> Vec<u8> {
        let len = content.len();
        let padding = if len < 900 && long {
            random_below(500) as usize + 900 - len
        } else {
            random_below(256) as usize
        }
        .min(MAX_CONTENT.saturating_sub(len));
        let mut out = Vec::with_capacity(21 + len + padding);
        if let Some(uuid) = self.uuid.take() {
            out.extend_from_slice(&uuid);
        }
        out.push(command);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + padding, 0);
        out
    }

    pub fn pad(&mut self, data: &[u8], filter: &TlsFilter) -> Padded {
        let end = self.record_end(data);
        let complete = filter.is_tls && end > 0;
        let head = if complete { &data[..end] } else { data };
        let mut blocks = Vec::with_capacity(head.len() / MAX_CONTENT + 1);
        let mut direct_from = None;
        let mut chunks = head.chunks(MAX_CONTENT).peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            if complete {
                let command = match (last, filter.enable_xtls) {
                    (false, _) => CMD_CONTINUE,
                    (true, false) => CMD_END,
                    (true, true) => CMD_DIRECT,
                };
                blocks.push(self.block(chunk, command, true));
                if last {
                    self.active = false;
                    if filter.enable_xtls {
                        direct_from = Some(end);
                    }
                }
            } else if !filter.is_tls12_or_above && filter.packets_left <= 1 {
                self.active = false;
                blocks.push(self.block(chunk, CMD_END, filter.is_tls));
                // Anything left goes through TLS unpadded.
                for rest in chunks.by_ref() {
                    blocks.push(rest.to_vec());
                }
            } else {
                blocks.push(self.block(chunk, CMD_CONTINUE, filter.is_tls));
            }
        }
        // TLS 1.2 inner stream: padding is over but the tail is still unsent.
        if complete && direct_from.is_none() && end < data.len() {
            blocks.extend(data[end..].chunks(MAX_CONTENT).map(<[u8]>::to_vec));
        }
        Padded { blocks, direct_from }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_then_unpad_byte_by_byte() {
        let uuid = [9u8; 16];
        let mut padder = Padder::new(uuid);
        let filter = TlsFilter::default();
        let mut wire = Vec::new();
        for msg in [&b"hello"[..], &[1u8; 20000], b"world"] {
            wire.extend(padder.pad(msg, &filter).blocks.concat());
        }
        let mut unpadder = Unpadder::new(uuid);
        let mut out = Vec::new();
        for b in wire {
            assert_eq!(unpadder.feed(&[b], &mut out), Phase::Padded);
        }
        assert_eq!(out, [&b"hello"[..], &[1u8; 20000], b"world"].concat());
    }

    #[test]
    fn tls13_application_data_switches_to_direct() {
        let uuid = [3u8; 16];
        let filter = TlsFilter {
            packets_left: 0,
            is_tls: true,
            is_tls12_or_above: true,
            enable_xtls: true,
            ..Default::default()
        };
        let mut data = vec![0x17, 3, 3, 0, 4, 1, 2, 3, 4];
        data.extend_from_slice(&[0x17, 3, 3, 0, 9, 1, 2]); // incomplete record
        let mut padder = Padder::new(uuid);
        let p = padder.pad(&data, &filter);
        assert_eq!(p.direct_from, Some(9));
        assert!(!padder.is_active());
        let mut out = Vec::new();
        let mut unpadder = Unpadder::new(uuid);
        assert_eq!(unpadder.feed(&p.blocks.concat(), &mut out), Phase::Raw);
        assert_eq!(out, &data[..9]);
    }

    #[test]
    fn unpadded_stream_passes_through() {
        let mut u = Unpadder::new([5u8; 16]);
        let mut out = Vec::new();
        assert_eq!(u.feed(b"plain data", &mut out), Phase::Plain);
        assert_eq!(out, b"plain data");
    }
}
