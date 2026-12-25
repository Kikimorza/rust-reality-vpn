//! The small subset of TLS 1.3 (RFC 8446) that a REALITY server needs:
//! key schedule, record protection and the throw-away certificate.

use anyhow::{Result, anyhow, bail};
use ring::{aead, digest, hmac};

pub const CT_CCS: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPDATA: u8 = 23;

/// Largest plaintext a single record may carry.
pub const MAX_PLAINTEXT: usize = 16384;
/// Largest ciphertext body allowed by RFC 8446.
pub const MAX_CIPHERTEXT: usize = 16384 + 256;
pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy)]
pub struct Suite {
    aead: &'static aead::Algorithm,
    hmac: hmac::Algorithm,
    hash: &'static digest::Algorithm,
}

impl Suite {
    pub fn from_id(id: u16) -> Option<Self> {
        let (aead, hmac, hash) = match id {
            0x1301 => (&aead::AES_128_GCM, hmac::HMAC_SHA256, &digest::SHA256),
            0x1302 => (&aead::AES_256_GCM, hmac::HMAC_SHA384, &digest::SHA384),
            0x1303 => (&aead::CHACHA20_POLY1305, hmac::HMAC_SHA256, &digest::SHA256),
            _ => return None,
        };
        Some(Self { aead, hmac, hash })
    }

    pub fn hash_len(&self) -> usize {
        self.hash.output_len()
    }

    pub fn transcript(&self) -> digest::Context {
        digest::Context::new(self.hash)
    }

    pub fn empty_hash(&self) -> Vec<u8> {
        digest::digest(self.hash, b"").as_ref().to_vec()
    }

    pub fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac, key), data).as_ref().to_vec()
    }

    /// HKDF-Extract.
    pub fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.mac(salt, ikm)
    }

    /// HKDF-Expand-Label. Every output we need fits in one HMAC block.
    pub fn expand_label(&self, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
        debug_assert!(len <= self.hash_len());
        let mut info = Vec::with_capacity(64 + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(6 + label.len() as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        info.push(1);
        let mut out = self.mac(secret, &info);
        out.truncate(len);
        out
    }

    pub fn derive_secret(&self, secret: &[u8], label: &str, transcript_hash: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, transcript_hash, self.hash_len())
    }

    pub fn crypter(&self, traffic_secret: &[u8]) -> Result<Crypter> {
        let key = self.expand_label(traffic_secret, "key", b"", self.aead.key_len());
        let iv = self.expand_label(traffic_secret, "iv", b"", 12);
        let key = aead::UnboundKey::new(self.aead, &key).map_err(|_| anyhow!("bad AEAD key"))?;
        Ok(Crypter {
            key: aead::LessSafeKey::new(key),
            iv: iv.try_into().map_err(|_| anyhow!("bad IV"))?,
            seq: 0,
        })
    }
}

/// One direction of record protection.
pub struct Crypter {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Crypter {
    fn next_nonce(&mut self) -> aead::Nonce {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *a ^= b;
        }
        self.seq += 1;
        aead::Nonce::assume_unique_for_key(n)
    }

    /// Appends one encrypted record to `out`. When `record_len` is larger than
    /// the natural size, the record is zero-padded to exactly that many bytes
    /// (header included).
    pub fn seal(&mut self, content_type: u8, payload: &[u8], record_len: usize, out: &mut Vec<u8>) -> Result<()> {
        if payload.len() > MAX_PLAINTEXT {
            bail!("record too large");
        }
        let natural = payload.len() + 1;
        let inner = natural
            .max(record_len.saturating_sub(5 + TAG_LEN))
            .min(MAX_CIPHERTEXT - TAG_LEN);
        let body = inner + TAG_LEN;
        let header = [CT_APPDATA, 3, 3, (body >> 8) as u8, body as u8];
        out.reserve(5 + body);
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(payload);
        out.push(content_type);
        out.resize(start + inner, 0);
        let nonce = self.next_nonce();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(header), &mut out[start..])
            .map_err(|_| anyhow!("seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Decrypts a record body in place; returns the inner content type and the
    /// length of the content.
    pub fn open(&mut self, header: [u8; 5], body: &mut [u8]) -> Result<(u8, usize)> {
        let nonce = self.next_nonce();
        let plain = self
            .key
            .open_in_place(nonce, aead::Aad::from(header), body)
            .map_err(|_| anyhow!("bad record MAC"))?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            bail!("record without content type");
        }
        Ok((plain[end - 1], end - 1))
    }
}

fn der(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.extend_from_slice(&[0x81, body.len() as u8]);
    } else {
        out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
    }
    out.extend_from_slice(body);
}

/// Minimal Ed25519 X.509 certificate. The REALITY client only reads the public
/// key and compares the 64-byte "signature" with an HMAC of that key, so the
/// signature bytes are patched per connection (they are the final 64 bytes).
pub fn certificate_template(public_key: &[u8]) -> Vec<u8> {
    const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let mut tbs = Vec::new();
    der(0xa0, &[0x02, 0x01, 0x02], &mut tbs); // version 3
    der(0x02, &[0x00], &mut tbs); // serial
    tbs.extend_from_slice(ED25519);
    der(0x30, &[], &mut tbs); // issuer
    let mut validity = Vec::new();
    der(0x17, b"250101000000Z", &mut validity);
    der(0x17, b"351231235959Z", &mut validity);
    der(0x30, &validity, &mut tbs);
    der(0x30, &[], &mut tbs); // subject
    let mut spki = ED25519.to_vec();
    let mut bits = vec![0u8];
    bits.extend_from_slice(public_key);
    der(0x03, &bits, &mut spki);
    der(0x30, &spki, &mut tbs);

    let mut cert = Vec::new();
    der(0x30, &tbs, &mut cert);
    cert.extend_from_slice(ED25519);
    der(0x03, &[0u8; 65], &mut cert);
    let mut out = Vec::new();
    der(0x30, &cert, &mut out);
    out
}

/// Wraps a handshake message body with its 4-byte header.
pub fn handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_be_bytes();
    let mut m = Vec::with_capacity(4 + body.len());
    m.push(msg_type);
    m.extend_from_slice(&len[1..]);
    m.extend_from_slice(body);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_with_padding() {
        for id in [0x1301, 0x1302, 0x1303] {
            let suite = Suite::from_id(id).unwrap();
            let secret = vec![7u8; suite.hash_len()];
            let (mut enc, mut dec) = (suite.crypter(&secret).unwrap(), suite.crypter(&secret).unwrap());
            for target in [0usize, 200] {
                let mut rec = Vec::new();
                enc.seal(CT_HANDSHAKE, b"hello", target, &mut rec).unwrap();
                if target > 0 {
                    assert_eq!(rec.len(), target);
                }
                let header: [u8; 5] = rec[..5].try_into().unwrap();
                let (ct, n) = dec.open(header, &mut rec[5..]).unwrap();
                assert_eq!((ct, &rec[5..5 + n]), (CT_HANDSHAKE, &b"hello"[..]));
            }
        }
    }
}
