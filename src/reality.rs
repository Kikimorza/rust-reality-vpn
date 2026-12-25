//! Server side of REALITY. Compatible with the Xray-core / sing-box clients.
//!
//! Every incoming byte is mirrored to the real destination site while the
//! ClientHello is collected. Clients that cannot prove knowledge of the server
//! key and a short id stay connected to that site, so to a prober this server
//! *is* that site. Authorised clients get a handshake shaped like the site's.

use crate::hello::{self, Collect, GROUP_X25519, GROUP_X25519_MLKEM768, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use crate::probe::Shapes;
use crate::stream::{RecordBuf, TlsReader, TlsWriter};
use crate::tls13::{self, CT_APPDATA, CT_CCS, CT_HANDSHAKE, Suite, handshake_msg};
use anyhow::{Context, Result, anyhow, bail};
use ml_kem::{EncapsulationKey, MlKem768};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use ring::{aead, hmac};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
const FLIGHT_TIMEOUT: Duration = Duration::from_secs(10);
const FALLBACK_IDLE: Duration = Duration::from_secs(300);

pub struct Reality {
    pub dest: String,
    pub server_names: Vec<String>,
    pub short_ids: Vec<[u8; 8]>,
    /// Allowed clock difference in seconds, 0 disables the check.
    pub max_time_diff: u64,
    pub shapes: Shapes,
    private_key: StaticSecret,
    signing_key: Ed25519KeyPair,
    cert_template: Vec<u8>,
    seen: Mutex<HashMap<[u8; 32], Instant>>,
    rng: SystemRandom,
}

/// An authenticated, fully established connection.
pub struct Session {
    pub reader: TlsReader,
    pub writer: TlsWriter,
}

impl Reality {
    pub fn new(
        private_key: [u8; 32],
        dest: String,
        server_names: Vec<String>,
        short_ids: Vec<[u8; 8]>,
        max_time_diff: u64,
    ) -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("ed25519 keygen"))?;
        let signing_key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| anyhow!("ed25519 key"))?;
        let cert_template = tls13::certificate_template(signing_key.public_key().as_ref());
        Ok(Self {
            dest,
            server_names,
            short_ids,
            max_time_diff,
            shapes: Shapes::default(),
            private_key: StaticSecret::from(private_key),
            signing_key,
            cert_template,
            seen: Mutex::new(HashMap::new()),
            rng,
        })
    }

    fn random<const N: usize>(&self) -> Result<[u8; N]> {
        let mut b = [0u8; N];
        self.rng.fill(&mut b).map_err(|_| anyhow!("rng failure"))?;
        Ok(b)
    }

    /// Returns the authentication key if this ClientHello comes from a client
    /// that holds our public key and a valid short id.
    fn authenticate(&self, msg: &[u8], ch: &hello::ClientHello<'_>) -> Option<[u8; 32]> {
        let name = ch.server_name?;
        if !ch.tls13 || !self.server_names.iter().any(|n| n == name) || ch.session_id.len() != 32 {
            return None;
        }
        // Same choice as the reference server: a standalone X25519 share wins,
        // otherwise the X25519 half of the hybrid share.
        let find = |group, len| ch.key_shares.iter().find(|(g, k)| *g == group && k.len() == len);
        let peer: [u8; 32] = match find(GROUP_X25519, 32) {
            Some((_, k)) => (*k).try_into().ok()?,
            None => {
                let (_, k) = find(GROUP_X25519_MLKEM768, MLKEM768_EK_LEN + 32)?;
                k[MLKEM768_EK_LEN..].try_into().ok()?
            }
        };
        let shared = self.private_key.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return None;
        }
        // HKDF-SHA256(secret = shared, salt = random[..20], info = "REALITY")
        let sha256 = Suite::from_id(0x1301)?;
        let prk = sha256.extract(&ch.random[..20], shared.as_bytes());
        let auth_key: [u8; 32] = sha256.mac(&prk, b"REALITY\x01").try_into().ok()?;

        // The session id is AES-256-GCM(short id, time, version) with the whole
        // ClientHello (session id zeroed) as additional data.
        let mut aad = msg.to_vec();
        const SESSION_ID_OFFSET: usize = 4 + 2 + 32 + 1;
        aad.get_mut(SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32)?.fill(0);
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &auth_key).ok()?);
        let nonce = aead::Nonce::try_assume_unique_for_key(&ch.random[20..32]).ok()?;
        let mut sealed: [u8; 32] = ch.session_id.try_into().ok()?;
        let plain = key.open_in_place(nonce, aead::Aad::from(&aad), &mut sealed).ok()?;
        let time = u32::from_be_bytes(plain[4..8].try_into().ok()?) as u64;
        let short_id: [u8; 8] = plain[8..16].try_into().ok()?;
        if !self.short_ids.contains(&short_id) {
            return None;
        }
        if self.max_time_diff > 0 {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
            if now.abs_diff(time) > self.max_time_diff {
                crate::log_debug!("client clock differs by {}s, refusing", now.abs_diff(time));
                return None;
            }
            // A captured ClientHello must not work twice.
            let id: [u8; 32] = ch.session_id.try_into().ok()?;
            let ttl = Duration::from_secs(self.max_time_diff * 2 + 1);
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            if seen.len() >= 4096 {
                seen.retain(|_, t| t.elapsed() < ttl);
            }
            if seen.insert(id, Instant::now()).is_some_and(|t| t.elapsed() < ttl) {
                return None;
            }
        }
        Some(auth_key)
    }

    /// Runs the server side for one TCP connection. `Ok(None)` means the peer
    /// was not one of ours and has been served by the destination site.
    pub async fn accept(&self, mut client: TcpStream) -> Result<Option<Session>> {
        let mut dest = timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.dest))
            .await
            .context("destination connect timeout")?
            .context("destination unreachable")?;
        let _ = dest.set_nodelay(true);

        let mut inbound = Vec::with_capacity(4096);
        let collected: std::result::Result<Result<Option<(Vec<u8>, usize)>>, _> = timeout(HELLO_TIMEOUT, async {
            loop {
                let mut chunk = [0u8; 4096];
                tokio::select! {
                    n = client.read(&mut chunk) => {
                        let n = n?;
                        if n == 0 {
                            // Let the relay pass the half-close on to the site.
                            return Ok(None);
                        }
                        dest.write_all(&chunk[..n]).await?;
                        inbound.extend_from_slice(&chunk[..n]);
                        match hello::collect_client_hello(&inbound) {
                            Collect::NeedMore => {}
                            Collect::Invalid => return Ok(None),
                            Collect::Complete(msg, used) => return Ok(Some((msg, used))),
                        }
                    }
                    // The site answered (or hung up) first: just relay.
                    r = dest.readable() => {
                        r?;
                        return Ok(None);
                    }
                }
            }
        })
        .await;
        // A silent or slow peer is left to the site: it decides when to hang up.
        let collected = match collected {
            Ok(r) => r?,
            Err(_) => None,
        };

        let authed = collected.and_then(|(msg, used)| {
            let ch = hello::parse_client_hello(&msg)?;
            let key = self.authenticate(&msg, &ch)?;
            let alpn = ch.alpn.first().map(|a| a.to_vec());
            let name = ch.server_name?.to_string();
            Some((msg, used, key, name, alpn))
        });
        let Some((msg, used, auth_key, name, alpn)) = authed else {
            fallback(client, dest, Vec::new()).await;
            return Ok(None);
        };

        // Record the shape of the site's answer to this very ClientHello.
        let flight = match timeout(FLIGHT_TIMEOUT, read_flight(&mut dest)).await {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => return Err(e.context("reading destination handshake")),
            Err(_) => bail!("destination handshake timeout"),
        };
        let flight = match flight {
            Ok(f) => f,
            Err(raw) => {
                crate::log_info!(
                    "destination {} is not usable for REALITY (needs TLS 1.3 + X25519)",
                    self.dest
                );
                fallback(client, dest, raw).await;
                return Ok(None);
            }
        };
        drop(dest);

        let leftover = inbound.split_off(used);
        let post_handshake = self.shapes.get(&name, alpn.as_deref());
        let session = timeout(
            FLIGHT_TIMEOUT,
            self.handshake(client, leftover, &msg, &auth_key, flight, &post_handshake),
        )
        .await
        .context("handshake timeout")??;
        Ok(Some(session))
    }

    async fn handshake(
        &self,
        client: TcpStream,
        leftover: Vec<u8>,
        client_hello: &[u8],
        auth_key: &[u8; 32],
        flight: Flight,
        post_handshake: &[usize],
    ) -> Result<Session> {
        let ch = hello::parse_client_hello(client_hello).context("ClientHello")?;
        let Flight {
            mut server_hello,
            parsed,
            record_lens,
        } = flight;
        let suite = Suite::from_id(parsed.suite).context("unsupported cipher suite")?;
        if !ch.cipher_suites.contains(&parsed.suite) {
            bail!("destination picked a suite the client did not offer");
        }

        // Our own key share, written into the site's ServerHello.
        let peer_share = ch
            .key_shares
            .iter()
            .find(|(g, _)| *g == parsed.group)
            .map(|(_, k)| *k)
            .context("no matching key share")?;
        let ephemeral = StaticSecret::from(self.random::<32>()?);
        let ours = PublicKey::from(&ephemeral);
        let mut shared = Vec::with_capacity(64);
        let mut share = Vec::with_capacity(parsed.key_len);
        let peer_x25519: [u8; 32] = if parsed.group == GROUP_X25519_MLKEM768 {
            if peer_share.len() != MLKEM768_EK_LEN + 32 {
                bail!("bad hybrid key share");
            }
            let encoded = peer_share[..MLKEM768_EK_LEN].try_into().context("ML-KEM key")?;
            let ek = EncapsulationKey::<MlKem768>::new(&encoded).map_err(|_| anyhow!("invalid ML-KEM key"))?;
            let m = self.random::<32>()?.into();
            let (ciphertext, secret) = ek.encapsulate_deterministic(&m);
            debug_assert_eq!(ciphertext.len(), MLKEM768_CT_LEN);
            share.extend_from_slice(ciphertext.as_slice());
            shared.extend_from_slice(secret.as_slice());
            peer_share[MLKEM768_EK_LEN..].try_into()?
        } else {
            peer_share.try_into().context("bad X25519 share")?
        };
        let dh = ephemeral.diffie_hellman(&PublicKey::from(peer_x25519));
        if !dh.was_contributory() {
            bail!("low order key share");
        }
        shared.extend_from_slice(dh.as_bytes());
        share.extend_from_slice(ours.as_bytes());
        server_hello[parsed.key_offset..parsed.key_offset + parsed.key_len].copy_from_slice(&share);

        // Key schedule.
        let zeros = vec![0u8; suite.hash_len()];
        let empty = suite.empty_hash();
        let early = suite.extract(&zeros, &zeros);
        let hs_secret = suite.extract(&suite.derive_secret(&early, "derived", &empty), &shared);
        let mut transcript = suite.transcript();
        transcript.update(client_hello);
        transcript.update(&server_hello);
        let th = transcript.clone().finish();
        let client_hs = suite.derive_secret(&hs_secret, "c hs traffic", th.as_ref());
        let server_hs = suite.derive_secret(&hs_secret, "s hs traffic", th.as_ref());

        // EncryptedExtensions, Certificate, CertificateVerify, Finished.
        let ee = handshake_msg(8, &[0, 0]);
        transcript.update(&ee);

        let mut cert = self.cert_template.clone();
        let mac = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, auth_key),
            self.signing_key.public_key().as_ref(),
        );
        let sig_start = cert.len() - 64;
        cert[sig_start..].copy_from_slice(mac.as_ref());
        let mut body = vec![0]; // empty certificate_request_context
        body.extend_from_slice(&((cert.len() + 5) as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&cert);
        body.extend_from_slice(&[0, 0]);
        let certificate = handshake_msg(11, &body);
        transcript.update(&certificate);

        let mut to_sign = vec![0x20u8; 64];
        to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        to_sign.extend_from_slice(transcript.clone().finish().as_ref());
        let signature = self.signing_key.sign(&to_sign);
        let mut body = vec![0x08, 0x07, 0, 64];
        body.extend_from_slice(signature.as_ref());
        let verify = handshake_msg(15, &body);
        transcript.update(&verify);

        let finished_key = suite.expand_label(&server_hs, "finished", b"", suite.hash_len());
        let finished = handshake_msg(20, &suite.mac(&finished_key, transcript.clone().finish().as_ref()));
        transcript.update(&finished);

        // Assemble the flight with the same record layout as the site.
        let mut out = vec![CT_HANDSHAKE, 3, 3];
        out.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
        out.extend_from_slice(&server_hello);
        out.extend_from_slice(&[CT_CCS, 3, 3, 0, 1, 1]);
        let mut server_crypter = suite.crypter(&server_hs)?;
        if record_lens.len() == 1 {
            let all = [ee, certificate, verify, finished].concat();
            server_crypter.seal(CT_HANDSHAKE, &all, record_lens[0], &mut out)?;
        } else {
            for (i, m) in [ee, certificate, verify, finished].iter().enumerate() {
                let target = record_lens.get(i).copied().unwrap_or(0);
                server_crypter.seal(CT_HANDSHAKE, m, target, &mut out)?;
            }
        }

        let master = suite.extract(&suite.derive_secret(&hs_secret, "derived", &empty), &zeros);
        let th = transcript.clone().finish();
        let client_app = suite.derive_secret(&master, "c ap traffic", th.as_ref());
        let server_app = suite.derive_secret(&master, "s ap traffic", th.as_ref());

        let _ = client.set_nodelay(true);
        let (mut rd, mut wr) = client.into_split();
        wr.write_all(&out).await?;

        // Client's ChangeCipherSpec (optional) and Finished.
        let mut records = RecordBuf::new(leftover);
        let mut client_crypter = suite.crypter(&client_hs)?;
        let finished_key = suite.expand_label(&client_hs, "finished", b"", suite.hash_len());
        let expected = handshake_msg(20, &suite.mac(&finished_key, th.as_ref()));
        let mut got = Vec::new();
        let mut skipped = 0;
        while got.len() < expected.len() {
            let range = records.next(&mut rd).await?.context("closed during handshake")?;
            let rec = records.slice_mut(range);
            match rec[0] {
                CT_CCS if skipped < 2 => skipped += 1,
                CT_APPDATA => {
                    let header = [rec[0], rec[1], rec[2], rec[3], rec[4]];
                    let (content_type, len) = client_crypter.open(header, &mut rec[5..])?;
                    if content_type != CT_HANDSHAKE || len == 0 {
                        bail!("client rejected the handshake");
                    }
                    got.extend_from_slice(&rec[5..5 + len]);
                }
                other => bail!("unexpected record {other} during handshake"),
            }
        }
        // Constant time comparison.
        if got.len() != expected.len() || got.iter().zip(&expected).fold(0, |d, (a, b)| d | (a ^ b)) != 0 {
            bail!("bad client Finished");
        }

        // Imitate the site's post-handshake records (session tickets) with
        // empty application data records of the same size.
        let mut server_app_crypter = suite.crypter(&server_app)?;
        let mut tickets = Vec::new();
        for &len in post_handshake {
            server_app_crypter.seal(CT_APPDATA, &[], len, &mut tickets)?;
        }
        if !tickets.is_empty() {
            wr.write_all(&tickets).await?;
        }

        Ok(Session {
            reader: TlsReader {
                rd,
                records,
                crypter: suite.crypter(&client_app)?,
            },
            writer: TlsWriter::new(wr, server_app_crypter),
        })
    }
}

struct Flight {
    server_hello: Vec<u8>,
    parsed: hello::ServerHello,
    /// One length when the site coalesces its messages, otherwise four.
    record_lens: Vec<usize>,
}

/// Reads the destination's first flight. `Err(raw)` returns the bytes consumed
/// so far when the answer is not one we can imitate.
async fn read_flight(dest: &mut TcpStream) -> Result<std::result::Result<Flight, Vec<u8>>> {
    let mut raw = Vec::new();

    async fn record(dest: &mut TcpStream, raw: &mut Vec<u8>) -> Result<Option<(usize, usize)>> {
        let start = raw.len();
        let mut header = [0u8; 5];
        dest.read_exact(&mut header).await?;
        raw.extend_from_slice(&header);
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[1] != 3 || len > tls13::MAX_CIPHERTEXT {
            return Ok(None);
        }
        raw.resize(start + 5 + len, 0);
        dest.read_exact(&mut raw[start + 5..]).await?;
        Ok(Some((start, 5 + len)))
    }

    let Some((start, len)) = record(dest, &mut raw).await? else {
        return Ok(Err(raw));
    };
    if raw[start] != CT_HANDSHAKE {
        return Ok(Err(raw));
    }
    let server_hello = raw[start + 5..start + len].to_vec();
    let Some(parsed) = hello::parse_server_hello(&server_hello) else {
        return Ok(Err(raw));
    };

    let Some((start, len)) = record(dest, &mut raw).await? else {
        return Ok(Err(raw));
    };
    if raw[start] != CT_CCS || len != 6 {
        return Ok(Err(raw));
    }

    let mut record_lens = Vec::with_capacity(4);
    while record_lens.len() < 4 {
        let Some((start, len)) = record(dest, &mut raw).await? else {
            return Ok(Err(raw));
        };
        if raw[start] != CT_APPDATA {
            return Ok(Err(raw));
        }
        record_lens.push(len);
        // A large first record means EE..Finished arrived coalesced.
        if record_lens.len() == 1 && len > 512 {
            break;
        }
    }
    Ok(Ok(Flight {
        server_hello,
        parsed,
        record_lens,
    }))
}

/// Connects an unauthenticated peer to the destination site.
async fn fallback(mut client: TcpStream, dest: TcpStream, already_read: Vec<u8>) {
    if !already_read.is_empty() && client.write_all(&already_read).await.is_err() {
        return;
    }
    let _ = crate::relay::splice_both(client, dest, FALLBACK_IDLE).await;
}
