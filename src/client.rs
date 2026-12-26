//! Client side of REALITY, used between the two servers of a cascade. The
//! ClientHello reproduces the layout Xray's "firefox" fingerprint sends, so the
//! link looks like a browser visiting the borrowed site.

use crate::hello::{self, GROUP_X25519, GROUP_X25519_MLKEM768, MLKEM768_CT_LEN};
use crate::stream::{RecordBuf, TlsReader, TlsWriter};
use crate::tls13::{CT_APPDATA, CT_CCS, CT_HANDSHAKE, Suite, handshake_msg};
use anyhow::{Context, Result, anyhow, bail};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, MlKem768};
use ring::rand::SystemRandom;
use ring::{aead, agreement, hmac, signature};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

/// Client version announced inside the session id.
const VERSION: [u8; 3] = [26, 12, 22];
const SESSION_ID_OFFSET: usize = 4 + 2 + 32 + 1;
const REFUSED: &str = "the server did not recognise this client: wrong or outdated link, or clocks differ";

pub struct Params {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
}

fn vec16(body: &[u8]) -> Vec<u8> {
    [&(body.len() as u16).to_be_bytes()[..], body].concat()
}

fn extension(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&vec16(body));
}

fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

struct Keys {
    x25519: StaticSecret,
    mlkem: DecapsulationKey<MlKem768>,
}

/// The complete handshake message, session id still zero.
fn client_hello(sni: &str, keys: &Keys) -> Result<Vec<u8>> {
    let x25519 = PublicKey::from(&keys.x25519);
    let mlkem = keys.mlkem.encapsulation_key().to_bytes();
    // A P-256 share is part of the fingerprint; no REALITY server selects it.
    let rng = SystemRandom::new();
    let p256 = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
        .and_then(|k| k.compute_public_key())
        .map_err(|_| anyhow!("P-256 key"))?;

    let mut ext = Vec::new();
    let name = [&[0u8][..], &vec16(sni.as_bytes())].concat();
    extension(&mut ext, 0, &vec16(&name));
    extension(&mut ext, 23, &[]); // extended_master_secret
    extension(&mut ext, 65281, &[0]); // renegotiation_info
    extension(
        &mut ext,
        10,
        &vec16(&u16s(&[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101])),
    );
    extension(&mut ext, 11, &[1, 0]); // ec_point_formats
    extension(&mut ext, 16, &vec16(b"\x02h2\x08http/1.1"));
    extension(&mut ext, 5, &[1, 0, 0, 0, 0]); // status_request
    extension(&mut ext, 34, &vec16(&u16s(&[0x0403, 0x0503, 0x0603, 0x0203]))); // delegated_credential
    extension(&mut ext, 18, &[]); // signed_certificate_timestamp
    let mut shares = Vec::new();
    extension(
        &mut shares,
        GROUP_X25519_MLKEM768,
        &[mlkem.as_slice(), x25519.as_bytes()].concat(),
    );
    extension(&mut shares, GROUP_X25519, x25519.as_bytes());
    extension(&mut shares, 0x0017, p256.as_ref());
    extension(&mut ext, 51, &vec16(&shares));
    extension(&mut ext, 43, &[4, 3, 4, 3, 3]); // supported_versions
    let algorithms = [
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
    ];
    extension(&mut ext, 13, &vec16(&u16s(&algorithms)));
    extension(&mut ext, 28, &[0x40, 0x01]); // record_size_limit
    extension(&mut ext, 27, &[6, 0, 1, 0, 2, 0, 3]); // compress_certificate
    // GREASE encrypted_client_hello, random content of the usual size.
    let random = crate::config::random::<32>()?;
    let mut ech = vec![0, 0, 1, 0, if random[0] & 1 == 0 { 1 } else { 3 }, random[1]];
    let mut encapsulated = vec![0u8; 32];
    let mut payload = vec![0u8; 239];
    getrandom::fill(&mut encapsulated).map_err(|e| anyhow!("rng: {e}"))?;
    getrandom::fill(&mut payload).map_err(|e| anyhow!("rng: {e}"))?;
    ech.extend_from_slice(&vec16(&encapsulated));
    ech.extend_from_slice(&vec16(&payload));
    extension(&mut ext, 0xfe0d, &ech);

    let mut body = vec![3, 3];
    body.extend_from_slice(&crate::config::random::<32>()?);
    body.push(32);
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&vec16(&u16s(&[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c,
        0x009d, 0x002f, 0x0035,
    ])));
    body.extend_from_slice(&[1, 0]); // compression methods
    body.extend_from_slice(&vec16(&ext));
    Ok(handshake_msg(1, &body))
}

/// Hides time and short id in the session id, readable only by the server.
fn seal_session_id(hello: &mut [u8], keys: &Keys, params: &Params) -> Result<[u8; 32]> {
    let random: [u8; 32] = hello[6..38].try_into()?;
    let shared = keys.x25519.diffie_hellman(&PublicKey::from(params.public_key));
    if !shared.was_contributory() {
        bail!("bad server public key");
    }
    let sha256 = Suite::from_id(0x1301).context("suite")?;
    let prk = sha256.extract(&random[..20], shared.as_bytes());
    let auth_key: [u8; 32] = sha256
        .mac(&prk, b"REALITY\x01")
        .try_into()
        .map_err(|_| anyhow!("key"))?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32;
    let mut plain = [0u8; 16];
    plain[..3].copy_from_slice(&VERSION);
    plain[4..8].copy_from_slice(&now.to_be_bytes());
    plain[8..].copy_from_slice(&params.short_id);
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &auth_key).map_err(|_| anyhow!("key"))?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..]).map_err(|_| anyhow!("nonce"))?;
    let tag = aead::LessSafeKey::new(key)
        .seal_in_place_separate_tag(nonce, aead::Aad::from(&*hello), &mut plain)
        .map_err(|_| anyhow!("seal"))?;
    let session_id = &mut hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32];
    session_id[..16].copy_from_slice(&plain);
    session_id[16..].copy_from_slice(tag.as_ref());
    Ok(auth_key)
}

/// Extracts the Ed25519 key of a REALITY certificate and checks that its
/// "signature" is the HMAC only our server can compute.
fn verify_certificate(message: &[u8], auth_key: &[u8; 32]) -> Option<[u8; 32]> {
    const SPKI: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let mut r = hello::Reader::new(message.get(4..)?);
    r.vec8()?;
    r.u24()?;
    let len = r.u24()?;
    let cert = r.take(len)?;
    let at = cert.windows(SPKI.len()).position(|w| w == SPKI)? + SPKI.len();
    let public_key: [u8; 32] = cert.get(at..at + 32)?.try_into().ok()?;
    let mac = cert.get(cert.len().checked_sub(64)?..)?;
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA512, auth_key), &public_key, mac).ok()?;
    Some(public_key)
}

pub async fn connect(stream: TcpStream, params: &Params) -> Result<(TlsReader, TlsWriter)> {
    let keys = Keys {
        x25519: StaticSecret::from(crate::config::random::<32>()?),
        mlkem: DecapsulationKey::<MlKem768>::from_seed(crate::config::random::<64>()?.into()),
    };
    let mut hello = client_hello(&params.server_name, &keys)?;
    let auth_key = seal_session_id(&mut hello, &keys, params)?;

    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();
    let mut out = vec![CT_HANDSHAKE, 3, 1];
    out.extend_from_slice(&vec16(&hello));
    wr.write_all(&out).await?;

    let mut records = RecordBuf::new(Vec::with_capacity(8192));
    let range = records.next(&mut rd).await?.context(REFUSED)?;
    let record = records.slice_mut(range);
    if record[0] != CT_HANDSHAKE {
        bail!(REFUSED);
    }
    let server_hello = record[5..].to_vec();
    let parsed = hello::parse_server_hello(&server_hello).context(REFUSED)?;
    let suite = Suite::from_id(parsed.suite).context(REFUSED)?;
    let share = &server_hello[parsed.key_offset..parsed.key_offset + parsed.key_len];

    let mut shared = Vec::with_capacity(64);
    let peer: [u8; 32] = if parsed.group == GROUP_X25519_MLKEM768 {
        let ciphertext = share[..MLKEM768_CT_LEN].try_into().context("ML-KEM ciphertext")?;
        shared.extend_from_slice(keys.mlkem.decapsulate(&ciphertext).as_slice());
        share[MLKEM768_CT_LEN..].try_into()?
    } else {
        share.try_into()?
    };
    let dh = keys.x25519.diffie_hellman(&PublicKey::from(peer));
    if !dh.was_contributory() {
        bail!("low order key share");
    }
    shared.extend_from_slice(dh.as_bytes());

    let zeros = vec![0u8; suite.hash_len()];
    let empty = suite.empty_hash();
    let early = suite.extract(&zeros, &zeros);
    let hs_secret = suite.extract(&suite.derive_secret(&early, "derived", &empty), &shared);
    let mut transcript = suite.transcript();
    transcript.update(&hello);
    transcript.update(&server_hello);
    let th = transcript.clone().finish();
    let client_hs = suite.derive_secret(&hs_secret, "c hs traffic", th.as_ref());
    let server_hs = suite.derive_secret(&hs_secret, "s hs traffic", th.as_ref());

    // EncryptedExtensions, Certificate, CertificateVerify, Finished.
    let mut decrypt = suite.crypter(&server_hs)?;
    let mut messages = Vec::new();
    let mut consumed = 0;
    let mut expected = [8u8, 11, 15, 20].into_iter().peekable();
    let mut server_key = None;
    while expected.peek().is_some() {
        // Take the next whole handshake message, reading records as needed.
        let available = &messages[consumed..];
        let length = (available.len() >= 4)
            .then(|| 4 + ((available[1] as usize) << 16 | (available[2] as usize) << 8 | available[3] as usize));
        let Some(length) = length.filter(|&n| n <= available.len()) else {
            if messages.len() > 64 * 1024 {
                bail!(REFUSED);
            }
            let range = records.next(&mut rd).await?.context(REFUSED)?;
            let record = records.slice_mut(range);
            match record[0] {
                CT_CCS => {}
                CT_APPDATA => {
                    let header = [record[0], record[1], record[2], record[3], record[4]];
                    let (content_type, n) = decrypt.open(header, &mut record[5..])?;
                    if content_type != CT_HANDSHAKE {
                        bail!(REFUSED);
                    }
                    messages.extend_from_slice(&record[5..5 + n]);
                }
                _ => bail!(REFUSED),
            }
            continue;
        };
        let message = &available[..length];
        if Some(message[0]) != expected.next() {
            bail!(REFUSED);
        }
        match message[0] {
            11 => server_key = Some(verify_certificate(message, &auth_key).context(REFUSED)?),
            15 => {
                let mut signed = vec![0x20u8; 64];
                signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                signed.extend_from_slice(transcript.clone().finish().as_ref());
                let key = signature::UnparsedPublicKey::new(&signature::ED25519, server_key.context(REFUSED)?);
                let sig = message.get(8..).context(REFUSED)?;
                key.verify(&signed, sig).map_err(|_| anyhow!("bad server signature"))?;
            }
            20 => {
                let finished_key = suite.expand_label(&server_hs, "finished", b"", suite.hash_len());
                let mac = suite.mac(&finished_key, transcript.clone().finish().as_ref());
                if message[4..] != mac[..] {
                    bail!("bad server Finished");
                }
            }
            _ => {}
        }
        transcript.update(message);
        consumed += length;
    }

    let th = transcript.finish();
    let master = suite.extract(&suite.derive_secret(&hs_secret, "derived", &empty), &zeros);
    let client_app = suite.derive_secret(&master, "c ap traffic", th.as_ref());
    let server_app = suite.derive_secret(&master, "s ap traffic", th.as_ref());

    let finished_key = suite.expand_label(&client_hs, "finished", b"", suite.hash_len());
    let finished = handshake_msg(20, &suite.mac(&finished_key, th.as_ref()));
    let mut out = vec![CT_CCS, 3, 3, 0, 1, 1];
    suite.crypter(&client_hs)?.seal(CT_HANDSHAKE, &finished, 0, &mut out)?;
    wr.write_all(&out).await?;

    Ok((
        TlsReader {
            rd,
            records,
            crypter: suite.crypter(&server_app)?,
        },
        TlsWriter::new(wr, suite.crypter(&client_app)?),
    ))
}
