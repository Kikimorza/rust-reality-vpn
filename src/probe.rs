//! Looks at the destination site the way a browser would: is it usable for
//! REALITY, and what does it send after the handshake?

use anyhow::{Context, Result, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::HashMap;
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const ALPN_VARIANTS: [&[&[u8]]; 3] = [&[], &[b"http/1.1"], &[b"h2", b"http/1.1"]];

fn alpn_class(first: Option<&[u8]>) -> usize {
    match first {
        None => 0,
        Some(b"h2") => 2,
        Some(_) => 1,
    }
}

/// Sizes of the site's post-handshake records per (server name, ALPN class).
#[derive(Default)]
pub struct Shapes {
    map: RwLock<HashMap<(String, usize), Vec<usize>>>,
}

impl Shapes {
    pub fn get(&self, name: &str, alpn: Option<&[u8]>) -> Vec<usize> {
        let map = self.map.read().unwrap_or_else(|e| e.into_inner());
        map.get(&(name.to_string(), alpn_class(alpn)))
            .cloned()
            .unwrap_or_default()
    }

    /// Blocking; run on a blocking thread. True if every probe succeeded.
    pub fn learn(&self, dest: &str, names: &[String]) -> bool {
        let mut complete = true;
        for name in names {
            for (class, alpn) in ALPN_VARIANTS.iter().enumerate() {
                match probe(dest, name, alpn, false) {
                    Ok(r) => {
                        let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
                        map.insert((name.clone(), class), r.post_handshake);
                    }
                    Err(e) => {
                        complete = false;
                        crate::log_info!("probe of {dest} ({name}) failed: {e:#}");
                    }
                }
            }
        }
        complete
    }
}

pub struct Report {
    pub tls13: bool,
    pub h2: bool,
    pub handshake: Duration,
    pub post_handshake: Vec<usize>,
}

/// Used only while measuring record sizes, where the certificate is irrelevant:
/// the site is chosen by the administrator and nothing is sent to it.
#[derive(Debug)]
struct AnyCertificate(rustls::crypto::WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// `verify` checks the certificate chain the way a browser would.
pub fn probe(dest: &str, name: &str, alpn: &[&[u8]], verify: bool) -> Result<Report> {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    // REALITY needs the site to accept X25519, so offer nothing else.
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let algorithms = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !verify {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(AnyCertificate(algorithms)));
    }
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    let addr = dest.to_socket_addrs()?.next().context("no address")?;
    let started = Instant::now();
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(8))?;
    sock.set_read_timeout(Some(Duration::from_secs(8)))?;
    sock.set_write_timeout(Some(Duration::from_secs(8)))?;
    let mut conn = ClientConnection::new(Arc::new(config), ServerName::try_from(name.to_string())?)?;
    while conn.is_handshaking() {
        if started.elapsed() > Duration::from_secs(15) {
            bail!("handshake too slow");
        }
        conn.complete_io(&mut sock)?;
    }
    while conn.wants_write() {
        conn.write_tls(&mut sock)?;
    }
    let handshake = started.elapsed();

    // Whatever arrives now is post-handshake data; we only need record sizes.
    sock.set_read_timeout(Some(Duration::from_millis(1500)))?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let reading = Instant::now();
    while data.len() < 32 * 1024 && reading.elapsed() < Duration::from_secs(3) {
        match sock.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&chunk[..n]),
        }
    }
    let mut post_handshake = Vec::new();
    let mut rest = data.as_slice();
    while rest.len() >= 5 && rest.starts_with(&[23, 3, 3]) && post_handshake.len() < 4 {
        let len = 5 + u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if len > rest.len() || len > 2048 {
            break;
        }
        post_handshake.push(len);
        rest = &rest[len..];
    }

    Ok(Report {
        tls13: conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        h2: conn.alpn_protocol() == Some(b"h2"),
        handshake,
        post_handshake,
    })
}
