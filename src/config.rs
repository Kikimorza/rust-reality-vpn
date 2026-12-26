//! Configuration file, key material and client share links.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub id: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    /// Real site whose TLS handshake is borrowed, `host:port`.
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub short_ids: Vec<String>,
    /// Allowed client clock skew in seconds, 0 = no check.
    #[serde(default = "default_time_diff")]
    pub max_time_diff: u64,
    #[serde(default = "yes")]
    pub block_private: bool,
    #[serde(default = "default_blocked_ports")]
    pub blocked_ports: Vec<u16>,
    /// Addresses written into share links.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Browser TLS fingerprint clients are asked to imitate.
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    /// Path of the XHTTP transport; empty disables it.
    #[serde(default)]
    pub xhttp_path: String,
    /// `vless://` XHTTP link of the exit server; empty to connect directly.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream: String,
    pub users: Vec<User>,
}

fn default_time_diff() -> u64 {
    120
}
fn default_fingerprint() -> String {
    "firefox".into()
}
fn yes() -> bool {
    true
}
fn default_blocked_ports() -> Vec<u16> {
    vec![25]
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("not a hex string: {s}");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("hex"))
        .collect()
}

pub fn new_uuid() -> Result<String> {
    let mut b = random::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let raw = unhex(&s.replace('-', ""))?;
    raw.try_into().map_err(|_| anyhow::anyhow!("bad UUID: {s}"))
}

/// Short ids are up to 8 bytes, zero padded on the wire.
pub fn parse_short_id(s: &str) -> Result<[u8; 8]> {
    let raw = unhex(s)?;
    if raw.len() > 8 {
        bail!("short id longer than 16 hex digits");
    }
    let mut id = [0u8; 8];
    id[..raw.len()].copy_from_slice(&raw);
    Ok(id)
}

pub fn parse_key(s: &str) -> Result<[u8; 32]> {
    let raw = B64.decode(s.trim()).context("private_key is not base64url")?;
    raw.try_into()
        .map_err(|_| anyhow::anyhow!("private_key must be 32 bytes"))
}

pub fn public_key(private_key: &str) -> Result<String> {
    let secret = StaticSecret::from(parse_key(private_key)?);
    Ok(B64.encode(PublicKey::from(&secret).as_bytes()))
}

pub fn new_private_key() -> Result<String> {
    Ok(B64.encode(StaticSecret::from(random::<32>()?).to_bytes()))
}

pub fn new_short_id() -> Result<String> {
    Ok(hex(&random::<8>()?))
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => (c as char).to_string(),
            _ => format!("%{c:02X}"),
        })
        .collect()
}

impl Config {
    pub fn load(path: &str) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?;
        toml::from_str(&text).with_context(|| format!("invalid config {path}"))
    }

    /// Atomically replaces the file, keeping it private and keeping its owner.
    pub fn save(&self, path: &str) -> Result<()> {
        let tmp = format!("{path}.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(toml::to_string_pretty(self)?.as_bytes())?;
        if let Ok(meta) = std::fs::metadata(path) {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            f.set_permissions(std::fs::Permissions::from_mode(meta.permissions().mode() & 0o777))?;
            std::os::unix::fs::fchown(&f, Some(meta.uid()), Some(meta.gid()))?;
        }
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn port(&self) -> Result<u16> {
        let (_, port) = self.listen.rsplit_once(':').context("listen needs a port")?;
        Ok(port.parse()?)
    }

    pub fn links(&self) -> Result<Vec<String>> {
        let pbk = public_key(&self.private_key)?;
        let sni = self.server_names.first().context("server_names is empty")?;
        let sid = self.short_ids.first().context("short_ids is empty")?;
        let port = self.port()?;
        let mut out = Vec::new();
        for user in &self.users {
            for address in &self.addresses {
                let v6 = address.contains(':');
                let host = if v6 { format!("[{address}]") } else { address.clone() };
                let family = if v6 { "ipv6" } else { "ipv4" };
                let base = format!(
                    "vless://{}@{host}:{port}?encryption=none&security=reality&sni={sni}&fp={}&pbk={pbk}&sid={sid}",
                    user.id, self.fingerprint
                );
                if !self.xhttp_path.is_empty() {
                    out.push(format!(
                        "{base}&type=xhttp&path={}&mode=stream-one#{}",
                        percent(&self.xhttp_path),
                        percent(&format!("{}-xhttp-{family}", user.name))
                    ));
                }
                out.push(format!(
                    "{base}&type=tcp&flow=xtls-rprx-vision#{}",
                    percent(&format!("{}-vision-{family}", user.name))
                ));
            }
        }
        Ok(out)
    }
}
