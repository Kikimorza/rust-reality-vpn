mod client;
mod config;
mod hello;
mod net;
mod probe;
mod reality;
mod relay;
mod server;
mod stream;
mod tls13;
mod udp;
mod upstream;
mod vision;
mod vless;
mod xhttp;

use anyhow::{Context, Result, bail};
use config::{Config, User};
use std::sync::atomic::{AtomicBool, Ordering};

pub static VERBOSE: AtomicBool = AtomicBool::new(false);

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => { eprintln!($($arg)*) };
}

/// Per-connection details; off by default so the server keeps no access log.
#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!($($arg)*)
        }
    };
}

const DEFAULT_CONFIG: &str = "/etc/rrvpn/config.toml";

const USAGE: &str = "rrvpn - VLESS + REALITY + Vision server

  rrvpn run      [-c FILE] [-v]        start the server
  rrvpn init     --sni DOMAIN --address IP [--address IP6] [--dest HOST:PORT]
                 [--port 443] [--upstream LINK] [-c FILE] [--force]
  rrvpn set      [--sni DOMAIN] [--dest HOST:PORT] [--port N] [--address IP]...
                 change settings, keeping keys and users
  rrvpn set      --upstream LINK | --direct
                 cascade: send all traffic through another server, or stop
  rrvpn test-upstream [-c FILE]        is the next server of the cascade working?
  rrvpn links    [-c FILE] [--qr]      print client links
  rrvpn adduser  NAME [-c FILE]        add a user (restart the service after)
  rrvpn deluser  NAME [-c FILE]        remove a user
  rrvpn check    DOMAIN[:PORT]         is this site usable as a REALITY dest?
  rrvpn version";

struct Args {
    items: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        let found = self.items.iter().position(|a| a == name);
        found.map(|i| self.items.remove(i)).is_some()
    }
    fn value(&mut self, name: &str) -> Result<Option<String>> {
        let Some(i) = self.items.iter().position(|a| a == name) else {
            return Ok(None);
        };
        if i + 1 >= self.items.len() {
            bail!("{name} needs a value");
        }
        self.items.remove(i);
        Ok(Some(self.items.remove(i)))
    }
    fn positional(&mut self) -> Option<String> {
        (!self.items.is_empty()).then(|| self.items.remove(0))
    }
    fn done(&self) -> Result<()> {
        if let Some(a) = self.items.first() {
            bail!("unexpected argument {a}");
        }
        Ok(())
    }
}

fn print_links(cfg: &Config, qr: bool) -> Result<()> {
    for link in cfg.links()? {
        println!("\n{link}");
        if qr {
            let code = qrcode::QrCode::with_error_correction_level(link.as_bytes(), qrcode::EcLevel::L)
                .map_err(|e| anyhow::anyhow!("QR: {e}"))?;
            println!("{}", code.render::<qrcode::render::unicode::Dense1x2>().build());
        }
    }
    Ok(())
}

fn init(mut args: Args, path: &str) -> Result<()> {
    let sni = args.value("--sni")?.context("--sni is required")?;
    let dest = args.value("--dest")?.unwrap_or_else(|| format!("{sni}:443"));
    let port: u16 = args.value("--port")?.map(|p| p.parse()).transpose()?.unwrap_or(443);
    let addresses = take_addresses(&mut args)?;
    let upstream = take_upstream(&mut args)?.unwrap_or_default();
    let force = args.flag("--force");
    args.done()?;
    if addresses.is_empty() {
        bail!("at least one --address is required");
    }
    if std::path::Path::new(path).exists() && !force {
        bail!("{path} already exists (use --force to replace keys and users)");
    }
    let cfg = Config {
        listen: format!("[::]:{port}"),
        dest,
        server_names: vec![sni],
        private_key: config::new_private_key()?,
        short_ids: vec![config::new_short_id()?],
        max_time_diff: 120,
        block_private: true,
        blocked_ports: vec![25],
        addresses,
        upstream,
        fingerprint: "firefox".into(),
        xhttp_path: format!("/{}/", config::new_short_id()?),
        users: vec![User {
            name: "user".into(),
            id: config::new_uuid()?,
        }],
    };
    cfg.save(path)?;
    println!("written {path}");
    Ok(())
}

/// Changes where and how the server is reached, keeping keys and users.
fn set(mut args: Args, path: &str) -> Result<()> {
    let mut cfg = Config::load(path)?;
    if let Some(sni) = args.value("--sni")? {
        cfg.dest = format!("{sni}:443");
        cfg.server_names = vec![sni];
    }
    if let Some(dest) = args.value("--dest")? {
        cfg.dest = dest;
    }
    if let Some(port) = args.value("--port")? {
        cfg.listen = format!("[::]:{}", port.parse::<u16>()?);
    }
    let addresses = take_addresses(&mut args)?;
    if !addresses.is_empty() {
        cfg.addresses = addresses;
    }
    if let Some(upstream) = take_upstream(&mut args)? {
        cfg.upstream = upstream;
    }
    if args.flag("--direct") {
        cfg.upstream.clear();
    }
    args.done()?;
    cfg.save(path)
}

/// `--upstream LINK`, checked for usability right away.
fn take_upstream(args: &mut Args) -> Result<Option<String>> {
    let Some(link) = args.value("--upstream")? else {
        return Ok(None);
    };
    upstream::Upstream::new(&link).context("--upstream")?;
    Ok(Some(link))
}

/// Is the next server of the cascade reachable, and does it reach the net?
fn test_upstream(path: &str) -> Result<()> {
    let cfg = Config::load(path)?;
    if cfg.upstream.is_empty() {
        bail!("no upstream configured");
    }
    let upstream = upstream::Upstream::new(&cfg.upstream)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let elapsed = runtime.block_on(upstream.test())?;
    println!("upstream works, round trip {}ms", elapsed.as_millis());
    Ok(())
}

fn take_addresses(args: &mut Args) -> Result<Vec<String>> {
    let mut addresses = Vec::new();
    while let Some(a) = args.value("--address")? {
        if a.parse::<std::net::IpAddr>().is_err() && a.contains([':', '/', '@', '?', '#', ' ']) {
            bail!("bad address {a}");
        }
        addresses.push(a);
    }
    Ok(addresses)
}

fn check(target: &str) -> Result<()> {
    let (host, dest) = match target.rsplit_once(':') {
        Some((h, _)) => (h.to_string(), target.to_string()),
        None => (target.to_string(), format!("{target}:443")),
    };
    let r = probe::probe(&dest, &host, &[b"h2", b"http/1.1"], true)?;
    println!(
        "{dest}: TLS1.3={} X25519=true h2={} handshake={}ms post-handshake={:?}",
        r.tls13,
        r.h2,
        r.handshake.as_millis(),
        r.post_handshake
    );
    if !(r.tls13 && r.h2) {
        bail!("not suitable: TLS 1.3 and HTTP/2 are required");
    }
    Ok(())
}

fn run_cli() -> Result<()> {
    let mut args = Args {
        items: std::env::args().skip(1).collect(),
    };
    let command = args.positional().unwrap_or_default();
    let path = args.value("-c")?.unwrap_or_else(|| DEFAULT_CONFIG.to_string());
    match command.as_str() {
        "run" => {
            VERBOSE.store(args.flag("-v"), Ordering::Relaxed);
            args.done()?;
            server::run(Config::load(&path)?)
        }
        "init" => init(args, &path),
        "set" => set(args, &path),
        "test-upstream" => {
            args.done()?;
            test_upstream(&path)
        }
        "links" => {
            let qr = args.flag("--qr");
            args.done()?;
            print_links(&Config::load(&path)?, qr)
        }
        "adduser" | "deluser" => {
            let name = args.positional().context("user name is required")?;
            args.done()?;
            let mut cfg = Config::load(&path)?;
            let existed = cfg.users.iter().any(|u| u.name == name);
            if command == "adduser" {
                if existed {
                    bail!("user {name} already exists");
                }
                cfg.users.push(User {
                    name,
                    id: config::new_uuid()?,
                });
                cfg.save(&path)?;
                print_links(&cfg, false)?;
            } else {
                if !existed {
                    bail!("no user {name}");
                }
                if cfg.users.len() == 1 {
                    bail!("cannot delete the last user; add another one first");
                }
                cfg.users.retain(|u| u.name != name);
                cfg.save(&path)?;
            }
            println!("\nRestart to apply: systemctl restart rrvpn");
            Ok(())
        }
        "check" => {
            let target = args.positional().context("domain is required")?;
            args.done()?;
            check(&target)
        }
        "version" | "--version" => {
            println!("rrvpn {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    }
}

fn main() {
    if let Err(e) = run_cli() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
