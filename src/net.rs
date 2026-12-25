//! Outbound connections: destination filtering and dual-stack dialing.

use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

#[derive(Debug, Clone)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

#[derive(Clone)]
pub struct Policy {
    /// Refuse the server's own and non-public addresses.
    pub block_private: bool,
    pub blocked_ports: Vec<u16>,
    /// Addresses of this server, which may sit behind NAT.
    pub own: Vec<IpAddr>,
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b)))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |a: u16, b: u16| Ipv4Addr::from((u32::from(a) << 16) | u32::from(b));
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    if s[0] == 0x64 && s[1] == 0xff9b {
        return s[2..6] == [0; 4] && public_v4(embedded(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return public_v4(embedded(s[1], s[2]));
    }
    // Only global unicast (2000::/3), minus documentation space.
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

impl Policy {
    pub fn allows(&self, addr: SocketAddr) -> bool {
        if self.blocked_ports.contains(&addr.port()) || addr.port() == 0 {
            return false;
        }
        if !self.block_private {
            return true;
        }
        let public = match addr.ip() {
            IpAddr::V4(v4) => public_v4(v4),
            IpAddr::V6(v6) => public_v6(v6),
        };
        // Azure's platform endpoint is a public address reachable only from VMs.
        let ip = addr.ip().to_canonical();
        if ip == IpAddr::from([168, 63, 129, 16]) || self.own.contains(&ip) {
            return false;
        }
        // Binding succeeds only for addresses assigned to this machine.
        public && std::net::UdpSocket::bind((addr.ip().to_canonical(), 0)).is_err()
    }

    pub async fn resolve(&self, target: &Target) -> Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = match &target.host {
            Host::Ip(ip) => vec![SocketAddr::new(ip.to_canonical(), target.port)],
            Host::Name(name) => timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((name.as_str(), target.port)))
                .await
                .context("DNS timeout")?
                .context("DNS failure")?
                .collect(),
        };
        let allowed: Vec<_> = addrs.into_iter().filter(|a| self.allows(*a)).collect();
        if allowed.is_empty() {
            bail!("destination not allowed");
        }
        Ok(allowed)
    }

    /// Happy Eyeballs: alternate address families and race the attempts.
    pub async fn connect(&self, target: &Target) -> Result<TcpStream> {
        let addrs = self.resolve(target).await?;
        let (mut first, mut second): (Vec<_>, Vec<_>) = {
            let v6_first = addrs[0].is_ipv6();
            addrs.into_iter().partition(|a| a.is_ipv6() == v6_first)
        };
        first.reverse();
        second.reverse();
        let mut queue = Vec::new();
        while !first.is_empty() || !second.is_empty() {
            queue.extend(first.pop());
            queue.extend(second.pop());
        }
        queue.truncate(6);

        let attempt = async {
            let mut set = JoinSet::new();
            let mut pending = queue.into_iter();
            let mut last = None;
            loop {
                if let Some(addr) = pending.next() {
                    set.spawn(TcpStream::connect(addr));
                }
                if set.is_empty() {
                    break;
                }
                let more = pending.len() > 0;
                tokio::select! {
                    Some(done) = set.join_next() => match done? {
                        Ok(stream) => return Ok(stream),
                        Err(e) => last = Some(e),
                    },
                    _ = sleep(ATTEMPT_DELAY), if more => {}
                }
            }
            match last {
                Some(e) => Err(anyhow::Error::from(e)),
                None => bail!("no address to connect to"),
            }
        };
        let stream = timeout(CONNECT_TIMEOUT, attempt).await.context("connect timeout")??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_destinations_are_refused() {
        let p = Policy {
            block_private: true,
            blocked_ports: vec![25],
            own: vec!["93.184.216.34".parse().unwrap()],
        };
        for a in [
            "127.0.0.1:80",
            "10.1.2.3:80",
            "192.168.0.1:80",
            "169.254.169.254:80",
            "100.64.0.1:80",
            "0.0.0.0:80",
            "224.0.0.1:80",
            "[::1]:80",
            "[::]:80",
            "[fe80::1]:80",
            "[fd00::1]:80",
            "[::ffff:127.0.0.1]:80",
            "93.184.216.34:80",
            "168.63.129.16:80",
            "[64:ff9b::7f00:1]:80",
            "[2002:7f00:1::]:80",
            "8.8.8.8:25",
        ] {
            assert!(!p.allows(a.parse().unwrap()), "{a}");
        }
        for a in ["8.8.8.8:53", "[2606:4700:4700::1111]:443"] {
            assert!(p.allows(a.parse().unwrap()), "{a}");
        }
    }
}
