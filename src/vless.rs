//! VLESS request header.

use crate::hello::Reader;
use crate::net::{Host, Target};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;
pub const FLOW_VISION: &[u8] = b"xtls-rprx-vision";

pub struct Request {
    pub uuid: [u8; 16],
    pub flow: Vec<u8>,
    pub command: u8,
    /// Absent for mux requests.
    pub target: Option<Target>,
}

pub enum Parsed {
    NeedMore,
    Invalid,
    Ok(Request, usize),
}

/// `atyp` followed by the address, as used by VLESS and XUDP.
pub fn read_host(r: &mut Reader<'_>) -> Option<Option<Host>> {
    Some(match r.u8()? {
        1 => Some(Host::Ip(Ipv4Addr::from(<[u8; 4]>::try_from(r.take(4)?).ok()?).into())),
        2 => {
            let name = r.vec8()?;
            std::str::from_utf8(name)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| Host::Name(s.to_string()))
        }
        3 => Some(Host::Ip(Ipv6Addr::from(<[u8; 16]>::try_from(r.take(16)?).ok()?).into())),
        _ => None,
    })
}

pub fn parse(data: &[u8]) -> Parsed {
    let mut r = Reader::new(data);
    let inner = |r: &mut Reader<'_>| -> Option<Option<Request>> {
        if r.u8()? != 0 {
            return Some(None);
        }
        let uuid = r.take(16)?.try_into().ok()?;
        // Addons protobuf: only field 1 (flow, a string) matters.
        let addons = r.vec8()?;
        let flow = match addons {
            [0x0a, n, rest @ ..] if rest.len() >= *n as usize => rest[..*n as usize].to_vec(),
            _ => Vec::new(),
        };
        let command = r.u8()?;
        let target = match command {
            CMD_TCP | CMD_UDP => {
                let port = r.u16()?;
                match read_host(r)? {
                    Some(host) => Some(Target { host, port }),
                    None => return Some(None),
                }
            }
            CMD_MUX => None,
            _ => return Some(None),
        };
        Some(Some(Request {
            uuid,
            flow,
            command,
            target,
        }))
    };
    match inner(&mut r) {
        None => Parsed::NeedMore,
        Some(None) => Parsed::Invalid,
        Some(Some(req)) => Parsed::Ok(req, r.pos()),
    }
}
