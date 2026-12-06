//! IP address helpers: lenient parsing (leading zeros) and CIDR matching.

use crate::error::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parse an IPv4/IPv6 literal, accepting leading zeros in IPv4 octets (`192.030.0.6`).
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
    {
        let mut o = [0u8; 4];
        for (i, p) in parts.iter().enumerate() {
            o[i] = p.parse::<u16>().ok().filter(|v| *v <= 255)? as u8;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(o)));
    }
    None
}

/// A network (address plus prefix length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Parse `1.2.3.4`, `10.0.0.0/8`, `10.0.0.0/255.0.0.0` or `2001:db8::/32`.
    pub fn parse(s: &str) -> Result<IpNet> {
        let s = s.trim();
        let bad = || Error::Invalid {
            what: "network",
            detail: s.to_string(),
        };
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = parse_ip(a).ok_or_else(bad)?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => {
                if let Ok(n) = p.parse::<u8>() {
                    n
                } else if let (IpAddr::V4(_), Some(IpAddr::V4(m))) = (addr, parse_ip(p)) {
                    let bits = u32::from(m);
                    if bits.leading_ones() + bits.trailing_zeros() != 32 {
                        return Err(bad());
                    }
                    bits.leading_ones() as u8
                } else {
                    return Err(bad());
                }
            }
        };
        if prefix > max {
            return Err(bad());
        }
        Ok(IpNet { addr, prefix })
    }

    /// Whether `ip` falls inside this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                mask4(self.prefix) & u32::from(n) == mask4(self.prefix) & u32::from(i)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                mask6(self.prefix) & u128::from(n) == mask6(self.prefix) & u128::from(i)
            }
            (IpAddr::V4(n), IpAddr::V6(i)) => i.to_ipv4_mapped().is_some_and(|m| {
                IpNet {
                    addr: IpAddr::V4(n),
                    prefix: self.prefix,
                }
                .contains(IpAddr::V4(m))
            }),
            _ => false,
        }
    }
}

fn mask4(p: u8) -> u32 {
    if p == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(p))
    }
}
fn mask6(p: u8) -> u128 {
    if p == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(p))
    }
}

/// Parse an IPv6 literal helper kept for tests.
pub fn parse_v6(s: &str) -> Option<Ipv6Addr> {
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_octets() {
        assert_eq!(parse_ip("192.030.0.6"), Some("192.30.0.6".parse().unwrap()));
        assert_eq!(parse_ip("999.1.1.1"), None);
        assert!(parse_ip("[2001:db8::1]").is_some());
    }

    #[test]
    fn cidr_contains() {
        let n = IpNet::parse("10.0.0.0/8").unwrap();
        assert!(n.contains("10.20.30.40".parse().unwrap()));
        assert!(!n.contains("11.0.0.1".parse().unwrap()));
        let m = IpNet::parse("192.168.0.0/255.255.0.0").unwrap();
        assert!(m.contains("192.168.9.9".parse().unwrap()));
        assert!(IpNet::parse("10.0.0.0/33").is_err());
        assert!(IpNet::parse("2001:db8::/32")
            .unwrap()
            .contains("2001:db8::5".parse().unwrap()));
    }
}
