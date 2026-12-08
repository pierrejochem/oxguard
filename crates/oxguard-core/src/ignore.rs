//! Resolution of a jail's ignore list: `ignoreip` entries (addresses, networks, DNS names and
//! `file:` references) plus the host's own addresses for `ignoreself`.

use crate::net::{parse_ip, IpNet};
use std::net::{IpAddr, ToSocketAddrs};

/// Everything the resolver needs from the outside world, so tests can fake it.
pub trait IgnoreEnv {
    /// Contents of a file referenced as `file:<path>`.
    fn read_file(&self, path: &str) -> Option<String>;
    /// Addresses a host name resolves to (empty when it does not resolve).
    fn lookup(&self, host: &str) -> Vec<IpAddr>;
    /// Addresses of this machine (interfaces and host name), loopback excluded.
    fn own_addrs(&self) -> Vec<IpAddr>;
}

/// The real system. With `dns` off, host names are skipped (used while building jails, so that
/// startup never waits on a resolver).
#[derive(Debug, Clone, Copy)]
pub struct SystemEnv {
    /// Resolve DNS names.
    pub dns: bool,
}

impl IgnoreEnv for SystemEnv {
    fn read_file(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn lookup(&self, host: &str) -> Vec<IpAddr> {
        if !self.dns {
            return Vec::new();
        }
        (host, 0)
            .to_socket_addrs()
            .map(|it| it.map(|s| s.ip()).collect())
            .unwrap_or_default()
    }

    fn own_addrs(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        if let Ok(s) = std::fs::read_to_string("/proc/net/fib_trie") {
            out.extend(parse_fib_trie(&s));
        }
        if let Ok(s) = std::fs::read_to_string("/proc/net/if_inet6") {
            out.extend(parse_if_inet6(&s));
        }
        if self.dns {
            if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
                out.extend(self.lookup(h.trim()));
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Local IPv4 addresses from `/proc/net/fib_trie` (`/32 host LOCAL` leaves).
pub fn parse_fib_trie(s: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut last = None;
    for line in s.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|--") {
            last = parse_ip(rest.trim());
        } else if t.starts_with("/32 host LOCAL") {
            if let Some(ip) = last {
                out.push(ip);
            }
        }
    }
    out
}

/// IPv6 addresses from `/proc/net/if_inet6` (first column, 32 hex digits).
pub fn parse_if_inet6(s: &str) -> Vec<IpAddr> {
    s.lines()
        .filter_map(|l| {
            let h = l.split_whitespace().next()?;
            if h.len() != 32 {
                return None;
            }
            let v = u128::from_str_radix(h, 16).ok()?;
            Some(IpAddr::V6(v.into()))
        })
        .collect()
}

fn host_net(ip: IpAddr) -> Option<IpNet> {
    IpNet::parse(&ip.to_string()).ok()
}

/// Split an `ignoreip` value into entries (separated by spaces, commas or newlines).
pub fn split_entries(v: &str) -> Vec<String> {
    v.split([' ', ',', '\n', '\t'])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Entries of a `file:` target: one or more per line, `#` starts a comment.
fn file_entries(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(split_entries)
        .collect()
}

/// Turn `ignoreip` entries (and optionally the host's own addresses) into networks.
///
/// An entry is an address, a CIDR network, a DNS name, or `file:<path>` whose lines hold more
/// entries (files do not nest). Entries that are none of these are skipped.
pub fn resolve(entries: &[String], ignoreself: bool, env: &dyn IgnoreEnv) -> Vec<IpNet> {
    let mut flat: Vec<String> = Vec::new();
    for e in entries {
        if let Some(path) = e.strip_prefix("file:") {
            if let Some(c) = env.read_file(path) {
                flat.extend(
                    file_entries(&c)
                        .into_iter()
                        .filter(|x| !x.starts_with("file:")),
                );
            }
        } else {
            flat.push(e.clone());
        }
    }
    let mut nets: Vec<IpNet> = Vec::new();
    for e in &flat {
        if let Ok(n) = IpNet::parse(e) {
            nets.push(n);
        } else if !e.contains('/') {
            nets.extend(env.lookup(e).into_iter().filter_map(host_net));
        }
    }
    if ignoreself {
        for n in ["127.0.0.0/8", "::1"] {
            if let Ok(n) = IpNet::parse(n) {
                nets.push(n);
            }
        }
        nets.extend(env.own_addrs().into_iter().filter_map(host_net));
    }
    nets
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        files: HashMap<&'static str, &'static str>,
        dns: HashMap<&'static str, Vec<&'static str>>,
        own: Vec<&'static str>,
    }
    impl IgnoreEnv for Fake {
        fn read_file(&self, p: &str) -> Option<String> {
            self.files.get(p).map(|s| s.to_string())
        }
        fn lookup(&self, h: &str) -> Vec<IpAddr> {
            self.dns
                .get(h)
                .map(|v| v.iter().map(|s| s.parse().unwrap()).collect())
                .unwrap_or_default()
        }
        fn own_addrs(&self) -> Vec<IpAddr> {
            self.own.iter().map(|s| s.parse().unwrap()).collect()
        }
    }

    fn any(nets: &[IpNet], ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        nets.iter().any(|n| n.contains(ip))
    }

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn literals_and_networks() {
        let n = resolve(&v(&["10.0.0.0/8", "192.0.2.7"]), false, &Fake::default());
        assert!(any(&n, "10.1.2.3") && any(&n, "192.0.2.7"));
        assert!(!any(&n, "127.0.0.1"));
    }

    #[test]
    fn dns_names_resolve() {
        let mut f = Fake::default();
        f.dns
            .insert("office.example", vec!["203.0.113.9", "2001:db8::9"]);
        let n = resolve(&v(&["office.example", "gone.example"]), false, &f);
        assert!(any(&n, "203.0.113.9") && any(&n, "2001:db8::9"));
        assert!(!any(&n, "203.0.113.10"));
    }

    #[test]
    fn file_entries_with_comments() {
        let mut f = Fake::default();
        f.files.insert(
            "/etc/ign",
            "# office\n198.51.100.0/24  # lan\n\nhq.example 192.0.2.1\nfile:/etc/other\n",
        );
        f.dns.insert("hq.example", vec!["203.0.113.1"]);
        let n = resolve(&v(&["file:/etc/ign", "file:/missing"]), false, &f);
        assert!(any(&n, "198.51.100.77"));
        assert!(any(&n, "203.0.113.1") && any(&n, "192.0.2.1"));
    }

    #[test]
    fn ignoreself_adds_loopback_and_own() {
        let f = Fake {
            own: vec!["192.0.2.55", "2001:db8::55"],
            ..Fake::default()
        };
        let on = resolve(&[], true, &f);
        assert!(any(&on, "127.9.9.9") && any(&on, "::1"));
        assert!(any(&on, "192.0.2.55") && any(&on, "2001:db8::55"));
        assert!(resolve(&[], false, &f).is_empty());
    }

    #[test]
    fn proc_parsers() {
        let fib = "Main:\n  +-- 10.0.0.0/24 2 0 2\n     |-- 10.0.0.0\n        /32 link BROADCAST\n     |-- 10.0.0.5\n        /32 host LOCAL\n     |-- 10.0.0.255\n        /32 link BROADCAST\n";
        assert_eq!(
            parse_fib_trie(fib),
            vec!["10.0.0.5".parse::<IpAddr>().unwrap()]
        );
        let inet6 = "20010db8000000000000000000000055 02 40 00 80   eth0\n";
        assert_eq!(
            parse_if_inet6(inet6),
            vec!["2001:db8::55".parse::<IpAddr>().unwrap()]
        );
    }
}
