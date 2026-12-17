//! WHOIS lookups (RFC 3912) for attacker addresses.
//!
//! oxguard speaks the protocol itself, so no system `whois` binary is needed: it asks
//! `whois.iana.org`, follows the referral to the regional registry and parses the answer.
//! The address is sent to those servers, so lookups are off unless `whois = on`. They are
//! bounded (timeout, size cap, rate limit) and cached. Everything a registry returns is
//! untrusted text.

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ROOT: &str = "whois.iana.org";
/// The only servers a referral may point to: a registry answer must not make oxguard
/// connect to an arbitrary host.
const REGISTRIES: [&str; 5] = [
    "whois.arin.net",
    "whois.ripe.net",
    "whois.apnic.net",
    "whois.lacnic.net",
    "whois.afrinic.net",
];
/// Most servers asked for one address: root, registry, and one more referral.
const MAX_HOPS: usize = 3;
const MAX_RAW: usize = 64 * 1024;
const MAX_VALUE: usize = 200;
const TTL: Duration = Duration::from_secs(60 * 60);
const MAX_CACHE: usize = 1000;
const TIMEOUT: Duration = Duration::from_secs(5);
/// Uncached lookups per minute, over all clients.
const PER_MINUTE: usize = 20;

/// Why a lookup did not return data.
#[derive(Debug, PartialEq, Eq)]
pub enum WhoisError {
    /// `whois = off`.
    Disabled,
    /// Private, loopback, documentation or otherwise unroutable address.
    NotPublic,
    /// Too many lookups in the last minute.
    RateLimited,
    /// The registry could not be reached or answered nonsense.
    Failed(String),
}

impl std::fmt::Display for WhoisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str(
                "WHOIS lookups are off: set `whois = on` in fail2ban.conf (the address is sent to the internet registries)",
            ),
            Self::NotPublic => f.write_str("not a public address: WHOIS has nothing on it"),
            Self::RateLimited => f.write_str("too many WHOIS lookups, try again in a minute"),
            Self::Failed(why) => write!(f, "WHOIS lookup failed: {why}"),
        }
    }
}

/// What a registry told us about an address. Every text field is third-party data.
#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct WhoisInfo {
    pub ip: String,
    /// The server that gave the answer.
    pub server: String,
    pub network: Option<String>,
    pub range: Option<String>,
    pub cidr: Option<String>,
    pub organization: Option<String>,
    pub country: Option<String>,
    pub abuse_contact: Option<String>,
    pub created: Option<String>,
    pub updated: Option<String>,
    /// The answer as received, control characters removed, at most 64 KiB.
    pub raw: String,
}

struct State {
    cache: HashMap<IpAddr, (WhoisInfo, Instant)>,
    recent: VecDeque<Instant>,
}

struct Inner {
    enabled: AtomicBool,
    /// Root server and the servers a referral may name; fixed outside tests.
    servers: Mutex<(String, Vec<String>)>,
    timeout_ms: AtomicU64,
    per_minute: AtomicUsize,
    state: Mutex<State>,
}

/// WHOIS lookups with the configured setting.
pub struct Whois(Arc<Inner>);

impl Whois {
    pub fn new(enabled: bool) -> Whois {
        let allowed = REGISTRIES.iter().map(|s| s.to_string()).collect();
        Whois::build(enabled, ROOT.into(), allowed, PER_MINUTE)
    }

    fn build(enabled: bool, root: String, allowed: Vec<String>, per_minute: usize) -> Whois {
        Whois(Arc::new(Inner {
            enabled: AtomicBool::new(enabled),
            servers: Mutex::new((root, allowed)),
            timeout_ms: AtomicU64::new(TIMEOUT.as_millis() as u64),
            per_minute: AtomicUsize::new(per_minute),
            state: Mutex::new(State {
                cache: HashMap::new(),
                recent: VecDeque::new(),
            }),
        }))
    }

    /// Switch lookups on or off.
    pub fn configure(&self, enabled: bool) {
        self.0.enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn enabled(&self) -> bool {
        self.0.enabled.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn with_servers(root: String, allowed: Vec<String>, per_minute: usize) -> Whois {
        Whois::build(true, root, allowed, per_minute)
    }

    /// Point lookups at a fake registry.
    #[cfg(test)]
    pub(crate) fn test_servers(&self, root: String, allowed: Vec<String>) {
        *self.0.servers.lock().unwrap_or_else(|e| e.into_inner()) = (root, allowed);
    }

    #[cfg(test)]
    fn set_timeout(&self, d: Duration) {
        self.0
            .timeout_ms
            .store(d.as_millis() as u64, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn set_limit(&self, n: usize) {
        self.0.per_minute.store(n, Ordering::SeqCst);
    }

    /// Registry data for `ip`: from the cache, or one to three network round trips.
    pub async fn lookup(&self, ip: IpAddr) -> Result<WhoisInfo, WhoisError> {
        if !self.enabled() {
            return Err(WhoisError::Disabled);
        }
        let ip = ip.to_canonical();
        if !is_public(ip) {
            return Err(WhoisError::NotPublic);
        }
        {
            let mut st = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((info, at)) = st.cache.get(&ip) {
                if at.elapsed() < TTL {
                    return Ok(info.clone());
                }
            }
            let now = Instant::now();
            while st
                .recent
                .front()
                .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
            {
                st.recent.pop_front();
            }
            if st.recent.len() >= self.0.per_minute.load(Ordering::SeqCst) {
                return Err(WhoisError::RateLimited);
            }
            st.recent.push_back(now);
        }
        let info = self.ask(ip).await?;
        let mut st = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.cache.len() >= MAX_CACHE {
            st.cache.retain(|_, (_, at)| at.elapsed() < TTL);
        }
        if st.cache.len() >= MAX_CACHE {
            if let Some(oldest) = st
                .cache
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| *k)
            {
                st.cache.remove(&oldest);
            }
        }
        st.cache.insert(ip, (info.clone(), Instant::now()));
        Ok(info)
    }

    async fn ask(&self, ip: IpAddr) -> Result<WhoisInfo, WhoisError> {
        let fail = |why: String| WhoisError::Failed(why);
        let wait = Duration::from_millis(self.0.timeout_ms.load(Ordering::SeqCst));
        let (root, allowed) = self
            .0
            .servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut server = root;
        let mut visited = vec![server.to_ascii_lowercase()];
        loop {
            let raw = tokio::time::timeout(wait, query(&server, ip))
                .await
                .map_err(|_| fail(format!("{server} did not answer in time")))?
                .map_err(|e| fail(format!("{server}: {e}")))?;
            let next = referral(&raw)
                .filter(|n| !visited.contains(&n.to_ascii_lowercase()))
                .filter(|_| visited.len() < MAX_HOPS);
            let Some(next) = next else {
                let mut info = parse(&raw);
                info.ip = ip.to_string();
                info.server = server;
                return Ok(info);
            };
            if !allowed.iter().any(|a| a.eq_ignore_ascii_case(&next)) {
                return Err(fail(format!(
                    "{server} referred to {next}, which is not a registry server"
                )));
            }
            visited.push(next.to_ascii_lowercase());
            server = next;
        }
    }
}

/// One RFC 3912 exchange: send the query line, read until the server closes.
async fn query(server: &str, ip: IpAddr) -> std::io::Result<String> {
    let addr = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:43")
    };
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(format!("{ip}\r\n").as_bytes()).await?;
    let mut buf = Vec::new();
    (&mut s).take(MAX_RAW as u64).read_to_end(&mut buf).await?;
    Ok(clean(&String::from_utf8_lossy(&buf), true))
}

/// Remove control characters; `keep_lines` keeps newlines and tabs.
fn clean(text: &str, keep_lines: bool) -> String {
    text.chars()
        .filter(|c| !c.is_control() || (keep_lines && matches!(c, '\n' | '\t')))
        .collect()
}

/// The server a response points to: IANA's `refer:` or `whois:`, or a registry's
/// `ReferralServer: whois://host`. Other schemes (rwhois) are ignored.
fn referral(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        let host = match k.trim().to_ascii_lowercase().as_str() {
            "refer" | "whois" => v,
            "referralserver" => match v.strip_prefix("whois://") {
                Some(h) => h.trim_end_matches('/'),
                None => continue,
            },
            _ => continue,
        };
        if !host.is_empty() && !host.contains(char::is_whitespace) {
            return Some(host.to_string());
        }
    }
    None
}

/// Pick the fields people need out of an RIR answer. The formats differ (ARIN, RIPE and
/// APNIC, LACNIC), so this reads `key: value` lines and keeps the first match per field.
fn parse(raw: &str) -> WhoisInfo {
    let mut info = WhoisInfo {
        raw: raw.to_string(),
        ..WhoisInfo::default()
    };
    let mut org: Option<(u8, String)> = None;
    for line in raw.lines() {
        if line.starts_with('%') || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v: String = clean(v, false).trim().chars().take(MAX_VALUE).collect();
        if v.is_empty() {
            continue;
        }
        let first = |slot: &mut Option<String>| {
            if slot.is_none() {
                *slot = Some(v.clone());
            }
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "netname" => first(&mut info.network),
            "inetnum" | "inet6num" | "netrange" => first(&mut info.range),
            "cidr" | "route" | "route6" => first(&mut info.cidr),
            "country" => first(&mut info.country),
            "abuse-mailbox" | "orgabuseemail" => first(&mut info.abuse_contact),
            "created" | "regdate" => first(&mut info.created),
            "last-modified" | "updated" => first(&mut info.updated),
            key @ ("orgname" | "org-name" | "owner" | "organization" | "descr") => {
                let rank = match key {
                    "orgname" | "org-name" | "owner" => 0,
                    "organization" => 1,
                    _ => 2,
                };
                if org.as_ref().is_none_or(|(r, _)| rank < *r) {
                    org = Some((rank, v));
                }
            }
            _ => {}
        }
    }
    info.organization = org.map(|(_, v)| v);
    info
}

/// Whether `ip` is a routable public address, the only kind a registry can describe.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => public_v4(v),
        IpAddr::V6(v) => public_v6(v),
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || (a == 100 && b & 0xc0 == 64)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && b & 0xf0 == 16)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || s[0] & 0xff00 == 0xff00 // multicast
        || s[0] & 0xfe00 == 0xfc00 // unique local
        || s[0] & 0xffc0 == 0xfe80 // link local
        || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// A whois server on a free local port; `reply` maps the query line to the answer.
    pub(crate) async fn fake(
        reply: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (String, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                {
                    let (r, mut w) = s.into_split();
                    let mut line = String::new();
                    BufReader::new(r).read_line(&mut line).await.ok();
                    let out = reply(line.trim());
                    if out == "<hang>" {
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    }
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.shutdown().await;
                }
            }
        });
        (addr, hits)
    }

    pub(crate) const ARIN: &str = "NetRange:       198.51.100.0 - 198.51.100.255\nCIDR:           198.51.100.0/24\nNetName:        EXAMPLE-NET\nOrgName:        Example Hosting, Inc.\nCountry:        US\nRegDate:        2010-05-17\nUpdated:        2021-03-02\nOrgAbuseEmail:  abuse@example.net\n";
    const RIPE: &str = "% This is the RIPE Database query service.\ninetnum:        203.0.113.0 - 203.0.113.255\nnetname:        EXAMPLE-RIPE\ndescr:          Example Telecom\ncountry:        NL\nadmin-c:        EX1-RIPE\nabuse-mailbox:  abuse@telecom.example\ncreated:        2015-01-01T10:00:00Z\nlast-modified:  2020-02-02T11:00:00Z\nsource:         RIPE\n";

    #[test]
    fn only_public_addresses_qualify() {
        for ip in [
            "10.0.0.1",
            "172.16.5.5",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.7",
            "198.51.100.7",
            "203.0.113.7",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn referral_lines_name_the_next_server() {
        assert_eq!(
            referral("refer:        whois.arin.net\n").as_deref(),
            Some("whois.arin.net")
        );
        assert_eq!(
            referral("whois: whois.ripe.net\n").as_deref(),
            Some("whois.ripe.net")
        );
        assert_eq!(
            referral("ReferralServer:  whois://whois.apnic.net\n").as_deref(),
            Some("whois.apnic.net")
        );
        assert_eq!(
            referral("ReferralServer: rwhois://rwhois.example.net:4321\n"),
            None
        );
        assert_eq!(referral("refer: two words\n"), None);
        assert_eq!(referral(ARIN), None);
    }

    #[tokio::test]
    async fn a_registry_referral_is_followed_once_more() {
        let (last, last_hits) = fake(|_| RIPE.to_string()).await;
        let l = last.clone();
        let (rir, _) =
            fake(move |_| format!("NetName: TRANSFERRED\nReferralServer: whois://{l}\n")).await;
        let r = rir.clone();
        let (iana, _) = fake(move |_| format!("refer: {r}\n")).await;
        let w = Whois::with_servers(iana, vec![rir, last.clone()], 100);
        let i = w.lookup("8.8.8.8".parse().unwrap()).await.unwrap();
        assert_eq!(
            (i.server, i.network.as_deref()),
            (last, Some("EXAMPLE-RIPE"))
        );
        assert_eq!(last_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn parses_arin_style() {
        let i = parse(ARIN);
        assert_eq!(i.network.as_deref(), Some("EXAMPLE-NET"));
        assert_eq!(i.range.as_deref(), Some("198.51.100.0 - 198.51.100.255"));
        assert_eq!(i.cidr.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(i.organization.as_deref(), Some("Example Hosting, Inc."));
        assert_eq!(i.country.as_deref(), Some("US"));
        assert_eq!(i.abuse_contact.as_deref(), Some("abuse@example.net"));
        assert_eq!(i.created.as_deref(), Some("2010-05-17"));
        assert_eq!(i.updated.as_deref(), Some("2021-03-02"));
    }

    #[test]
    fn parses_ripe_style() {
        let i = parse(RIPE);
        assert_eq!(i.network.as_deref(), Some("EXAMPLE-RIPE"));
        assert_eq!(i.range.as_deref(), Some("203.0.113.0 - 203.0.113.255"));
        assert_eq!(i.organization.as_deref(), Some("Example Telecom"));
        assert_eq!(i.country.as_deref(), Some("NL"));
        assert_eq!(i.abuse_contact.as_deref(), Some("abuse@telecom.example"));
        assert_eq!(i.created.as_deref(), Some("2015-01-01T10:00:00Z"));
        assert_eq!(i.updated.as_deref(), Some("2020-02-02T11:00:00Z"));
    }

    #[test]
    fn parses_lacnic_style_and_ignores_junk() {
        let i = parse("% comment\n\ninetnum:     200.7.84/23\nowner:       Example SA\ncountry:     BR\nnot a field line\n:novalue\n");
        assert_eq!(i.range.as_deref(), Some("200.7.84/23"));
        assert_eq!(i.organization.as_deref(), Some("Example SA"));
        assert_eq!(i.country.as_deref(), Some("BR"));
        assert_eq!(i.network, None);
        assert_eq!(parse("").country, None);
    }

    #[test]
    fn values_lose_control_characters_and_are_capped() {
        let long = "x".repeat(1000);
        let i = parse(&format!(
            "OrgName: Evil\u{1b}[31m\u{7}Corp\nNetName: {long}\n"
        ));
        assert_eq!(i.organization.as_deref(), Some("Evil[31mCorp"));
        assert_eq!(i.network.as_deref().unwrap().chars().count(), 200);
    }

    async fn two_hop(
        rir_text: &'static str,
    ) -> (Whois, Arc<AtomicUsize>, Arc<AtomicUsize>, String) {
        let (rir, rir_hits) = fake(move |_| rir_text.to_string()).await;
        let r = rir.clone();
        let (iana, iana_hits) = fake(move |_| format!("% IANA\nrefer:        {r}\n")).await;
        (
            Whois::with_servers(iana, vec![rir.clone()], 100),
            iana_hits,
            rir_hits,
            rir,
        )
    }

    #[tokio::test]
    async fn follows_the_iana_referral_and_parses_the_answer() {
        let (w, iana, rir, rir_addr) = two_hop(ARIN).await;
        let i = w.lookup("8.8.4.4".parse().unwrap()).await.unwrap();
        assert_eq!(i.ip, "8.8.4.4");
        assert_eq!(i.server, rir_addr);
        assert_eq!(i.organization.as_deref(), Some("Example Hosting, Inc."));
        assert!(i.raw.contains("NetRange"));
        assert_eq!(
            (iana.load(Ordering::SeqCst), rir.load(Ordering::SeqCst)),
            (1, 1)
        );
    }

    #[tokio::test]
    async fn repeated_lookups_are_answered_from_the_cache() {
        let (w, iana, rir, _) = two_hop(RIPE).await;
        let ip: IpAddr = "8.8.4.4".parse().unwrap();
        w.lookup(ip).await.unwrap();
        w.lookup(ip).await.unwrap();
        assert_eq!(
            (iana.load(Ordering::SeqCst), rir.load(Ordering::SeqCst)),
            (1, 1)
        );
    }

    #[tokio::test]
    async fn disabled_and_non_public_never_connect() {
        let (w, iana, _, _) = two_hop(ARIN).await;
        assert_eq!(
            w.lookup("10.0.0.1".parse().unwrap()).await,
            Err(WhoisError::NotPublic)
        );
        assert_eq!(
            w.lookup("192.0.2.1".parse().unwrap()).await,
            Err(WhoisError::NotPublic)
        );
        w.configure(false);
        assert_eq!(
            w.lookup("8.8.8.8".parse().unwrap()).await,
            Err(WhoisError::Disabled)
        );
        assert_eq!(iana.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_referral_outside_the_allow_list_is_refused() {
        let (other, other_hits) = fake(|_| ARIN.to_string()).await;
        let (iana, _) = fake(move |_| format!("refer: {other}\n")).await;
        let w = Whois::with_servers(iana, vec!["whois.arin.net".into()], 100);
        let e = w.lookup("8.8.8.8".parse().unwrap()).await.unwrap_err();
        assert!(matches!(e, WhoisError::Failed(_)), "{e:?}");
        assert_eq!(other_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn without_a_referral_the_answer_comes_from_the_root() {
        let (iana, _) =
            fake(|_| "% nothing to refer\ninetnum: 0.0.0.0 - 255.255.255.255\n".into()).await;
        let w = Whois::with_servers(iana, vec![], 100);
        let i = w.lookup("8.8.8.8".parse().unwrap()).await.unwrap();
        assert_eq!(i.range.as_deref(), Some("0.0.0.0 - 255.255.255.255"));
    }

    #[tokio::test]
    async fn the_response_size_is_capped() {
        let (rir, _) = fake(|_| "OrgName: Big\n".to_string() + &"x".repeat(1 << 20)).await;
        let r = rir.clone();
        let (iana, _) = fake(move |_| format!("refer: {r}\n")).await;
        let w = Whois::with_servers(iana, vec![rir], 100);
        let i = w.lookup("8.8.8.8".parse().unwrap()).await.unwrap();
        assert!(i.raw.len() <= 64 * 1024, "{}", i.raw.len());
        assert_eq!(i.organization.as_deref(), Some("Big"));
    }

    #[tokio::test]
    async fn a_server_that_never_answers_times_out() {
        let (iana, _) = fake(|_| "<hang>".into()).await;
        let w = Whois::with_servers(iana, vec![], 100);
        w.set_timeout(std::time::Duration::from_millis(200));
        let e = w.lookup("8.8.8.8".parse().unwrap()).await.unwrap_err();
        assert!(matches!(e, WhoisError::Failed(_)), "{e:?}");
    }

    #[tokio::test]
    async fn lookups_are_rate_limited() {
        let (w, _, _, _) = two_hop(ARIN).await;
        w.set_limit(2);
        w.lookup("8.8.8.1".parse().unwrap()).await.unwrap();
        w.lookup("8.8.8.2".parse().unwrap()).await.unwrap();
        assert_eq!(
            w.lookup("8.8.8.3".parse().unwrap()).await,
            Err(WhoisError::RateLimited)
        );
        // a cached answer costs nothing
        w.lookup("8.8.8.1".parse().unwrap()).await.unwrap();
    }
}
