//! Country lookup for IP addresses that never makes the caller wait for the network.

use maxminddb::{geoip2, Reader};
use oxguard_core::jail::GeoProvider;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ENDPOINT: &str = "http://ip-api.com/batch?fields=status,countryCode,query";
const TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_CACHE: usize = 10_000;
const MAX_PENDING: usize = 1000;
const BATCH: usize = 100;
const TIMEOUT: Duration = Duration::from_secs(10);
const BACKOFF: Duration = Duration::from_secs(60);
/// Ceiling for `X-Ttl`: it arrives over plain HTTP and must not stall or overflow.
const MAX_WAIT: u64 = 60 * 60;

/// Country lookups with the configured provider.
pub struct Geo {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<State>,
    url: String,
    agent: ureq::Agent,
    /// Pause after a failed request.
    backoff: Duration,
}

struct State {
    provider: GeoProvider,
    reader: Option<Arc<Reader<Vec<u8>>>>,
    /// Answers from ip-api, including "no country".
    cache: HashMap<IpAddr, (Option<String>, Instant)>,
    /// Addresses waiting for ip-api; a batch stays in front until it is answered.
    pending: VecDeque<IpAddr>,
    /// Bumped on every provider change, so that late answers are discarded.
    generation: u64,
    /// No request before this instant (rate limit or error backoff).
    not_before: Instant,
    worker: bool,
}

struct Answer {
    codes: HashMap<IpAddr, String>,
    wait: Duration,
}

impl Geo {
    /// Lookups with `provider`; `db_path` is the `.mmdb` file of the `maxmind` provider.
    pub fn new(provider: GeoProvider, db_path: &str) -> Geo {
        Geo::with_endpoint(provider, db_path, ENDPOINT)
    }

    fn with_endpoint(provider: GeoProvider, db_path: &str, url: &str) -> Geo {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .max_redirects(0);
        // Tests talk to 127.0.0.1 and must not go through a proxy from the environment.
        #[cfg(test)]
        let config = config.proxy(None);
        let geo = Geo {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    provider: GeoProvider::Off,
                    reader: None,
                    cache: HashMap::new(),
                    pending: VecDeque::new(),
                    generation: 0,
                    not_before: Instant::now(),
                    worker: false,
                }),
                url: url.to_string(),
                backoff: BACKOFF,
                agent: config.build().into(),
            }),
        };
        geo.configure(provider, db_path);
        geo
    }

    /// Apply new settings. The database file is read again every time.
    pub fn configure(&self, provider: GeoProvider, db_path: &str) {
        let reader = if provider == GeoProvider::MaxMind {
            match Reader::open_readfile(db_path) {
                Ok(r) => Some(Arc::new(r)),
                Err(e) => {
                    eprintln!("warning: cannot open GeoIP database {db_path}: {e}");
                    None
                }
            }
        } else {
            None
        };
        let mut s = self.inner.lock();
        if s.provider != provider {
            s.provider = provider;
            s.generation += 1;
            s.pending.clear();
            s.cache.clear();
        }
        s.reader = reader;
    }

    /// The two-letter country code of `ip`, if known now. An `ip-api` miss is
    /// queued and answered by a later call.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        let mut s = self.inner.lock();
        match s.provider {
            GeoProvider::Off => None,
            GeoProvider::MaxMind => {
                let reader = s.reader.clone()?;
                drop(s);
                let record = reader.lookup(ip).ok()?;
                let code = record.decode::<geoip2::Country>().ok()??.country.iso_code?;
                valid_code(code).then(|| code.to_string())
            }
            GeoProvider::IpApi => {
                if !is_public(ip) {
                    return None;
                }
                if let Some((code, fetched)) = s.cache.get(&ip) {
                    if fetched.elapsed() < TTL {
                        return code.clone();
                    }
                }
                if s.pending.len() < MAX_PENDING && !s.pending.contains(&ip) {
                    s.pending.push_back(ip);
                }
                if !s.worker && !s.pending.is_empty() {
                    let inner = self.inner.clone();
                    // A failed spawn is retried by the next lookup.
                    s.worker = std::thread::Builder::new()
                        .name("geoip".into())
                        .spawn(move || inner.work())
                        .is_ok();
                }
                None
            }
        }
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Send queued addresses to ip-api until the queue is empty or a request fails.
    fn work(&self) {
        loop {
            let mut s = self.lock();
            if s.provider != GeoProvider::IpApi || s.pending.is_empty() {
                s.worker = false;
                return;
            }
            let wait = s.not_before.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                drop(s);
                std::thread::sleep(wait);
                continue;
            }
            let batch: Vec<IpAddr> = s.pending.iter().take(BATCH).copied().collect();
            let generation = s.generation;
            drop(s);

            // Log before taking the lock again: stderr is I/O.
            let answer = self
                .request(&batch)
                .inspect_err(|e| eprintln!("warning: GeoIP lookup at ip-api failed: {e}"));

            let mut s = self.lock();
            let now = Instant::now();
            let Ok(answer) = answer else {
                // Keep the queue but stop: the next lookup starts a new worker,
                // so nothing is retried while nobody is asking.
                s.not_before = now + self.backoff;
                s.worker = false;
                return;
            };
            s.not_before = now + answer.wait;
            if s.generation != generation {
                continue;
            }
            s.pending.drain(..batch.len());
            for ip in batch {
                if s.cache.len() >= MAX_CACHE && !s.cache.contains_key(&ip) {
                    s.cache.clear();
                }
                s.cache.insert(ip, (answer.codes.get(&ip).cloned(), now));
            }
        }
    }

    fn request(&self, batch: &[IpAddr]) -> Result<Answer, Box<dyn std::error::Error>> {
        let body = serde_json::to_string(batch)?;
        let mut response = self
            .agent
            .post(&self.url)
            .header("Content-Type", "application/json")
            .send(body)?;
        if response.status() != 200 {
            return Err(format!("HTTP status {}", response.status()).into());
        }
        let number = |name: &str| -> Option<u64> {
            response.headers().get(name)?.to_str().ok()?.parse().ok()
        };
        let wait = match number("x-rl") {
            Some(0) => number("x-ttl").map_or(BACKOFF, |t| Duration::from_secs(t.min(MAX_WAIT))),
            _ => Duration::ZERO,
        };
        let rows: Vec<serde_json::Value> =
            serde_json::from_str(&response.body_mut().read_to_string()?)?;
        let codes = rows
            .iter()
            .filter(|row| row["status"] == "success")
            .filter_map(|row| {
                let ip = row["query"].as_str()?.parse::<IpAddr>().ok()?;
                let code = row["countryCode"].as_str().filter(|c| valid_code(c))?;
                Some((ip.to_canonical(), code.to_string()))
            })
            .collect();
        Ok(Answer { codes, wait })
    }
}

/// Whether `ip` is an address that a public geolocation service can know.
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(a == 0 // "this network", 0.0.0.0/8
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_documentation()
                // carrier-grade NAT, 100.64.0.0/10
                || (a == 100 && b & 0xc0 == 64)
                // benchmarking, 198.18.0.0/15
                || (a == 198 && b & 0xfe == 18)
                // reserved 240.0.0.0/4, including broadcast
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            let [first, second, ..] = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // unique local fc00::/7 and link local fe80::/10
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
                // documentation, 2001:db8::/32
                || (first == 0x2001 && second == 0x0db8))
        }
    }
}

/// An ISO 3166 alpha-2 code: exactly two ASCII uppercase letters.
fn valid_code(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const DB: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/GeoIP2-Country-Test.mmdb"
    );

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn maxmind_lookup() {
        let g = Geo::new(GeoProvider::MaxMind, DB);
        assert_eq!(g.country(ip("81.2.69.142")).as_deref(), Some("GB"));
        assert_eq!(g.country(ip("::ffff:81.2.69.142")).as_deref(), Some("GB"));
        assert_eq!(g.country(ip("127.0.0.1")), None);
    }

    #[test]
    fn off_and_missing_file_give_nothing() {
        assert_eq!(
            Geo::new(GeoProvider::Off, DB).country(ip("81.2.69.142")),
            None
        );
        assert_eq!(
            Geo::new(GeoProvider::MaxMind, "/nonexistent").country(ip("81.2.69.142")),
            None
        );
    }

    #[test]
    fn configure_reopens_the_file() {
        let g = Geo::new(GeoProvider::MaxMind, "/nonexistent");
        g.configure(GeoProvider::MaxMind, DB);
        assert_eq!(g.country(ip("81.2.69.142")).as_deref(), Some("GB"));
    }

    #[test]
    fn private_addresses_are_not_public() {
        for s in [
            "10.1.2.3",
            "192.168.0.1",
            "172.16.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "0.1.2.3",
            "198.18.0.1",
            "198.19.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "2001:db8::1",
            "2001:db8:ffff::1",
        ] {
            assert!(!is_public(ip(s)), "{s}");
        }
        assert!(is_public(ip("8.8.8.8")));
        assert!(is_public(ip("198.17.0.1")));
        assert!(is_public(ip("198.20.0.1")));
        assert!(is_public(ip("2001:db9::1")));
        assert!(is_public(ip("2606:4700::1111")));
    }

    #[test]
    fn country_codes_are_checked() {
        assert!(valid_code("DE"));
        for s in ["", "D", "DEU", "de", "<b", "D1"] {
            assert!(!valid_code(s), "{s}");
        }
    }

    /// Server on 127.0.0.1 answering every request with the same response.
    fn fake(status: &str, headers: &str, body: &str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/batch", listener.local_addr().unwrap());
        let response = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !complete(&request) {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (url, hits)
    }

    fn complete(request: &[u8]) -> bool {
        let text = String::from_utf8_lossy(request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let length = head.lines().find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        });
        body.len() >= length.unwrap_or(0)
    }

    /// Retry `done` every 20 ms for up to 5 s.
    fn poll(mut done: impl FnMut() -> bool) -> bool {
        for _ in 0..250 {
            if done() {
                return true;
            }
            sleep_ms(20);
        }
        false
    }

    fn sleep_ms(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    fn remote(url: &str) -> Geo {
        Geo::with_endpoint(GeoProvider::IpApi, DB, url)
    }

    const US: &str = r#"[{"status":"success","countryCode":"US","query":"8.8.8.8"}]"#;

    #[test]
    fn ip_api_resolves_in_background() {
        let (url, hits) = fake("200 OK", "", US);
        let g = remote(&url);
        assert_eq!(g.country(ip("8.8.8.8")), None);
        assert!(poll(|| g.country(ip("8.8.8.8")).as_deref() == Some("US")));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ip_api_skips_private() {
        let (url, hits) = fake("200 OK", "", "[]");
        assert_eq!(remote(&url).country(ip("10.0.0.1")), None);
        sleep_ms(200);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ip_api_drops_bad_codes() {
        let body = r#"[{"status":"success","countryCode":"<script>","query":"8.8.8.8"}]"#;
        let (url, hits) = fake("200 OK", "", body);
        let g = remote(&url);
        assert_eq!(g.country(ip("8.8.8.8")), None);
        assert!(poll(|| hits.load(Ordering::SeqCst) == 1));
        sleep_ms(200);
        assert_eq!(g.country(ip("8.8.8.8")), None);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ip_api_backs_off_on_error() {
        let (url, hits) = fake("429 Too Many Requests", "", "");
        let g = remote(&url);
        for _ in 0..20 {
            assert_eq!(g.country(ip("8.8.8.8")), None);
            sleep_ms(25);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ip_api_retries_only_when_asked() {
        let (url, hits) = fake("429 Too Many Requests", "", "");
        let mut g = remote(&url);
        Arc::get_mut(&mut g.inner).unwrap().backoff = Duration::from_millis(100);
        g.country(ip("8.8.8.8"));
        assert!(poll(|| hits.load(Ordering::SeqCst) == 1));
        sleep_ms(500);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        g.country(ip("8.8.8.8"));
        assert!(poll(|| hits.load(Ordering::SeqCst) == 2));
    }

    #[test]
    fn switching_off_stops_requests() {
        let (url, hits) = fake("200 OK", "X-Rl: 0\r\nX-Ttl: 1\r\n", "[]");
        let g = remote(&url);
        for n in 1..=150 {
            g.country(ip(&format!("8.8.8.{n}")));
        }
        assert!(poll(|| hits.load(Ordering::SeqCst) == 1));
        g.configure(GeoProvider::Off, DB);
        sleep_ms(1500);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rate_limit_wait_survives_an_empty_queue() {
        let (url, hits) = fake("200 OK", "X-Rl: 0\r\nX-Ttl: 1\r\n", US);
        let g = remote(&url);
        g.country(ip("8.8.8.8"));
        assert!(poll(|| g.country(ip("8.8.8.8")).is_some()));
        g.country(ip("1.1.1.1"));
        sleep_ms(500);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(poll(|| hits.load(Ordering::SeqCst) == 2));
    }

    #[test]
    fn huge_ttl_does_not_overflow() {
        let headers = "X-Rl: 0\r\nX-Ttl: 18446744073709551615\r\n";
        let (url, _) = fake("200 OK", headers, US);
        let g = remote(&url);
        g.country(ip("8.8.8.8"));
        assert!(poll(|| g.country(ip("8.8.8.8")).is_some()));
    }
}
