//! Failure counting and ban bookkeeping for one jail (fail2ban's FailManager + BanManager).

use crate::filter::Failure;
use crate::net::IpNet;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// An active (or historic) ban.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Ban {
    /// Jail name.
    pub jail: String,
    /// Banned address.
    pub ip: IpAddr,
    /// Epoch seconds when the ban started.
    pub banned_at: i64,
    /// Epoch seconds when it ends; `None` = permanent.
    pub expires_at: Option<i64>,
    /// Failures that led to the ban.
    pub failures: u32,
    /// Log lines that caused it (capped).
    pub matches: Vec<String>,
}

/// Failures of one id, counted the way fail2ban's `FailTicket` does: when they span more than
/// `findtime`, the count is scaled down to the rate over `findtime` instead of dropping the old
/// failures, so slow attackers (a few tries per hour for hours) still reach `maxretry`.
#[derive(Debug)]
struct Entry {
    /// Estimated attempts inside `findtime`.
    retry: u32,
    /// All failures seen since the entry started (reported on the ban).
    failures: u32,
    /// Start of the interval `retry` refers to.
    first: f64,
    /// Time of the latest failure.
    last: f64,
    matches: VecDeque<String>,
}

impl Entry {
    fn new(time: f64) -> Entry {
        Entry {
            retry: 0,
            failures: 0,
            first: time,
            last: time,
            matches: VecDeque::new(),
        }
    }
}

/// Per-jail state machine.
#[derive(Debug)]
pub struct Tracker {
    jail: String,
    maxretry: u32,
    findtime: i64,
    bantime: i64,
    ignore: Vec<IpNet>,
    increment: bool,
    factor: f64,
    maxtime: Option<i64>,
    fails: HashMap<String, Entry>,
    bans: HashMap<IpAddr, Ban>,
    previous_bans: HashMap<IpAddr, u32>,
    /// Total failures counted since start.
    pub total_failed: u64,
    /// Total bans issued since start.
    pub total_banned: u64,
}

const MAX_MATCHES: usize = 20;

impl Tracker {
    /// New tracker.
    pub fn new(
        jail: &str,
        maxretry: u32,
        findtime: i64,
        bantime: i64,
        ignore: Vec<IpNet>,
    ) -> Tracker {
        Tracker {
            jail: jail.into(),
            maxretry: maxretry.max(1),
            findtime,
            bantime,
            ignore,
            increment: false,
            factor: 1.0,
            maxtime: None,
            fails: HashMap::new(),
            bans: HashMap::new(),
            previous_bans: HashMap::new(),
            total_failed: 0,
            total_banned: 0,
        }
    }

    /// Enable repeat-offender ban time growth: `bantime * 2^n * factor`, capped at `maxtime`.
    pub fn with_increment(mut self, factor: f64, maxtime: Option<i64>) -> Tracker {
        self.increment = true;
        self.factor = factor;
        self.maxtime = maxtime;
        self
    }

    /// Tell the tracker how many bans `ip` had before (from the database).
    pub fn seed_previous(&mut self, ip: IpAddr, count: u32) {
        self.previous_bans.insert(ip, count);
    }

    /// Replace the ignore list (after names were re-resolved).
    pub fn set_ignore(&mut self, ignore: Vec<IpNet>) {
        self.ignore = ignore;
    }

    /// Is `ip` on the ignore list?
    pub fn is_ignored(&self, ip: IpAddr) -> bool {
        self.ignore.iter().any(|n| n.contains(ip))
    }

    /// Currently failing ids (not yet banned).
    pub fn currently_failed(&self) -> usize {
        self.fails.len()
    }

    /// Active bans, oldest first.
    pub fn bans(&self) -> Vec<Ban> {
        let mut v: Vec<Ban> = self.bans.values().cloned().collect();
        v.sort_by_key(|b| b.banned_at);
        v
    }

    /// Is `ip` currently banned?
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.bans.contains_key(&ip)
    }

    fn effective_bantime(&self, ip: IpAddr) -> i64 {
        if self.bantime < 0 || !self.increment {
            return self.bantime;
        }
        let n = self.previous_bans.get(&ip).copied().unwrap_or(0).min(30);
        let t = (self.bantime as f64 * self.factor * f64::from(1u32 << n.min(20))) as i64;
        match self.maxtime {
            Some(m) if m >= 0 => t.min(m),
            _ => t,
        }
    }

    /// Record a failure. Returns the new ban when `maxretry` is reached.
    pub fn add_failure(&mut self, f: &Failure, now: i64) -> Option<Ban> {
        if f.nofail {
            return None;
        }
        let ip = f.ip?;
        if self.is_ignored(ip) || self.bans.contains_key(&ip) {
            return None;
        }
        self.total_failed += 1;
        let findtime = self.findtime as f64;
        let e = self
            .fails
            .entry(f.id.clone())
            .or_insert_with(|| Entry::new(f.time));
        // fail2ban's cleanup drops an id that was quiet for a whole `findtime`
        if e.last <= f.time - findtime {
            *e = Entry::new(f.time);
        }
        if f.time > e.last {
            if e.first < f.time - findtime {
                // FailTicket.adjustTime: estimate the rate over `findtime` from the known interval
                e.retry =
                    (f64::from(e.retry) / (f.time - e.first) * findtime).round_ties_even() as u32;
                e.first = f.time - findtime;
            }
            e.last = f.time;
        }
        e.retry += 1;
        e.failures += 1;
        e.matches.push_back(f.line.trim().to_string());
        while e.matches.len() > MAX_MATCHES {
            e.matches.pop_front();
        }
        if e.retry < self.maxretry {
            return None;
        }
        let e = self.fails.remove(&f.id)?;
        Some(self.ban(ip, now, e.failures, e.matches.into_iter().collect()))
    }

    fn ban(&mut self, ip: IpAddr, now: i64, failures: u32, matches: Vec<String>) -> Ban {
        let t = self.effective_bantime(ip);
        let ban = Ban {
            jail: self.jail.clone(),
            ip,
            banned_at: now,
            expires_at: if t < 0 { None } else { Some(now + t) },
            failures,
            matches,
        };
        self.bans.insert(ip, ban.clone());
        *self.previous_bans.entry(ip).or_insert(0) += 1;
        self.total_banned += 1;
        ban
    }

    /// Ban by hand (ignores `ignoreip`, as `fail2ban-client set <jail> banip` does).
    pub fn manual_ban(&mut self, ip: IpAddr, now: i64) -> Option<Ban> {
        if self.bans.contains_key(&ip) {
            return None;
        }
        Some(self.ban(ip, now, 0, vec![]))
    }

    /// Lift a ban; returns it if it existed.
    pub fn unban(&mut self, ip: IpAddr) -> Option<Ban> {
        self.bans.remove(&ip)
    }

    /// Remove and return bans that ran out, and drop stale failure entries.
    pub fn expire(&mut self, now: i64) -> Vec<Ban> {
        let due: Vec<IpAddr> = self
            .bans
            .values()
            .filter(|b| b.expires_at.is_some_and(|e| e <= now))
            .map(|b| b.ip)
            .collect();
        let out = due
            .into_iter()
            .filter_map(|ip| self.bans.remove(&ip))
            .collect();
        let cutoff = now as f64 - self.findtime as f64;
        self.fails.retain(|_, e| e.last > cutoff);
        out
    }

    /// Restore a ban loaded from the database.
    pub fn restore(&mut self, ban: Ban) {
        self.bans.insert(ban.ip, ban);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn fail(ip: &str, t: f64) -> Failure {
        Failure {
            id: ip.into(),
            ip: ip.parse().ok(),
            time: t,
            groups: BTreeMap::new(),
            line: format!("fail from {ip}"),
            nofail: false,
        }
    }

    #[test]
    fn bans_after_maxretry_within_findtime() {
        let mut t = Tracker::new("sshd", 3, 60, 600, vec![]);
        assert!(t.add_failure(&fail("192.0.2.1", 100.0), 100).is_none());
        assert!(t.add_failure(&fail("192.0.2.1", 110.0), 110).is_none());
        let b = t.add_failure(&fail("192.0.2.1", 120.0), 120).expect("ban");
        assert_eq!(b.expires_at, Some(720));
        assert_eq!(b.failures, 3);
        assert!(t.is_banned("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn old_failures_age_out() {
        let mut t = Tracker::new("j", 2, 60, 600, vec![]);
        t.add_failure(&fail("192.0.2.2", 0.0), 0);
        assert!(t.add_failure(&fail("192.0.2.2", 500.0), 500).is_none());
    }

    // Real sshd failures from the pjo-vpn host (findtime 3600, maxretry 5). fail2ban banned each
    // of these at the last time listed, although fewer than 5 failures fall inside any hour.
    fn run(ip: &str, secs: &[f64]) -> Vec<bool> {
        let mut t = Tracker::new("sshd", 5, 3600, 86_400, vec![]);
        secs.iter()
            .map(|s| t.add_failure(&fail(ip, *s), *s as i64).is_some())
            .collect()
    }

    #[test]
    fn slow_attacker_is_banned_like_fail2ban() {
        // 103.248.120.6, 2026-12-10 04:12:12 .. 05:27:38
        let r = run("103.248.120.6", &[0.0, 1276.0, 2909.0, 4123.0, 4526.0]);
        assert_eq!(r, [false, false, false, false, true]);
        // 122.152.234.97, 2026-12-10 03:22:05 .. 05:04:41: the sixth failure bans
        let r = run(
            "122.152.234.97",
            &[0.0, 989.0, 2946.0, 5303.0, 5747.0, 6156.0],
        );
        assert_eq!(r, [false, false, false, false, false, true]);
    }

    #[test]
    fn quiet_for_a_whole_findtime_starts_over() {
        let r = run(
            "198.51.100.20",
            &[0.0, 3600.0, 7200.0, 10_800.0, 14_400.0, 18_000.0],
        );
        assert!(r.iter().all(|b| !b));
    }

    #[test]
    fn burst_still_bans_at_maxretry() {
        let r = run("198.51.100.21", &[0.0, 1.0, 2.0, 3.0, 4.0]);
        assert_eq!(r, [false, false, false, false, true]);
    }

    #[test]
    fn ignore_list_and_expiry() {
        let mut t = Tracker::new("j", 1, 60, 10, vec![IpNet::parse("192.0.2.0/24").unwrap()]);
        assert!(t.add_failure(&fail("192.0.2.5", 1.0), 1).is_none());
        let b = t.add_failure(&fail("198.51.100.1", 1.0), 1).unwrap();
        assert!(t.expire(5).is_empty());
        assert_eq!(t.expire(11), vec![b]);
    }

    #[test]
    fn increment_doubles() {
        let mut t = Tracker::new("j", 1, 60, 100, vec![]).with_increment(1.0, Some(350));
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let b1 = t.add_failure(&fail("198.51.100.9", 0.0), 0).unwrap();
        assert_eq!(b1.expires_at, Some(100));
        t.unban(ip);
        let b2 = t.add_failure(&fail("198.51.100.9", 1.0), 1).unwrap();
        assert_eq!(b2.expires_at, Some(201));
        t.unban(ip);
        let b3 = t.add_failure(&fail("198.51.100.9", 2.0), 2).unwrap();
        assert_eq!(b3.expires_at, Some(352));
    }

    #[test]
    fn permanent_ban() {
        let mut t = Tracker::new("j", 1, 60, -1, vec![]);
        let b = t.add_failure(&fail("198.51.100.3", 0.0), 0).unwrap();
        assert_eq!(b.expires_at, None);
        assert!(t.expire(i64::MAX / 2).is_empty());
    }
}
