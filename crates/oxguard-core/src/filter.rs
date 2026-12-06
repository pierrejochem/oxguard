//! Filters: turn a log line into a failure (or not), per fail2ban `filter.d` semantics.

use crate::date::DateDetector;
use crate::error::{Error, Result};
use crate::failregex::FailRegex;
use crate::ini::{parse_spec, substitute_tags, ConfigDir, Options};
use crate::net::parse_ip;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// One recognised failure.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    /// Failure identifier (`fid` group or the host text).
    pub id: String,
    /// Parsed address, when the id is an IP (or a resolved name).
    pub ip: Option<IpAddr>,
    /// Timestamp of the log line (epoch seconds).
    pub time: f64,
    /// All captured groups (`user`, `ip4`, …).
    pub groups: BTreeMap<String, String>,
    /// The line with its date removed.
    pub line: String,
    /// Matched an `F-NOFAIL` rule: recorded but not counted.
    pub nofail: bool,
}

/// Outcome of feeding one line to a filter.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Nothing matched.
    NoMatch,
    /// Matched an `ignoreregex`.
    Ignored,
    /// A failure.
    Failure(Failure),
}

/// How to treat host names in matches (`usedns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UseDns {
    /// Resolve names, ban the address.
    Yes,
    /// Resolve names, log a warning.
    Warn,
    /// Ignore host names.
    No,
    /// Use the raw name as the id.
    Raw,
}

impl UseDns {
    /// Parse the `usedns` option.
    pub fn parse(s: &str) -> UseDns {
        match s.trim().to_ascii_lowercase().as_str() {
            "yes" => UseDns::Yes,
            "no" => UseDns::No,
            "raw" => UseDns::Raw,
            _ => UseDns::Warn,
        }
    }
}

/// Everything configured for a filter, uncompiled.
#[derive(Debug, Clone, Default)]
pub struct FilterDef {
    /// Filter name (file stem).
    pub name: String,
    /// `prefregex` (optional).
    pub prefregex: Option<String>,
    /// `failregex` lines.
    pub failregex: Vec<String>,
    /// `ignoreregex` lines.
    pub ignoreregex: Vec<String>,
    /// `datepattern`.
    pub datepattern: Option<String>,
    /// `maxlines`.
    pub maxlines: usize,
    /// `journalmatch` expression.
    pub journalmatch: Option<String>,
    /// All resolved options, for display.
    pub options: Options,
}

fn lines_of(v: Option<&String>) -> Vec<String> {
    v.map(|s| {
        s.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

impl FilterDef {
    /// Load `filter.d/<name>` and apply `params` (from `sshd[mode=aggressive]`).
    pub fn load(cfg: &ConfigDir, spec: &str, extra: &Options) -> Result<FilterDef> {
        let (name, mut params) = parse_spec(spec)?;
        params.extend(extra.clone());
        let ini = cfg.read_layered("filter.d", &name)?;
        if !ini.has_section("Definition") {
            return Err(Error::NotFound {
                kind: "filter",
                name,
            });
        }
        // `[Init]` values live beside `[Definition]` for interpolation and tags;
        // jail-supplied parameters override both.
        let mut combined = ini.clone();
        if let Some(init) = ini.sections.get("Init").cloned() {
            combined
                .sections
                .entry("Definition".into())
                .or_default()
                .extend(init);
        }
        combined.defaults.extend(params.clone());
        let mut merged2 = combined.resolved_cross("Definition", &params)?;
        merged2.extend(params.clone());
        let mut tags = merged2.clone();
        for k in [
            "failregex",
            "ignoreregex",
            "prefregex",
            "datepattern",
            "journalmatch",
        ] {
            tags.remove(k);
        }
        let mut def = FilterDef {
            name,
            options: merged2.clone(),
            ..Default::default()
        };
        let sub = |v: &String| substitute_tags(v, &tags);
        if let Some(v) = merged2.get("prefregex").filter(|v| !v.trim().is_empty()) {
            let p = sub(v)?.trim().to_string();
            if !p.is_empty() {
                def.prefregex = Some(p);
            }
        }
        if let Some(v) = merged2.get("failregex") {
            def.failregex = lines_of(Some(&sub(v)?));
        }
        if let Some(v) = merged2.get("ignoreregex") {
            def.ignoreregex = lines_of(Some(&sub(v)?));
        }
        if let Some(v) = merged2.get("datepattern").filter(|v| !v.trim().is_empty()) {
            def.datepattern = Some(sub(v)?.trim().to_string()).filter(|v| !v.is_empty());
        }
        def.maxlines = merged2
            .get("maxlines")
            .and_then(|v| substitute_tags(v, &tags).ok())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(1);
        def.journalmatch = merged2
            .get("journalmatch")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Ok(def)
    }
}

/// Merged failure data, shared between the lines of one multi-line id (`mlfid`).
#[derive(Debug, Clone, Default)]
struct Fail {
    g: BTreeMap<String, String>,
    matches: Vec<String>,
    nofail_matches: Vec<String>,
    users: BTreeSet<String>,
    pending: bool,
}

impl Fail {
    fn truthy(&self, k: &str) -> bool {
        self.g.get(k).is_some_and(|v| !v.is_empty())
    }
    fn add_user(&mut self, user: Option<&String>) {
        if let Some(u) = user.filter(|u| !u.is_empty()) {
            self.users.insert(u.clone());
        }
    }
}

const MLF_MAX: usize = 100;
const MLF_TTL: i64 = 300;

/// A compiled, stateful filter.
#[derive(Debug, Clone)]
pub struct Filter {
    /// The definition it was built from.
    pub def: FilterDef,
    pref: Option<FailRegex>,
    fail: Vec<FailRegex>,
    ignore: Vec<FailRegex>,
    dates: DateDetector,
    use_dns: UseDns,
    multiline: bool,
    buffer: Vec<String>,
    mlf: HashMap<String, (i64, Fail)>,
    last_date: Option<f64>,
}

impl Filter {
    /// Compile `def`; every regex must be valid.
    pub fn compile(def: FilterDef, use_dns: UseDns) -> Result<Filter> {
        let dns = use_dns != UseDns::No;
        let ml = def.maxlines > 1;
        let rx = |r: &String| FailRegex::with_multiline(r, dns, ml);
        let pref = def.prefregex.as_ref().map(rx).transpose()?;
        let fail = def.failregex.iter().map(rx).collect::<Result<Vec<_>>>()?;
        let ignore = def.ignoreregex.iter().map(rx).collect::<Result<Vec<_>>>()?;
        let dates = match &def.datepattern {
            Some(p) => DateDetector::with_pattern(p)?,
            None => DateDetector::with_defaults(),
        };
        Ok(Filter {
            def,
            pref,
            fail,
            ignore,
            dates,
            use_dns,
            multiline: ml,
            buffer: Vec::new(),
            mlf: HashMap::new(),
            last_date: None,
        })
    }

    /// Build directly from regex strings (used by the dashboard's filter tester).
    pub fn from_parts(
        prefregex: Option<String>,
        failregex: Vec<String>,
        ignoreregex: Vec<String>,
        datepattern: Option<String>,
    ) -> Result<Filter> {
        Self::from_parts_ml(prefregex, failregex, ignoreregex, datepattern, 1)
    }

    /// Like [`Filter::from_parts`] with an explicit `maxlines`.
    pub fn from_parts_ml(
        prefregex: Option<String>,
        failregex: Vec<String>,
        ignoreregex: Vec<String>,
        datepattern: Option<String>,
        maxlines: usize,
    ) -> Result<Filter> {
        let def = FilterDef {
            name: "adhoc".into(),
            prefregex,
            failregex,
            ignoreregex,
            datepattern,
            maxlines: maxlines.max(1),
            ..Default::default()
        };
        Filter::compile(def, UseDns::Warn)
    }

    fn join(&self, lines: &[String]) -> String {
        if self.multiline {
            let mut s = lines.join("\n");
            s.push('\n');
            s
        } else {
            lines.first().cloned().unwrap_or_default()
        }
    }

    /// Process one log line (no trailing newline). `now` is used for lines without a date.
    pub fn process_line(&mut self, line: &str, now: i64) -> Outcome {
        self.process(line, now, None)
    }

    /// Process a line whose time is already known (journal entries); no date detection runs.
    pub fn process_line_at(&mut self, line: &str, time: f64, now: i64) -> Outcome {
        self.process(line, now, Some(time))
    }

    fn process(&mut self, line: &str, now: i64, fixed: Option<f64>) -> Outcome {
        let line = line.trim_end_matches(['\r', '\n']);
        let detected = if fixed.is_some() {
            None
        } else {
            self.dates.detect(line, now)
        };
        let (stripped, time) = match detected {
            Some(m) => {
                let mut s = String::with_capacity(line.len());
                s.push_str(&line[..m.start]);
                s.push_str(&line[m.end..]);
                self.last_date = Some(m.epoch);
                (s, m.epoch)
            }
            // like fail2ban: a line without a date takes the previous one's, if that is recent
            None if fixed.is_some() => (line.to_string(), fixed.unwrap_or(now as f64)),
            None => (
                line.to_string(),
                self.last_date
                    .filter(|d| *d > (now - 60) as f64)
                    .unwrap_or(now as f64),
            ),
        };

        if self.multiline {
            self.buffer.push(stripped.clone());
            let n = self.buffer.len();
            let max = self.def.maxlines;
            if n > max {
                self.buffer.drain(..n - max);
            }
        } else {
            self.buffer = vec![stripped.clone()];
        }
        let mut cur = self.buffer.clone();
        let mut buf = self.join(&cur);
        // `ignoreregex` pre-check when there are few of them (as fail2ban does)
        if !self.ignore.is_empty()
            && self.ignore.len() + 2 < self.fail.len()
            && self.ignore.iter().any(|g| g.search(&buf).is_some())
        {
            return Outcome::Ignored;
        }
        let mut pre: BTreeMap<String, String> = BTreeMap::new();
        if let Some(p) = &self.pref {
            let Some(h) = p.search(&buf) else {
                return Outcome::NoMatch;
            };
            pre = h.groups;
            if let Some(content) = pre.remove("content").filter(|c| !c.is_empty()) {
                self.buffer = vec![content.clone()];
                cur = vec![content];
                buf = self.join(&cur);
            }
        }
        for i in 0..self.fail.len() {
            let Some(hit) = self.fail[i].search(&buf) else {
                continue;
            };
            let (matched, unmatched) = split_lines(&buf, &cur, hit.start, hit.end, self.multiline);
            if !self.ignore.is_empty() {
                let mbuf = self.join(&matched);
                if self.ignore.iter().any(|g| g.search(&mbuf).is_some()) {
                    self.buffer = unmatched;
                    return Outcome::Ignored;
                }
            }
            self.buffer = unmatched;
            let mut fail = Fail {
                g: pre.clone(),
                ..Default::default()
            };
            for (k, v) in hit.groups {
                fail.g.insert(k, v);
            }
            let mlfid = fail.g.get("mlfid").cloned();
            let mut forget = false;
            if let Some(id) = &mlfid {
                fail = self.merge_failure(id, fail, &matched, now, &mut forget);
                if fail.truthy("nofail") {
                    self.store_mlf(id, fail, now, forget);
                    return Outcome::NoMatch;
                }
            } else {
                fail.matches.extend(matched.iter().cloned());
            }
            let (id, ip) = self.resolve_id(&fail.g);
            let Some(id) = id else {
                // identifier not known yet (multi-line): remember and wait
                if let Some(m) = &mlfid {
                    fail.pending = true;
                    self.store_mlf(m, fail, now, forget);
                }
                return Outcome::NoMatch;
            };
            let out = Failure {
                id,
                ip,
                time,
                groups: fail.g.clone(),
                line: if fail.matches.is_empty() {
                    stripped
                } else {
                    fail.matches.join("\n")
                },
                nofail: false,
            };
            if let Some(m) = &mlfid {
                self.store_mlf(m, fail, now, forget);
            }
            return Outcome::Failure(out);
        }
        Outcome::NoMatch
    }

    fn store_mlf(&mut self, id: &str, fail: Fail, now: i64, forget: bool) {
        if forget {
            return;
        }
        if self.mlf.len() >= MLF_MAX && !self.mlf.contains_key(id) {
            self.mlf.retain(|_, (exp, _)| *exp > now);
            if self.mlf.len() >= MLF_MAX {
                if let Some(oldest) = self
                    .mlf
                    .iter()
                    .min_by_key(|(_, (e, _))| *e)
                    .map(|(k, _)| k.clone())
                {
                    self.mlf.remove(&oldest);
                }
            }
        }
        self.mlf.insert(id.to_string(), (now + MLF_TTL, fail));
    }

    /// Port of fail2ban's `_mergeFailure`: combine a line's data with what its `mlfid` already collected.
    fn merge_failure(
        &mut self,
        mlfid: &str,
        mut fail: Fail,
        matched: &[String],
        now: i64,
        forget: &mut bool,
    ) -> Fail {
        let cached = match self.mlf.get(mlfid) {
            Some((exp, f)) if *exp > now => Some(f.clone()),
            _ => None,
        };
        let mut nff = 0u8;
        if fail.truthy("mlfgained") {
            nff |= 8 | 1;
            if !fail.truthy("nofail") {
                let g = fail.g["mlfgained"].clone();
                fail.g.insert("nofail".into(), g);
            }
        } else if fail.truthy("nofail") {
            nff |= 1;
        }
        if fail.truthy("mlfforget") {
            nff |= 2;
        }
        fail.g.remove("mlfforget");
        let mut users_len = 0usize;
        if let Some(mut c) = cached {
            c.add_user(fail.g.get("user"));
            users_len = c.users.len();
            if c.truthy("nofail") {
                nff |= 4;
            }
            c.g.remove("nofail");
            if c.truthy("mlfgained") {
                nff |= 4;
            }
            c.g.remove("mlfgained");
            if nff & 8 != 0 {
                c.pending = false;
            }
            if nff & 4 == 0 && !c.pending {
                c.matches.clear();
            }
            for (k, v) in std::mem::take(&mut fail.g) {
                c.g.insert(k, v);
            }
            fail = c;
            if nff & 2 != 0 {
                self.mlf.remove(mlfid);
                *forget = true;
            }
        } else if nff & 2 == 0 {
            let u = fail.g.get("user").cloned();
            fail.add_user(u.as_ref());
            users_len = fail.users.len();
        } else {
            *forget = true;
        }
        if std::mem::take(&mut fail.pending) || users_len > 1 {
            fail.g.remove("nofail");
            fail.g.remove("mlfgained");
            nff &= !(8 | 1);
        }
        if nff & 1 == 0 {
            let mut m = std::mem::take(&mut fail.nofail_matches);
            m.append(&mut fail.matches);
            if nff & 8 == 0 {
                m.extend(matched.iter().cloned());
            }
            fail.matches = m;
        } else if nff & 3 == 1 {
            fail.nofail_matches.extend(matched.iter().cloned());
        }
        fail
    }

    fn resolve_id(&self, g: &BTreeMap<String, String>) -> (Option<String>, Option<IpAddr>) {
        let nonempty = |k: &str| g.get(k).filter(|v| !v.is_empty());
        if let Some(fid) = nonempty("fid") {
            return (Some(fid.clone()), parse_ip(fid));
        }
        if let Some(v) = nonempty("ip4").or_else(|| nonempty("ip6")) {
            return (Some(v.clone()), parse_ip(v));
        }
        if let Some(name) = nonempty("dns") {
            return match self.use_dns {
                UseDns::No => (None, None),
                UseDns::Raw => (Some(name.clone()), None),
                _ => match resolve_name(name) {
                    Some(ip) => (Some(name.clone()), Some(ip)),
                    None => (Some(name.clone()), None),
                },
            };
        }
        (None, None)
    }
}

/// Split buffer lines into those a match touched and the rest.
fn split_lines(
    buf: &str,
    lines: &[String],
    start: usize,
    end: usize,
    multiline: bool,
) -> (Vec<String>, Vec<String>) {
    if !multiline || lines.len() <= 1 {
        return (lines.to_vec(), vec![]);
    }
    let first = buf[..start].matches('\n').count();
    let line_end = buf[end.saturating_sub(1)..]
        .find('\n')
        .map(|p| end.saturating_sub(1) + p + 1)
        .unwrap_or(buf.len());
    let last = buf[..line_end].matches('\n').count();
    let last = last.min(lines.len());
    let first = first.min(last);
    let matched = lines[first..last].to_vec();
    let mut unmatched = lines[..first].to_vec();
    unmatched.extend_from_slice(&lines[last..]);
    (matched, unmatched)
}

/// Resolve a host name to its first address.
pub fn resolve_name(name: &str) -> Option<IpAddr> {
    use std::net::ToSocketAddrs;
    (name, 0u16).to_socket_addrs().ok()?.next().map(|s| s.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_filter_roundtrip() {
        let mut f = Filter::from_parts(
            None,
            vec![r"^\s*Failed \S+ for <F-USER>\S+</F-USER> from <HOST>$".into()],
            vec![r"for ignoreme ".into()],
            None,
        )
        .unwrap();
        let out = f.process_line(
            "Jan 23 21:59:59 Failed password for root from 192.0.2.5",
            1_700_000_000,
        );
        match out {
            Outcome::Failure(x) => {
                assert_eq!(x.id, "192.0.2.5");
                assert_eq!(x.groups["user"], "root");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(f.process_line("nothing here", 1), Outcome::NoMatch);
        assert_eq!(
            f.process_line("Failed x for ignoreme from 192.0.2.5", 1),
            Outcome::Ignored
        );
    }

    #[test]
    fn prefregex_content() {
        let mut f = Filter::from_parts(
            Some(r"^sshd\[\d+\]: <F-CONTENT>.+</F-CONTENT>$".into()),
            vec![r"^bad login from <HOST>$".into()],
            vec![],
            None,
        )
        .unwrap();
        assert!(matches!(
            f.process_line("sshd[12]: bad login from 192.0.2.9", 1),
            Outcome::Failure(_)
        ));
        assert_eq!(
            f.process_line("cron[12]: bad login from 192.0.2.9", 1),
            Outcome::NoMatch
        );
    }
}
