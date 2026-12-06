//! Filters: turn a log line into a failure (or not), per fail2ban `filter.d` semantics.

use crate::date::DateDetector;
use crate::error::{Error, Result};
use crate::failregex::FailRegex;
use crate::ini::{parse_spec, substitute_tags, ConfigDir, Options};
use crate::net::parse_ip;
use std::collections::BTreeMap;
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
    v.map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

impl FilterDef {
    /// Load `filter.d/<name>` and apply `params` (from `sshd[mode=aggressive]`).
    pub fn load(cfg: &ConfigDir, spec: &str, extra: &Options) -> Result<FilterDef> {
        let (name, mut params) = parse_spec(spec)?;
        params.extend(extra.clone());
        let ini = cfg.read_layered("filter.d", &name)?;
        if !ini.has_section("Definition") {
            return Err(Error::NotFound { kind: "filter", name });
        }
        // `[Init]` values live beside `[Definition]` for interpolation and tags;
        // jail-supplied parameters override both.
        let mut combined = ini.clone();
        if let Some(init) = ini.sections.get("Init").cloned() {
            combined.sections.entry("Definition".into()).or_default().extend(init);
        }
        combined.defaults.extend(params.clone());
        let mut merged2 = combined.resolved_cross("Definition", &params)?;
        merged2.extend(params.clone());
        let mut tags = merged2.clone();
        for k in ["failregex", "ignoreregex", "prefregex", "datepattern", "journalmatch"] {
            tags.remove(k);
        }
        let mut def = FilterDef { name, options: merged2.clone(), ..Default::default() };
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
        def.maxlines = merged2.get("maxlines").and_then(|v| v.trim().parse().ok()).unwrap_or(1);
        def.journalmatch = merged2.get("journalmatch").map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Ok(def)
    }
}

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
}

impl Filter {
    /// Compile `def`; every regex must be valid.
    pub fn compile(def: FilterDef, use_dns: UseDns) -> Result<Filter> {
        let dns = use_dns != UseDns::No;
        let pref = def.prefregex.as_deref().map(|r| FailRegex::new(r, dns)).transpose()?;
        let fail = def.failregex.iter().map(|r| FailRegex::new(r, dns)).collect::<Result<Vec<_>>>()?;
        let ignore = def.ignoreregex.iter().map(|r| FailRegex::new(r, dns)).collect::<Result<Vec<_>>>()?;
        let dates = match &def.datepattern {
            Some(p) => DateDetector::with_pattern(p)?,
            None => DateDetector::with_defaults(),
        };
        Ok(Filter { def, pref, fail, ignore, dates, use_dns })
    }

    /// Build directly from regex strings (used by the dashboard's filter tester).
    pub fn from_parts(
        prefregex: Option<String>,
        failregex: Vec<String>,
        ignoreregex: Vec<String>,
        datepattern: Option<String>,
    ) -> Result<Filter> {
        let def = FilterDef { name: "adhoc".into(), prefregex, failregex, ignoreregex, datepattern, maxlines: 1, ..Default::default() };
        Filter::compile(def, UseDns::Warn)
    }

    /// Process one log line (no trailing newline). `now` is used for lines without a date.
    pub fn process_line(&mut self, line: &str, now: i64) -> Outcome {
        let line = line.trim_end_matches(['\r', '\n']);
        let (stripped, time) = match self.dates.detect(line, now) {
            Some(m) => {
                let mut s = String::with_capacity(line.len());
                s.push_str(&line[..m.start]);
                s.push_str(&line[m.end..]);
                (s, m.epoch)
            }
            None => (line.to_string(), now as f64),
        };
        let mut groups: BTreeMap<String, String> = BTreeMap::new();
        let content: String = match &self.pref {
            Some(p) => match p.search(&stripped) {
                Some(h) => {
                    let c = h.groups.get("content").cloned().unwrap_or_else(|| stripped[h.end..].to_string());
                    groups.extend(h.groups);
                    c
                }
                None => return Outcome::NoMatch,
            },
            None => stripped.clone(),
        };
        for ig in &self.ignore {
            if ig.search(&content).is_some() {
                return Outcome::Ignored;
            }
        }
        for rx in &self.fail {
            let Some(hit) = rx.search(&content) else { continue };
            groups.extend(hit.groups);
            let nofail = groups.contains_key("nofail");
            let (id, ip) = self.resolve_id(&groups);
            let Some(id) = id else { continue };
            return Outcome::Failure(Failure { id, ip, time, groups, line: stripped, nofail });
        }
        Outcome::NoMatch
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
        let out = f.process_line("Jan 23 21:59:59 Failed password for root from 192.0.2.5", 1_700_000_000);
        match out {
            Outcome::Failure(x) => {
                assert_eq!(x.id, "192.0.2.5");
                assert_eq!(x.groups["user"], "root");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(f.process_line("nothing here", 1), Outcome::NoMatch);
        assert_eq!(f.process_line("Failed x for ignoreme from 192.0.2.5", 1), Outcome::Ignored);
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
        assert!(matches!(f.process_line("sshd[12]: bad login from 192.0.2.9", 1), Outcome::Failure(_)));
        assert_eq!(f.process_line("cron[12]: bad login from 192.0.2.9", 1), Outcome::NoMatch);
    }
}
