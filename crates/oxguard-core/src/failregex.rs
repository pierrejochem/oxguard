//! fail2ban regex dialect: `<HOST>`, `<ADDR>`, `<F-NAME>…</F-NAME>` tags
//! resolved into named capture groups of a `fancy-regex` expression.

use crate::error::{Error, Result};
use fancy_regex::Regex;
use std::collections::BTreeMap;

const IP4: &str = r"(?:\d{1,3}\.){3}\d{1,3}";
const IP6: &str = r"(?:[0-9a-fA-F]{1,4}::?|:){1,7}(?:[0-9a-fA-F]{1,4}|(?<=:):)";

fn r_ip4() -> String {
    format!(r"(?:::f{{4,6}}:)?(?P<ip4>{IP4})")
}
fn r_ip6() -> String {
    format!(r"(?P<ip6>{IP6})")
}
const R_DNS: &str = r"(?P<dns>[\w\-.^_]*\w)";
fn r_addr() -> String {
    format!(r"\[?(?:{}|{})\]?", r_ip4(), r_ip6())
}
fn r_host() -> String {
    format!("(?:{}|{R_DNS})", r_addr())
}
fn r_subnet() -> String {
    format!(r"\[?(?:{}|{})(?:/(?P<cidr>\d+))?\]?", r_ip4(), r_ip6())
}

/// Map `F-<NAME>` custom group names to the regex group names fail2ban uses.
fn map_tag(name: &str) -> String {
    let n = name.to_ascii_lowercase().replace('-', "_");
    match n.as_str() {
        "id" => "fid".into(),
        "port" => "fport".into(),
        _ => n,
    }
}

/// Replace f2b tags in `regex` by plain regex syntax.
pub fn resolve_tags(regex: &str, use_dns: bool) -> String {
    let mut out = String::with_capacity(regex.len() + 64);
    let mut open: Vec<String> = Vec::new();
    let mut skip_lines = 0;
    let b = regex.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' {
            // candidate tag: </?[\w\-]+/?>
            let mut j = i + 1;
            if j < b.len() && b[j] == b'/' {
                j += 1;
            }
            let name_start = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'-') {
                j += 1;
            }
            let mut self_closed = false;
            if j > name_start && j < b.len() && b[j] == b'/' {
                self_closed = true;
                j += 1;
            }
            if j > name_start && j < b.len() && b[j] == b'>' {
                let tag = &regex[i + 1..j];
                if let Some(rep) =
                    replace_tag(tag, self_closed, use_dns, &mut open, &mut skip_lines)
                {
                    out.push_str(&rep);
                    i = j + 1;
                    continue;
                }
            }
        }
        let ch = regex[i..].chars().next().unwrap_or('<');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_tag(
    tag: &str,
    _self_closed: bool,
    use_dns: bool,
    open: &mut Vec<String>,
    skip_lines: &mut u32,
) -> Option<String> {
    match tag {
        "HOST" => return Some(if use_dns { r_host() } else { r_addr() }),
        "ADDR" | "F-ADDR/" => return Some(r_addr()),
        "IP4" | "F-IP4/" => return Some(r_ip4()),
        "IP6" | "F-IP6/" => return Some(r_ip6()),
        "DNS" | "F-DNS/" => return Some(R_DNS.to_string()),
        "CIDR" | "F-CIDR/" => return Some(r"(?P<cidr>\d+)".to_string()),
        "SUBNET" | "F-SUBNET/" => return Some(r_subnet()),
        "F-ID/" => return Some(r"(?P<fid>\S+)".to_string()),
        "F-PORT/" => return Some(r"(?P<fport>\w+)".to_string()),
        "SKIPLINES" => {
            let n = *skip_lines;
            *skip_lines += 1;
            return Some(format!(r"\n(?P<skiplines{n}>(?:(?:.*\n)*?))"));
        }
        _ => {}
    }
    let (closing, name) = match tag.strip_prefix('/') {
        Some(t) => (true, t),
        None => (false, tag),
    };
    let upper = name.strip_prefix("F-")?;
    if upper.is_empty()
        || !upper
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return None;
    }
    if closing {
        return if open.iter().any(|o| o == upper) {
            open.retain(|o| o != upper);
            Some(")".to_string())
        } else {
            None
        };
    }
    open.push(upper.to_string());
    Some(format!("(?P<{}>", map_tag(upper)))
}

/// Convert Python-only syntax to what `fancy-regex` understands.
fn pythonic_to_rust(re: &str) -> String {
    let mut s = String::with_capacity(re.len());
    let mut rest = re;
    while let Some(p) = rest.find("(?P=") {
        s.push_str(&rest[..p]);
        let tail = &rest[p + 4..];
        match tail.find(')') {
            Some(e) => {
                s.push_str(&format!(r"\k<{}>", &tail[..e]));
                rest = &tail[e + 1..];
            }
            None => {
                s.push_str(&rest[p..]);
                rest = "";
            }
        }
    }
    s.push_str(rest);
    // Named conditionals `(?(name)..)` need angle brackets: `(?(<name>)..)`.
    let mut cond = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while let Some(p) = rest.find("(?(") {
        cond.push_str(&rest[..p + 3]);
        let tail = &rest[p + 3..];
        match tail.find(')') {
            Some(e)
                if !tail[..e].is_empty()
                    && !tail[..e].chars().all(|c| c.is_ascii_digit())
                    && tail[..e].chars().all(|c| c.is_alphanumeric() || c == '_') =>
            {
                cond.push_str(&format!("<{}>", &tail[..e]));
                rest = &tail[e..];
            }
            _ => rest = tail,
        }
    }
    cond.push_str(rest);
    let s = cond;
    // `\Z` (Python end of text) is `\z` here.
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('Z') => out.push_str(r"\z"),
                Some(c @ ('<' | '>')) => out.push(c),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    escape_class_brackets(&out)
}

/// Python tolerates a bare `[` inside a character class; the Rust engines need `\[`.
fn escape_class_brackets(re: &str) -> String {
    let c: Vec<char> = re.chars().collect();
    let mut out = String::with_capacity(re.len());
    let mut in_class = false;
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == '\\' && i + 1 < c.len() {
            out.push(ch);
            out.push(c[i + 1]);
            i += 2;
            continue;
        }
        if in_class {
            if ch == '[' && c.get(i + 1) != Some(&':') {
                out.push_str("\\[");
                i += 1;
                continue;
            }
            if ch == ']' {
                in_class = false;
            }
        } else if ch == '[' {
            in_class = true;
            out.push(ch);
            i += 1;
            // a leading `^` and a leading `]` are literal parts of the class
            if c.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            if c.get(i) == Some(&']') {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// A literal that every match of `e` must contain, the longest one found, if any.
///
/// Only constructs that surely have to match count: plain case-sensitive literals, in sequences,
/// groups and repeats that run at least once. Alternatives, optional parts, look-arounds,
/// conditionals and everything else yield nothing, so the result can only err towards "no
/// literal", never towards a literal that is not required.
fn required_literal(e: &fancy_regex::Expr) -> Option<String> {
    use fancy_regex::Expr;
    match e {
        Expr::Literal { val, casei: false } if !val.is_empty() => Some(val.clone()),
        Expr::Concat(v) => {
            // the parser emits one `Literal` per character; neighbours form one run of text
            let mut best: Option<String> = None;
            let mut run = String::new();
            let keep = |cand: String, best: &mut Option<String>| {
                if !cand.is_empty() && best.as_ref().is_none_or(|b| cand.len() > b.len()) {
                    *best = Some(cand);
                }
            };
            for child in v {
                if let Expr::Literal { val, casei: false } = child {
                    run.push_str(val);
                    continue;
                }
                keep(std::mem::take(&mut run), &mut best);
                if let Some(c) = required_literal(child) {
                    keep(c, &mut best);
                }
            }
            keep(run, &mut best);
            best
        }
        Expr::Group(g) => required_literal(g),
        Expr::AtomicGroup(g) => required_literal(g),
        Expr::Repeat { child, lo, .. } if *lo >= 1 => required_literal(child),
        _ => None,
    }
}

/// Shortest literal worth a pre-check: a one-character `contains` costs about as much as the
/// regex's own first-byte test.
const MIN_PREFILTER: usize = 3;

/// A compiled failure/ignore/pref regex.
#[derive(Debug, Clone)]
pub struct FailRegex {
    re: Regex,
    /// Text every match contains; lines without it skip the regex engine entirely.
    required: Option<String>,
    source: String,
    names: Vec<String>,
    alt: Vec<(String, String)>,
}

impl FailRegex {
    /// Compile a fail2ban-dialect expression.
    pub fn new(raw: &str, use_dns: bool) -> Result<FailRegex> {
        Self::with_multiline(raw, use_dns, false)
    }

    /// Compile; with `multiline` the regex runs over a `\n`-joined buffer and `^`/`$` match at line edges.
    pub fn with_multiline(raw: &str, use_dns: bool, multiline: bool) -> Result<FailRegex> {
        if raw.trim().is_empty() {
            return Err(Error::Invalid {
                what: "regex",
                detail: "empty expression".into(),
            });
        }
        let mut resolved = pythonic_to_rust(&resolve_tags(raw, use_dns));
        if multiline {
            resolved = format!("(?m){resolved}");
        }
        let re = fancy_regex::RegexBuilder::new(&resolved)
            .backtrack_limit(2_000_000)
            .build()
            .map_err(|e| Error::Regex {
                regex: resolved.clone(),
                reason: e.to_string(),
            })?;
        let required = fancy_regex::Expr::parse_tree(&resolved)
            .ok()
            .and_then(|t| required_literal(&t.expr))
            .filter(|l| l.len() >= MIN_PREFILTER);
        let names: Vec<String> = re.capture_names().flatten().map(str::to_string).collect();
        let mut alt: Vec<(String, String)> = names
            .iter()
            .filter(|n| n.starts_with("alt_"))
            .map(|n| {
                let base = n.trim_start_matches("alt_");
                let base = match base.rfind('_') {
                    Some(p)
                        if base[p + 1..].chars().all(|c| c.is_ascii_digit())
                            && p + 1 < base.len() =>
                    {
                        &base[..p]
                    }
                    _ => base,
                };
                (n.clone(), map_tag(&base.to_ascii_uppercase()))
            })
            .collect();
        alt.sort();
        Ok(FailRegex {
            re,
            required,
            source: raw.to_string(),
            names,
            alt,
        })
    }

    /// The expression as written in the filter file.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The literal a line must contain to possibly match (what the pre-check looks for).
    pub fn required(&self) -> Option<&str> {
        self.required.as_deref()
    }

    /// Search `text`; on a hit return all participating named groups (alt groups merged).
    pub fn search(&self, text: &str) -> Option<Hit> {
        if self.required.as_deref().is_some_and(|l| !text.contains(l)) {
            return None;
        }
        self.search_unfiltered(text)
    }

    /// [`FailRegex::search`] without the literal pre-check; the reference the pre-check must agree with.
    pub fn search_unfiltered(&self, text: &str) -> Option<Hit> {
        let caps = self.re.captures(text).ok().flatten()?;
        let mut groups = BTreeMap::new();
        for n in &self.names {
            if let Some(m) = caps.name(n) {
                groups.insert(n.clone(), m.as_str().to_string());
            }
        }
        for (k, base) in &self.alt {
            if let Some(v) = groups.get(k).cloned() {
                if !v.is_empty() && groups.get(base).is_none_or(|e| e.is_empty()) {
                    groups.insert(base.clone(), v);
                }
            }
        }
        let m = caps.get(0)?;
        Some(Hit {
            groups,
            start: m.start(),
            end: m.end(),
        })
    }
}

/// Result of a successful regex search.
#[derive(Debug, Clone)]
pub struct Hit {
    /// Named groups that took part in the match.
    pub groups: BTreeMap<String, String>,
    /// Match start (bytes).
    pub start: usize,
    /// Match end (bytes).
    pub end: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_tag_ipv4() {
        let r = FailRegex::new(
            r"^Failed password for <F-USER>\S+</F-USER> from <HOST>$",
            true,
        )
        .unwrap();
        let h = r.search("Failed password for root from 192.0.2.7").unwrap();
        assert_eq!(h.groups["ip4"], "192.0.2.7");
        assert_eq!(h.groups["user"], "root");
    }

    #[test]
    fn host_tag_dns_and_ipv6() {
        let r = FailRegex::new(r"from <HOST>$", true).unwrap();
        assert_eq!(
            r.search("from bad.example.org").unwrap().groups["dns"],
            "bad.example.org"
        );
        assert_eq!(
            r.search("from 2001:db8::1").unwrap().groups["ip6"],
            "2001:db8::1"
        );
    }

    #[test]
    fn alt_groups_merge() {
        let r = FailRegex::new(r"u=<F-ALT_USER>\w+</F-ALT_USER>", true).unwrap();
        assert_eq!(r.search("u=bob").unwrap().groups["user"], "bob");
    }

    #[test]
    fn backref_and_conditional() {
        assert!(FailRegex::new(r"(?P<q>['\x22])x(?P=q)", true).is_ok());
        let r = FailRegex::new(r"(?P<a>x)?(?(a)y|z)", true).unwrap();
        assert!(r.search("xy").is_some());
        assert!(r.search("z").is_some());
    }

    #[test]
    fn required_literals() {
        let lit = |re: &str| {
            FailRegex::new(re, true)
                .unwrap()
                .required()
                .map(str::to_string)
        };
        assert_eq!(
            lit(r"^Failed password for <HOST>$").as_deref(),
            Some("Failed password for ")
        );
        // optional, alternative, case-insensitive and look-around parts never count
        assert_eq!(lit(r"(?:abc)?<HOST>"), None);
        assert_eq!(
            lit(r"(?:invalid|bogus) user <HOST>").as_deref(),
            Some(" user ")
        );
        assert_eq!(lit(r"(?i)failed <HOST>"), None);
        assert_eq!(lit(r"(?!never)x<HOST>"), None);
        assert_eq!(lit(r"(?:retry )+<HOST>").as_deref(), Some("retry "));
        // too short to bother
        assert_eq!(lit(r"ab<HOST>"), None);
    }

    #[test]
    fn prefilter_agrees_with_the_engine() {
        let r = FailRegex::new(
            r"^Failed (?:password|publickey) for <F-USER>\S+</F-USER> from <HOST>",
            true,
        )
        .unwrap();
        for line in [
            "Failed password for root from 192.0.2.7 port 1",
            "Failed publickey for x from 2001:db8::1",
            "Accepted password for root from 192.0.2.7",
            "Failed password",
            "",
        ] {
            assert_eq!(
                r.search(line).map(|h| (h.start, h.end)),
                r.search_unfiltered(line).map(|h| (h.start, h.end)),
                "{line}"
            );
        }
    }

    #[test]
    fn rejects_empty() {
        assert!(FailRegex::new("  ", true).is_err());
    }
}
