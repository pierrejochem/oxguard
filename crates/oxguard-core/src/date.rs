//! Log-line date detection compatible with fail2ban's default templates and
//! `datepattern` syntax (`%Y-%m-%d`, `{^LN-BEG}`, `EPOCH`, `TAI64N`).

use crate::error::{Error, Result};
use chrono::{Datelike, Local, NaiveDate, TimeZone};
use fancy_regex::Regex;
use std::collections::BTreeMap;

/// One detected timestamp inside a line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DateMatch {
    /// Byte offset where the date text starts.
    pub start: usize,
    /// Byte offset just past the date text.
    pub end: usize,
    /// Seconds since the Unix epoch (fractional).
    pub epoch: f64,
}

const DEFAULT_TEMPLATES: &[&str] = &[
    r"%ExY(?P<_sep>[-/.])%m(?P=_sep)%d(?:T|  ?)%H:%M:%S(?:[.,]%f)?(?:\s*%z)?",
    r"(?:%a )?%b %d %k:%M:%S(?:\.%f)?(?: %ExY)?",
    r"(?:%a )?%b %d %ExY %k:%M:%S(?:\.%f)?",
    r"%d(?P<_sep>[-/])%m(?P=_sep)(?:%ExY|%Exy) %k:%M:%S",
    r"%d(?P<_sep>[-/])%b(?P=_sep)%ExY[ :]?%H:%M:%S(?:\.%f)?(?: %z)?",
    r"%m/%d/%ExY:%H:%M:%S",
    r"%m-%d-%ExY %k:%M:%S(?:\.%f)?",
    r"EPOCH",
    r"{^LN-BEG}%H:%M:%S",
    r"^<%m/%d/%Exy@%H:%M:%S>",
    r"%Exy%Exm%Exd  ?%H:%M:%S",
    r"%b %d, %ExY %I:%M:%S %p",
    r"^%b-%d-%Exy %k:%M:%S",
    r"%ExY%Exm%Exd(?:-|T|  ?)%ExH:?%ExM:?%ExS(?:[.,]%f)?(?:\s*%z)?",
    r"(?:%Z )?(?:%a )?%b %d %k:%M:%S(?:\.%f)?(?: %ExY)?",
    r"(?:%z )?(?:%a )?%b %d %k:%M:%S(?:\.%f)?(?: %ExY)?",
    r"TAI64N",
];

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

fn token_regex(tok: &str) -> Option<&'static str> {
    Some(match tok {
        "a" | "A" => {
            r"(?P<a>Mon|Tue|Wed|Thu|Fri|Sat|Sun|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)"
        }
        "b" | "B" => {
            r"(?P<b>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|January|February|March|April|June|July|August|September|October|November|December)"
        }
        "d" => r"(?P<d>[1-2]\d|[0 ]?[1-9]|3[0-1])",
        "Exd" => r"(?P<d>[1-2]\d|0[1-9]|3[0-1])",
        "e" => r"(?P<d>[1-2]\d|[ 0]?[1-9]|3[0-1])",
        "m" => r"(?P<m>0?[1-9]|1[0-2])",
        "Exm" => r"(?P<m>0[1-9]|1[0-2])",
        "Y" => r"(?P<Y>\d{4})",
        // fail2ban limits `ExY` to years near now (and its 2001 test date): 2000-2039
        "ExY" => r"(?P<Y>20[0-3]\d)",
        "y" | "Exy" => r"(?P<y>\d\d)",
        "H" => r"(?P<H>[0-1]?\d|2[0-3])",
        "ExH" => r"(?P<H>[0-1]\d|2[0-3])",
        "k" => r" ?(?P<H>[0-2]?\d)",
        "Exk" => r" ?(?P<H>[0-1]?\d|2[0-3])",
        "I" => r"(?P<I>1[0-2]|0?[1-9])",
        "l" | "Exl" => r" ?(?P<I>1[0-2]|\d)",
        "M" => r"(?P<M>[0-5]?\d)",
        "ExM" => r"(?P<M>[0-5]\d)",
        "S" => r"(?P<S>[0-5]?\d|6[0-1])",
        "ExS" => r"(?P<S>[0-5]\d|6[0-1])",
        "f" => r"(?P<f>\d+)",
        "p" => r"(?P<p>AM|PM)",
        "j" => r"(?P<j>[0-3]?\d{1,2})",
        "z" | "Exz" => r"(?P<z>Z|UTC|GMT|[+-][01]\d(?::?\d{2})?)",
        "Z" | "ExZ" => r"(?P<Z>Z|[A-Z]{3,5})",
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Pattern,
    Epoch,
    Tai64n,
}

/// A compiled date template.
#[derive(Debug, Clone)]
pub struct DateTemplate {
    re: Regex,
    kind: Kind,
    /// Original pattern text.
    pub pattern: String,
    line_begin: bool,
}

/// Translate a strftime-like pattern into a regex string.
fn pattern_to_regex(p: &str) -> Result<String> {
    let mut out = String::new();
    let mut i = 0;
    let b: Vec<char> = p.chars().collect();
    while i < b.len() {
        let c = b[i];
        if c == '%' {
            if i + 1 >= b.len() {
                return Err(Error::config(format!("dangling % in date pattern `{p}`")));
            }
            if b[i + 1] == '%' {
                out.push('%');
                i += 2;
                continue;
            }
            let ex = b[i + 1] == 'E' && b.get(i + 2) == Some(&'x') && i + 3 < b.len();
            let tok: String = if ex {
                let t: String = b[i + 1..i + 4].iter().collect();
                i += 4;
                t
            } else {
                let t = b[i + 1].to_string();
                i += 2;
                t
            };
            let r = token_regex(&tok)
                .ok_or_else(|| Error::config(format!("unsupported date token %{tok} in `{p}`")))?;
            out.push_str(r);
            continue;
        }
        if c == '(' && b[i..].iter().take(4).collect::<String>() == "(?P=" {
            let rest: String = b[i + 4..].iter().collect();
            if let Some(e) = rest.find(')') {
                out.push_str(&format!(r"\k<{}>", &rest[..e]));
                i += 4 + rest[..e].chars().count() + 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

impl DateTemplate {
    /// Compile `pattern` (fail2ban `datepattern` syntax).
    pub fn new(pattern: &str) -> Result<DateTemplate> {
        let mut pat = pattern.trim();
        let mut unbound = false;
        if let Some(r) = pat.strip_prefix("{UNB}") {
            unbound = true;
            pat = r;
        }
        let mut line_begin = false;
        if let Some(r) = pat.strip_prefix("{^LN-BEG}") {
            line_begin = true;
            pat = r;
        }
        match pat.to_ascii_uppercase().as_str() {
            "EPOCH" | "{EPOCH}" | "{LEPOCH}" => {
                let re = Regex::new(
                    r"(?:^|(?<=^\[)|(?<=\baudit\())(?P<epoch>\d{10,11})\b(?:\.(?P<f>\d{3,6}))?",
                )
                .map_err(|e| regex_err(pat, e))?;
                return Ok(DateTemplate {
                    re,
                    kind: Kind::Epoch,
                    pattern: pattern.trim().into(),
                    line_begin: true,
                });
            }
            "TAI64N" => {
                let src = if line_begin {
                    r"^(?:\W{0,2})?(?P<tai>@[0-9a-f]{24})"
                } else {
                    r"(?P<tai>@[0-9a-f]{24})"
                };
                let re = Regex::new(src).map_err(|e| regex_err(pat, e))?;
                return Ok(DateTemplate {
                    re,
                    kind: Kind::Tai64n,
                    pattern: pattern.trim().into(),
                    line_begin,
                });
            }
            _ => {}
        }
        let mut body = pat.to_string();
        if body.ends_with("**") {
            body.truncate(body.len() - 2);
            unbound = true;
        }
        let caret = body.starts_with('^');
        // the first unnamed group (if any) delimits the date text; otherwise the whole match does
        let has_user_group = mark_date_group(&mut body);
        let mut core = pattern_to_regex(&body)?;
        if !has_user_group {
            core = format!("(?P<_date>{core})");
        }
        let begin = if unbound || caret {
            ""
        } else if line_begin {
            r"^(?:\W{0,2})?"
        } else {
            r"(?=^|\b|\W)"
        };
        let no_end = unbound
            || core.ends_with('$')
            || core.ends_with(r"\b")
            || core.ends_with(r"\s")
            || core.ends_with("**");
        let end = if no_end { "" } else { r"(?=\b|\W|$)" };
        let src = format!("(?i){begin}{core}{end}");
        let re = Regex::new(&src).map_err(|e| regex_err(&src, e))?;
        Ok(DateTemplate {
            re,
            kind: Kind::Pattern,
            pattern: pattern.trim().into(),
            line_begin: line_begin || caret,
        })
    }

    /// Find and decode a date in `line`.
    pub fn find(&self, line: &str, now: i64) -> Option<DateMatch> {
        let caps = self.re.captures(line).ok().flatten()?;
        match self.kind {
            Kind::Epoch => {
                let m = caps.name("epoch")?;
                let mut t: f64 = m.as_str().parse().ok()?;
                let mut end = m.end();
                if let Some(f) = caps.name("f") {
                    t += format!("0.{}", f.as_str()).parse::<f64>().ok()?;
                    end = f.end();
                }
                Some(DateMatch {
                    start: m.start(),
                    end,
                    epoch: t,
                })
            }
            Kind::Tai64n => {
                let m = caps.name("tai")?;
                let hex = &m.as_str()[1..17];
                let secs = u64::from_str_radix(hex, 16).ok()?;
                let nanos = u32::from_str_radix(&m.as_str()[17..25], 16).ok()?;
                let epoch =
                    (secs as i128 - 4_611_686_018_427_387_904i128) as f64 + f64::from(nanos) / 1e9;
                Some(DateMatch {
                    start: m.start(),
                    end: m.end(),
                    epoch,
                })
            }
            Kind::Pattern => {
                let whole = caps.name("_date")?;
                let epoch = decode(&caps, now)?;
                Some(DateMatch {
                    start: whole.start(),
                    end: whole.end(),
                    epoch,
                })
            }
        }
    }
}

/// Turn the first plain `(` of a user pattern into the named `_date` group.
fn mark_date_group(body: &mut String) -> bool {
    let b = body.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'(' if !in_class && b.get(i + 1) != Some(&b'?') => {
                body.replace_range(i..i + 1, "(?P<_date>");
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn regex_err(src: &str, e: fancy_regex::Error) -> Error {
    Error::Regex {
        regex: src.into(),
        reason: e.to_string(),
    }
}

fn decode(caps: &fancy_regex::Captures<'_, str>, now: i64) -> Option<f64> {
    let get = |n: &str| caps.name(n).map(|m| m.as_str().trim().to_string());
    let local_now = Local.timestamp_opt(now, 0).single()?;
    let mut had_year = true;
    let year = if let Some(y) = get("Y") {
        y.parse::<i32>().ok()?
    } else if let Some(y) = get("y") {
        let y: i32 = y.parse().ok()?;
        if y >= 69 {
            1900 + y
        } else {
            2000 + y
        }
    } else {
        had_year = false;
        local_now.year()
    };
    let month = if let Some(m) = get("m") {
        m.parse::<u32>().ok()?
    } else if let Some(b) = get("b") {
        let k = b.to_ascii_lowercase();
        (MONTHS.iter().position(|m| k.starts_with(m))? + 1) as u32
    } else {
        local_now.month()
    };
    let has_date = caps.name("m").is_some() || caps.name("b").is_some() || caps.name("d").is_some();
    let day = match get("d") {
        Some(d) => d.parse::<u32>().ok()?,
        None => local_now.day(),
    };
    let mut hour = get("H")
        .or_else(|| get("I"))
        .map(|h| h.parse::<u32>())
        .transpose()
        .ok()?
        .unwrap_or(0);
    if let (Some(p), true) = (get("p"), caps.name("I").is_some()) {
        let pm = p.eq_ignore_ascii_case("pm");
        hour = hour % 12 + if pm { 12 } else { 0 };
    }
    let minute = get("M")
        .map(|v| v.parse::<u32>())
        .transpose()
        .ok()?
        .unwrap_or(0);
    let second = get("S")
        .map(|v| v.parse::<u32>())
        .transpose()
        .ok()?
        .unwrap_or(0)
        .min(59);
    let frac = match get("f") {
        Some(f) => format!("0.{f}").parse::<f64>().ok()?,
        None => 0.0,
    };
    let date = NaiveDate::from_ymd_opt(year, month, day.max(1))?;
    let naive = date.and_hms_opt(hour, minute, second)?;
    let epoch = if let Some(z) = get("z").or_else(|| get("Z")) {
        match zone_offset(&z) {
            Some(off) => naive.and_utc().timestamp() - off,
            None => Local.from_local_datetime(&naive).earliest()?.timestamp(),
        }
    } else {
        Local.from_local_datetime(&naive).earliest()?.timestamp()
    };
    let mut epoch = epoch as f64 + frac;
    // A time without a date means today, or yesterday when that would lie in the future.
    if !has_date && !had_year && epoch > now as f64 {
        epoch -= 86_400.0;
    }
    // A yearless date in the future is last year's (log rotation across new year).
    if !had_year && has_date && epoch > now as f64 + 86_400.0 {
        let prev = NaiveDate::from_ymd_opt(year - 1, month, day.max(1))?
            .and_hms_opt(hour, minute, second)?;
        epoch = Local.from_local_datetime(&prev).earliest()?.timestamp() as f64 + frac;
    }
    Some(epoch)
}

fn zone_offset(z: &str) -> Option<i64> {
    match z {
        "Z" | "UTC" | "GMT" => Some(0),
        _ if z.starts_with(['+', '-']) => {
            let sign = if z.starts_with('-') { -1 } else { 1 };
            let d: String = z[1..].chars().filter(char::is_ascii_digit).collect();
            let (h, m) = match d.len() {
                2 => (d.parse::<i64>().ok()?, 0),
                4 => (d[..2].parse::<i64>().ok()?, d[2..].parse::<i64>().ok()?),
                _ => return None,
            };
            Some(sign * (h * 3600 + m * 60))
        }
        _ => TZ_ABBR
            .iter()
            .find(|(_, names)| names.split(' ').any(|n| n == z))
            .map(|(h, _)| (*h * 3600.0) as i64),
    }
}

/// Offsets (hours) of the time zone abbreviations fail2ban knows.
const TZ_ABBR: &[(f64, &str)] = &[
    (-12.0, "Y"),
    (-11.0, "X NUT SST"),
    (-10.0, "W CKT HAST HST TAHT TKT"),
    (-9.0, "V AKST GAMT GIT HADT HNY"),
    (-8.0, "U AKDT CIST HAY HNP PST PT"),
    (-7.0, "T HAP HNR MST PDT"),
    (-6.0, "S CST EAST GALT HAR HNC MDT"),
    (-5.0, "R CDT COT EASST ECT EST ET HAC HNE PET"),
    (-4.0, "Q AST BOT CLT COST EDT FKT GYT HAE HNA PYT"),
    (
        -3.0,
        "P ADT ART BRT CLST FKST GFT HAA PMST PYST SRT UYT WGT",
    ),
    (-2.0, "O BRST FNT PMDT UYST WGST"),
    (-1.0, "N AZOT CVT EGT"),
    (0.0, "Z EGST GMT UTC WET WT"),
    (1.0, "A CET DFT WAT WEDT WEST"),
    (2.0, "B CAT CEDT CEST EET SAST WAST"),
    (3.0, "C EAT EEDT EEST IDT MSK"),
    (4.0, "D AMT AZT GET GST KUYT MSD MUT RET SAMT SCT"),
    (
        5.0,
        "E AMST AQTT AZST HMT MAWT MVT PKT TFT TJT TMT UZT YEKT",
    ),
    (6.0, "F ALMT BIOT BTT IOT KGT NOVT OMST YEKST"),
    (7.0, "G CXT DAVT HOVT ICT KRAT NOVST OMSST THA WIB"),
    (
        8.0,
        "H ACT AWST BDT BNT CAST HKT IRKT KRAST MYT PHT SGT ULAT WITA WST",
    ),
    (9.0, "I AWDT IRKST JST KST PWT TLT WDT WIT YAKT"),
    (10.0, "K AEST ChST PGT VLAT YAKST YAPT"),
    (11.0, "L AEDT LHDT MAGT NCT PONT SBT VLAST VUT"),
    (
        12.0,
        "M ANAST ANAT FJT GILT MAGST MHT NZST PETST PETT TVT WFT",
    ),
    (13.0, "FJST NZDT"),
    (11.5, "NFT"),
    (10.5, "ACDT LHST"),
    (9.5, "ACST"),
    (6.5, "CCT MMT"),
    (5.75, "NPT"),
    (5.5, "SLT"),
    (4.5, "AFT IRDT"),
    (3.5, "IRST"),
    (-2.5, "HAT NDT"),
    (-3.5, "HNT NST NT"),
    (-4.5, "HLV VET"),
    (-9.5, "MART MIT"),
];

/// Finds dates using a list of templates, remembering the last one that matched.
#[derive(Debug, Clone)]
pub struct DateDetector {
    templates: std::sync::Arc<Vec<DateTemplate>>,
    last: usize,
}

impl DateDetector {
    /// Detector with fail2ban's default template set (line-anchored variants first).
    pub fn with_defaults() -> DateDetector {
        static CACHE: std::sync::OnceLock<DateDetector> = std::sync::OnceLock::new();
        CACHE.get_or_init(Self::build_defaults).clone()
    }

    fn build_defaults() -> DateDetector {
        let mut anchored = Vec::new();
        let mut plain = Vec::new();
        for p in DEFAULT_TEMPLATES {
            if let Ok(t) = DateTemplate::new(p) {
                if !t.line_begin && t.kind == Kind::Pattern {
                    if let Ok(a) = DateTemplate::new(&format!("{{^LN-BEG}}{p}")) {
                        anchored.push(a);
                    }
                }
                plain.push(t);
            }
        }
        anchored.extend(plain);
        DateDetector {
            templates: std::sync::Arc::new(anchored),
            last: 0,
        }
    }

    /// Detector for one user-supplied `datepattern` (may be several lines).
    pub fn with_pattern(pattern: &str) -> Result<DateDetector> {
        let mut t = Vec::new();
        for line in pattern.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if line.eq_ignore_ascii_case("{^LN-BEG}") {
                t.extend(
                    Self::with_defaults()
                        .templates
                        .iter()
                        .filter(|x| x.line_begin)
                        .cloned(),
                );
            } else if line.contains("{DATE}") {
                for d in DEFAULT_TEMPLATES {
                    let d = d.trim_start_matches("{^LN-BEG}").trim_start_matches('^');
                    if matches!(d, "EPOCH" | "TAI64N") {
                        continue;
                    }
                    if let Ok(tpl) = DateTemplate::new(&line.replace("{DATE}", d)) {
                        t.push(tpl);
                    }
                }
            } else {
                t.push(DateTemplate::new(line)?);
            }
        }
        if t.is_empty() {
            return Ok(Self::with_defaults());
        }
        Ok(DateDetector {
            templates: std::sync::Arc::new(t),
            last: 0,
        })
    }

    /// Detect the date in `line`; `now` resolves yearless dates.
    pub fn detect(&mut self, line: &str, now: i64) -> Option<DateMatch> {
        // fast path: the template that matched last time, when it matches at the line start
        if let Some(t) = self.templates.get(self.last) {
            if let Some(m) = t.find(line, now) {
                if m.start == 0 {
                    // an empty date group only anchors a line that carries no date of its own
                    return (m.end > m.start).then_some(m);
                }
            }
        }
        // otherwise the match nearest to the line start wins, earlier templates first
        let mut best: Option<(usize, DateMatch)> = None;
        for (i, t) in self.templates.iter().enumerate() {
            if let Some(m) = t.find(line, now) {
                if best.as_ref().is_none_or(|(_, b)| m.start < b.start) {
                    let at_start = m.start == 0;
                    best = Some((i, m));
                    if at_start {
                        break;
                    }
                }
            }
        }
        let (i, m) = best?;
        if m.end > m.start {
            self.last = i;
            Some(m)
        } else {
            None
        }
    }
}

/// Tiny helper used by tests and the filter tester to expose captured groups.
pub fn debug_groups(re: &Regex, text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Ok(Some(c)) = re.captures(text) {
        for n in re.capture_names().flatten() {
            if let Some(m) = c.name(n) {
                out.insert(n.to_string(), m.as_str().to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_with_zone() {
        let mut d = DateDetector::with_defaults();
        let m = d
            .detect("2005-01-23 21:59:59 +0100 sshd failed", 1_700_000_000)
            .unwrap();
        assert_eq!(m.epoch as i64, 1_106_513_999);
        assert_eq!(m.start, 0);
    }

    #[test]
    fn syslog_without_year() {
        let mut d = DateDetector::with_defaults();
        let m = d
            .detect("Jan 23 21:59:59 host sshd[1]: x", 1_700_000_000)
            .unwrap();
        assert_eq!(
            &"Jan 23 21:59:59 host sshd[1]: x"[m.start..m.end],
            "Jan 23 21:59:59"
        );
    }

    #[test]
    fn epoch_and_tai() {
        let mut d = DateDetector::with_defaults();
        assert_eq!(
            d.detect("1137844799 foo", 0).unwrap().epoch as i64,
            1_137_844_799
        );
        let t = DateTemplate::new("TAI64N").unwrap();
        assert!(t.find("@4000000052f88cd30ac41834 x", 0).is_some());
    }

    #[test]
    fn custom_pattern() {
        let mut d = DateDetector::with_pattern("%d/%b/%Y:%H:%M:%S %z").unwrap();
        let m = d
            .detect("1.2.3.4 [31/Oct/2006:09:22:55 -0000] GET", 0)
            .unwrap();
        assert_eq!(m.epoch as i64, 1_162_286_575);
    }
}

#[cfg(test)]
mod pattern_tests {
    use super::*;

    #[test]
    fn date_placeholder_with_prefix() {
        let mut d = DateDetector::with_pattern(r#"{^LN-BEG}time="{DATE}"\s+"#).unwrap();
        let line = r#"time="2025-06-24T15:47:35+02:00" level=error msg="x""#;
        let m = d.detect(line, 1_750_000_000).expect("date");
        assert_eq!(m.epoch as i64, 1_750_772_855);
        assert!(line[m.end..].starts_with("level"));
    }

    #[test]
    fn group_one_with_leading_optional() {
        let pat = r"^(?:=[^=]+={3,} )?(%ExY(?P<_sep>[-/.])%m(?P=_sep)%d[T ]%H:%M:%S(?:[.,]%f)?(?:\s*%z)?)";
        let t = DateTemplate::new(pat).expect("compiles");
        let line = "=INFO REPORT==== 2013-07-14 17:53:40 ===";
        let m = t.find(line, 1_124_013_600).expect("date");
        assert_eq!(&line[m.start..m.end], "2013-07-14 17:53:40");
    }

    #[test]
    fn tai64n_value() {
        let t = DateTemplate::new("TAI64N").unwrap();
        assert_eq!(
            t.find("@400000004c91b044077a9e94 x", 0).unwrap().epoch as i64,
            1_284_616_260
        );
    }
}
