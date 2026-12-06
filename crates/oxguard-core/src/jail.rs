//! Jail configuration loaded from `jail.conf` / `jail.local` / `jail.d/`.

use crate::error::{Error, Result};
use crate::filter::UseDns;
use crate::ini::{parse_spec, ConfigDir, Options};
use crate::net::IpNet;

/// Parse a duration such as `600`, `10m`, `1h 30m`, `1d`, `1w`, `1y` (negative = permanent).
pub fn parse_time_span(s: &str) -> Result<i64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(Error::Invalid {
            what: "time span",
            detail: "empty".into(),
        });
    }
    if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    }
    let mut total = 0i64;
    for part in s.split([' ', ',']).filter(|p| !p.is_empty()) {
        let split = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        let (num, unit) = part.split_at(split);
        let n: i64 = num.parse().map_err(|_| Error::Invalid {
            what: "time span",
            detail: s.into(),
        })?;
        let mult = match unit.to_ascii_lowercase().as_str() {
            "" | "s" | "sec" | "second" | "seconds" => 1,
            "m" | "min" | "minute" | "minutes" => 60,
            "h" | "hour" | "hours" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "week" | "weeks" => 604_800,
            "mo" | "month" | "months" => 2_592_000,
            "y" | "year" | "years" => 31_536_000,
            _ => {
                return Err(Error::Invalid {
                    what: "time span",
                    detail: s.into(),
                })
            }
        };
        total += n * mult;
    }
    Ok(total)
}

/// Parse a boolean the way fail2ban does.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Some(true),
        "0" | "no" | "false" | "off" => Some(false),
        _ => None,
    }
}

/// Backend used to read log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Poll log files.
    Polling,
    /// Follow the systemd journal.
    Systemd,
}

/// Effective settings of one jail.
#[derive(Debug, Clone)]
pub struct JailConfig {
    /// Section name.
    pub name: String,
    /// Whether the jail is started at boot.
    pub enabled: bool,
    /// Filter spec, e.g. `sshd[mode=aggressive]`.
    pub filter: String,
    /// Files to watch.
    pub logpaths: Vec<String>,
    /// Backend.
    pub backend: Backend,
    /// Failures needed to ban.
    pub maxretry: u32,
    /// Window (seconds) in which failures count.
    pub findtime: i64,
    /// Ban duration in seconds; negative = permanent.
    pub bantime: i64,
    /// Addresses and networks that are never banned.
    pub ignoreip: Vec<String>,
    /// Action specs.
    pub actions: Vec<String>,
    /// `usedns` mode.
    pub usedns: UseDns,
    /// Grow ban time for repeat offenders.
    pub bantime_increment: bool,
    /// Multiplier base for increments.
    pub bantime_factor: f64,
    /// Upper bound for incremented ban time.
    pub bantime_maxtime: Option<i64>,
    /// All effective options.
    pub options: Options,
}

impl JailConfig {
    /// Parse the networks in `ignoreip`.
    pub fn ignore_nets(&self) -> Vec<IpNet> {
        self.ignoreip
            .iter()
            .filter_map(|s| IpNet::parse(s).ok())
            .collect()
    }

    pub fn from_options(name: &str, o: Options) -> Result<JailConfig> {
        let get = |k: &str| {
            o.get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let num =
            |k: &str, d: i64| -> Result<i64> { get(k).map_or(Ok(d), |v| parse_time_span(&v)) };
        let enabled = get("enabled").and_then(|v| parse_bool(&v)).unwrap_or(false);
        let filter = get("filter").unwrap_or_else(|| name.to_string());
        let logpaths: Vec<String> = get("logpath")
            .map(|v| {
                v.lines()
                    .flat_map(|l| l.split_whitespace())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let backend = match get("backend").as_deref() {
            Some("systemd") => Backend::Systemd,
            _ => Backend::Polling,
        };
        let ignoreip = get("ignoreip")
            .map(|v| {
                v.split([' ', ',', '\n'])
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let actions = get("action")
            .map(|v| {
                v.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(JailConfig {
            name: name.to_string(),
            enabled,
            filter,
            logpaths,
            backend,
            maxretry: u32::try_from(num("maxretry", 5)?).unwrap_or(5),
            findtime: num("findtime", 600)?,
            bantime: num("bantime", 600)?,
            ignoreip,
            actions,
            usedns: get("usedns").map_or(UseDns::Warn, |v| UseDns::parse(&v)),
            bantime_increment: get("bantime.increment")
                .and_then(|v| parse_bool(&v))
                .unwrap_or(false),
            bantime_factor: get("bantime.factor")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1.0),
            bantime_maxtime: get("bantime.maxtime").and_then(|v| parse_time_span(&v).ok()),
            options: o,
        })
    }
}

/// Global `[DEFAULT]`-level daemon settings from `fail2ban.conf`.
#[derive(Debug, Clone)]
pub struct GlobalConfig {
    /// Log level name.
    pub loglevel: String,
    /// How long history is kept in the database.
    pub dbpurgeage: i64,
    /// Database path.
    pub dbfile: String,
}

/// Load every jail defined under `cfg`.
pub fn load_jails(cfg: &ConfigDir) -> Result<Vec<JailConfig>> {
    let ini = cfg.read_layered("", "jail")?;
    let mut jails = Vec::new();
    for name in ini.sections.keys() {
        if name == "INCLUDES" || name.starts_with("Init") {
            continue;
        }
        let o = ini.resolved(name, &Options::new())?;
        jails.push(
            JailConfig::from_options(name, o)
                .map_err(|e| Error::config(format!("jail [{name}]: {e}")))?,
        );
    }
    Ok(jails)
}

/// Load `fail2ban.conf` (+ `.local`) global settings.
pub fn load_global(cfg: &ConfigDir) -> Result<GlobalConfig> {
    let ini = cfg.read_layered("", "fail2ban")?;
    let o = ini
        .resolved("Definition", &Options::new())
        .unwrap_or_default();
    Ok(GlobalConfig {
        loglevel: o.get("loglevel").cloned().unwrap_or_else(|| "INFO".into()),
        dbpurgeage: o
            .get("dbpurgeage")
            .and_then(|v| parse_time_span(v).ok())
            .unwrap_or(86_400),
        dbfile: o
            .get("dbfile")
            .cloned()
            .unwrap_or_else(|| "/var/lib/oxguard/oxguard.sqlite3".into()),
    })
}

/// Split an action spec into its name and parameters.
pub fn action_spec(spec: &str) -> Result<(String, Options)> {
    parse_spec(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans() {
        assert_eq!(parse_time_span("10m").unwrap(), 600);
        assert_eq!(parse_time_span("1h 30m").unwrap(), 5400);
        assert_eq!(parse_time_span("-1").unwrap(), -1);
        assert_eq!(parse_time_span("1w").unwrap(), 604_800);
        assert!(parse_time_span("abc").is_err());
    }

    #[test]
    fn loads_stock_jails() {
        let cfg = ConfigDir::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config"));
        let jails = load_jails(&cfg).unwrap();
        let ssh = jails.iter().find(|j| j.name == "sshd").expect("sshd jail");
        assert_eq!(ssh.maxretry, 5);
        assert_eq!(ssh.bantime, 600);
        assert!(!ssh.logpaths.is_empty());
        assert!(!ssh.actions.is_empty());
    }
}
