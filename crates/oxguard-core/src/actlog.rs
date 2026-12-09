//! fail2ban-style action log lines.
//!
//! Jails such as `recidive` read fail2ban's own log (`logtarget`) and match its
//! `NOTICE  [jail] Ban <ip>` lines, so oxguard writes the same layout there.

use chrono::{DateTime, Local, TimeZone};

/// Is `logtarget` a file path (rather than STDERR, STDOUT, SYSLOG or SYSTEMD-JOURNAL)?
pub fn is_file_target(target: &str) -> bool {
    target.starts_with('/')
}

/// One line as fail2ban writes it, e.g.
/// `2026-12-09 12:21:39,391 fail2ban.actions        [937457]: NOTICE  [sshd] Ban 192.0.2.1`.
pub fn format_line<Tz: TimeZone>(
    when: DateTime<Tz>,
    pid: u32,
    jail: &str,
    verb: &str,
    ip: &str,
) -> String
where
    Tz::Offset: std::fmt::Display,
{
    format!(
        "{} fail2ban.actions        [{pid}]: NOTICE  [{jail}] {verb} {ip}\n",
        when.format("%Y-%m-%d %H:%M:%S,%3f")
    )
}

/// Append an action line to the file `path`, in local time like fail2ban.
pub fn append(path: &str, jail: &str, verb: &str, ip: &str) -> std::io::Result<()> {
    use std::io::Write;
    let line = format_line(Local::now(), std::process::id(), jail, verb, ip);
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn line_layout_matches_fail2ban() {
        let t = Utc.with_ymd_and_hms(2026, 12, 9, 12, 21, 39).unwrap()
            + chrono::Duration::milliseconds(391);
        assert_eq!(
            format_line(t, 937_457, "sshd", "Ban", "35.221.138.107"),
            "2026-12-09 12:21:39,391 fail2ban.actions        [937457]: NOTICE  [sshd] Ban 35.221.138.107\n"
        );
    }

    #[test]
    fn targets() {
        assert!(is_file_target("/var/log/fail2ban.log"));
        for t in ["STDERR", "STDOUT", "SYSLOG", "SYSTEMD-JOURNAL"] {
            assert!(!is_file_target(t));
        }
    }
}
