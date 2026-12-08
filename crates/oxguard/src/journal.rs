//! Native systemd journal backend: reads the `*.journal` files directly (pure Rust, through
//! `sdjournal`) and hands out lines in the layout of `journalctl -o short-iso`, so the same
//! filters work for both. Only new entries are followed, like `journalctl -f -n 0`.

use sdjournal::{JournalConfig, LiveJournal};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

/// One alternative of a `journalmatch`: all of these `FIELD=value` pairs must hold.
pub type Group = Vec<(String, String)>;

const MAX_GROUPS: usize = 64;

/// Parse a fail2ban `journalmatch` (`_SYSTEMD_UNIT=sshd.service + _COMM=sshd`) into alternatives.
///
/// Like `journalctl`: `+` separates alternatives; inside one alternative different fields must
/// all match, while several values of the same field are alternatives of each other. Words
/// without `=` (device or file paths) are skipped.
pub fn parse_matches(spec: &str) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for part in spec
        .split_whitespace()
        .collect::<Vec<_>>()
        .split(|w| *w == "+")
    {
        // field -> values, in order of appearance
        let mut by_field: Vec<(String, Vec<String>)> = Vec::new();
        for w in part {
            let Some((f, v)) = w.split_once('=') else {
                continue;
            };
            match by_field.iter_mut().find(|(k, _)| k == f) {
                Some((_, vs)) => vs.push(v.to_string()),
                None => by_field.push((f.to_string(), vec![v.to_string()])),
            }
        }
        if by_field.is_empty() {
            continue;
        }
        // one group per way of choosing a value for every field
        let mut combos: Vec<Group> = vec![Vec::new()];
        for (f, vs) in &by_field {
            let mut next = Vec::new();
            for c in &combos {
                for v in vs {
                    let mut c = c.clone();
                    c.push((f.clone(), v.clone()));
                    next.push(c);
                }
            }
            combos = next;
        }
        groups.extend(combos);
        groups.truncate(MAX_GROUPS);
    }
    groups
}

/// A log line for one journal entry, laid out like `journalctl -o short-iso`:
/// `2015-01-01T00:10:00+0000 host sshd[123]: message` (UTC).
pub fn format_entry(realtime_usec: u64, get: &dyn Fn(&str) -> Option<String>) -> String {
    let secs = i64::try_from(realtime_usec / 1_000_000).unwrap_or(0);
    let host = get("_HOSTNAME").unwrap_or_else(|| "localhost".into());
    let kernel = get("_TRANSPORT").is_some_and(|t| t == "kernel");
    let ident = if kernel {
        Some("kernel".to_string())
    } else {
        get("SYSLOG_IDENTIFIER").or_else(|| get("_COMM"))
    };
    let pid = if kernel {
        None
    } else {
        get("_PID").or_else(|| get("SYSLOG_PID"))
    };
    let msg = get("MESSAGE")
        .unwrap_or_default()
        .replace(['\n', '\r'], " ");
    let who = match (ident, pid) {
        (Some(i), Some(p)) => format!("{i}[{p}]"),
        (Some(i), None) => i,
        (None, Some(p)) => format!("[{p}]"),
        (None, None) => String::new(),
    };
    format!("{} {host} {who}: {msg}", crate::clock::iso_utc(secs))
}

/// Follow the journal natively. `dirs` overrides the default journal directories (for tests).
///
/// Returns `Err` when the journal cannot be opened, before anything was started, so the caller
/// can fall back to `journalctl`. `Ok(())` means it ran until stopped or until the receiver went
/// away.
pub async fn follow(
    dirs: Option<Vec<PathBuf>>,
    matches: Option<String>,
    tx: mpsc::Sender<String>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), String> {
    let groups = matches.as_deref().map(parse_matches).unwrap_or_default();
    let halt = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
    let flag = halt.clone();
    let worker = tokio::task::spawn_blocking(move || run(dirs, groups, tx, flag, ready_tx));
    match ready_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err("journal reader stopped while starting".into()),
    }
    tokio::select! {
        _ = stop.changed() => halt.store(true, Ordering::SeqCst),
        _ = worker => {}
    }
    Ok(())
}

fn run(
    dirs: Option<Vec<PathBuf>>,
    groups: Vec<Group>,
    tx: mpsc::Sender<String>,
    halt: Arc<AtomicBool>,
    ready: oneshot::Sender<Result<(), String>>,
) {
    let config = JournalConfig {
        poll_interval: Duration::from_millis(500),
        ..JournalConfig::default()
    };
    let opened = match &dirs {
        Some(d) => LiveJournal::open_dirs_with_config(d, config),
        None => LiveJournal::open_default_with_config(config),
    };
    let mut live = match opened {
        Ok(l) => l,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let mut filter = live.filter();
    match groups.as_slice() {
        [] => {}
        [only] => {
            for (f, v) in only {
                filter.match_exact(f, v.as_bytes());
            }
        }
        many => {
            for g in many {
                filter.or_group(|b| {
                    for (f, v) in g {
                        b.match_exact(f, v.as_bytes());
                    }
                });
            }
        }
    }
    let sub = match live.subscribe(filter) {
        Ok(s) => s,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    // the engine ends by itself once the subscription is dropped
    std::thread::spawn(move || {
        let _ = live.run();
    });
    while !halt.load(Ordering::SeqCst) {
        match sub.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(entry)) => {
                let line = format_entry(entry.realtime_usec(), &|f| {
                    entry
                        .get(f)
                        .map(|v| String::from_utf8_lossy(v).into_owned())
                });
                if tx.blocking_send(line).is_err() {
                    break;
                }
            }
            Ok(Err(e)) => eprintln!("journal: {e}"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn g(pairs: &[(&str, &str)]) -> Group {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn single_and_alternative_groups() {
        assert_eq!(
            parse_matches("_SYSTEMD_UNIT=sshd.service"),
            vec![g(&[("_SYSTEMD_UNIT", "sshd.service")])]
        );
        assert_eq!(
            parse_matches("_SYSTEMD_UNIT=sshd.service + _COMM=sshd"),
            vec![
                g(&[("_SYSTEMD_UNIT", "sshd.service")]),
                g(&[("_COMM", "sshd")])
            ]
        );
        assert!(parse_matches("").is_empty());
        assert!(parse_matches("/usr/sbin/sshd +").is_empty());
    }

    #[test]
    fn different_fields_and_same_field_values() {
        // different fields: both must hold
        assert_eq!(
            parse_matches("_SYSTEMD_UNIT=a.service _COMM=a"),
            vec![g(&[("_SYSTEMD_UNIT", "a.service"), ("_COMM", "a")])]
        );
        // same field twice: either value
        assert_eq!(
            parse_matches("_SYSTEMD_UNIT=a.service _SYSTEMD_UNIT=b.service"),
            vec![
                g(&[("_SYSTEMD_UNIT", "a.service")]),
                g(&[("_SYSTEMD_UNIT", "b.service")])
            ]
        );
    }

    fn entry(fields: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = fields
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn line_layout_matches_journalctl_short_iso() {
        let f = entry(&[
            ("_HOSTNAME", "web1"),
            ("SYSLOG_IDENTIFIER", "sshd"),
            ("_PID", "4242"),
            (
                "MESSAGE",
                "Failed password for root from 192.0.2.7 port 22 ssh2",
            ),
        ]);
        assert_eq!(
            format_entry(1_700_000_000_123_456, &f),
            "2023-11-14T22:13:20+0000 web1 sshd[4242]: Failed password for root from 192.0.2.7 port 22 ssh2"
        );
        let k = entry(&[
            ("_HOSTNAME", "web1"),
            ("_TRANSPORT", "kernel"),
            ("MESSAGE", "oops\nline2"),
        ]);
        assert_eq!(
            format_entry(0, &k),
            "1970-01-01T00:00:00+0000 web1 kernel: oops line2"
        );
        let bare = entry(&[("MESSAGE", "hi"), ("_COMM", "cron")]);
        assert_eq!(
            format_entry(0, &bare),
            "1970-01-01T00:00:00+0000 localhost cron: hi"
        );
    }

    #[test]
    fn lines_parse_with_the_sshd_filter() {
        use oxguard_core::filter::{Filter, FilterDef, Outcome, UseDns};
        use oxguard_core::ini::{ConfigDir, Options};
        let cfg = ConfigDir::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config"));
        let mut f = Filter::compile(
            FilterDef::load(&cfg, "sshd", &Options::new()).unwrap(),
            UseDns::No,
        )
        .unwrap();
        let line = format_entry(
            1_700_000_000_000_000,
            &entry(&[
                ("_HOSTNAME", "web1"),
                ("SYSLOG_IDENTIFIER", "sshd"),
                ("_PID", "4242"),
                (
                    "MESSAGE",
                    "Failed password for invalid user admin from 192.0.2.7 port 4022 ssh2",
                ),
            ]),
        );
        match f.process_line(&line, 1_700_000_001) {
            Outcome::Failure(x) => {
                assert_eq!(x.id, "192.0.2.7");
                assert_eq!(
                    x.time as i64, 1_700_000_000,
                    "date parsed from the ISO prefix"
                );
            }
            other => panic!("not a failure: {other:?} for {line}"),
        }
    }
}

#[cfg(test)]
mod follow_tests {
    use super::*;
    use journal::{Config, EntryTimestamps, Log, Origin, RetentionPolicy, RotationPolicy, Source};
    use uuid::Uuid;

    fn write(log: &mut Log, unit: &str, msg: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let items = [
            format!("MESSAGE={msg}"),
            format!("_SYSTEMD_UNIT={unit}"),
            "_HOSTNAME=testhost".to_string(),
            "SYSLOG_IDENTIFIER=sshd".to_string(),
            "_PID=77".to_string(),
        ];
        let refs: Vec<&[u8]> = items.iter().map(|s| s.as_bytes()).collect();
        log.write_entry_with_timestamps(
            &refs,
            EntryTimestamps::default()
                .with_entry_realtime_usec(now)
                .with_entry_monotonic_usec(now),
        )
        .unwrap();
        log.sync().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn follows_only_new_matching_entries() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("oxguard-jrn-{}-{t}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = Config::new(
            Origin {
                machine_id: Some(Uuid::from_bytes([1; 16])),
                namespace: None,
                source: Source::Unknown("test".into()),
            },
            RotationPolicy::default(),
            RetentionPolicy::default(),
        )
        .with_boot_id(Uuid::from_bytes([2; 16]));
        let mut log = Log::new(&dir, config).unwrap();
        write(&mut log, "sshd.service", "history, must not be delivered");

        let (tx, mut rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = watch::channel(false);
        let follower = tokio::spawn(follow(
            Some(vec![dir.clone()]),
            Some("_SYSTEMD_UNIT=sshd.service".into()),
            tx,
            stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        write(&mut log, "cron.service", "other unit, filtered out");
        write(
            &mut log,
            "sshd.service",
            "Failed password for root from 192.0.2.7",
        );

        let line = tokio::time::timeout(Duration::from_secs(15), rx.recv())
            .await
            .expect("an entry arrives")
            .expect("channel open");
        assert!(
            line.ends_with("testhost sshd[77]: Failed password for root from 192.0.2.7"),
            "{line}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), rx.recv())
                .await
                .is_err(),
            "nothing else is delivered"
        );
        stop_tx.send(true).unwrap();
        assert!(follower.await.unwrap().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
