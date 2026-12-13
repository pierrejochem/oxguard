//! Persistence on Turso (the Rust SQLite rewrite): ban history and the event log
//! behind the dashboard charts.

use crate::error::Result;
use crate::tracker::Ban;
use serde::Serialize;
use std::net::IpAddr;
use turso::{params, Builder, Connection, Database, Row};

/// One logged event.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Event {
    /// Epoch seconds.
    pub ts: i64,
    /// `failure`, `ban`, `unban`, `start`, `stop`, `reload`.
    pub kind: String,
    /// Jail name (may be empty).
    pub jail: String,
    /// Address (may be empty).
    pub ip: String,
    /// Human text.
    pub message: String,
}

/// One entry of a history range. The id tells equal-looking events apart.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Entry {
    /// Row id.
    pub id: i64,
    /// Epoch seconds.
    pub ts: i64,
    /// `failure`, `ban` or `unban`.
    pub kind: String,
    /// Jail name.
    pub jail: String,
    /// Address.
    pub ip: String,
    /// The log line of a failure, otherwise human text.
    pub message: String,
}

/// Bucketed counts for charts.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Point {
    /// Bucket start.
    pub t: i64,
    /// Failures in the bucket.
    pub failures: i64,
    /// Bans in the bucket.
    pub bans: i64,
}

/// Top offender row.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Top {
    /// Address.
    pub ip: String,
    /// Failures in the window.
    pub failures: i64,
    /// Bans in the window.
    pub bans: i64,
    /// Last event time.
    pub last_seen: i64,
}

/// The database handle.
pub struct Db {
    _db: Database,
    conn: Connection,
}

fn int(r: &Row, i: usize) -> i64 {
    r.get_value(i)
        .ok()
        .and_then(|v| v.as_integer().copied())
        .unwrap_or(0)
}
fn opt_int(r: &Row, i: usize) -> Option<i64> {
    r.get_value(i).ok().and_then(|v| v.as_integer().copied())
}
fn text(r: &Row, i: usize) -> String {
    r.get_value(i)
        .ok()
        .and_then(|v| v.as_text().cloned())
        .unwrap_or_default()
}

impl Db {
    /// Open (creating) a database file, or `:memory:`.
    pub async fn open(path: &str) -> Result<Db> {
        let db = Builder::new_local(path).build().await?;
        let conn = db.connect()?;
        // fail2ban's own database also has a table called `bans`, with other columns.
        // Never create tables in it or write to it: refuse before touching anything.
        let mut cols = conn
            .query("SELECT name FROM pragma_table_info('bans')", ())
            .await?;
        let mut names = Vec::new();
        while let Some(r) = cols.next().await? {
            names.push(text(&r, 0));
        }
        if !names.is_empty() && !names.iter().any(|n| n == "banned_at") {
            return Err(crate::error::Error::config(format!(
                "{path} looks like a fail2ban database (table 'bans' has no 'banned_at' column); \
                 refusing to use it. Pass --db or set dbfile to an oxguard database, and use \
                 'import-bans' to bring the old bans over"
            )));
        }
        drop(cols);
        for sql in [
            "CREATE TABLE IF NOT EXISTS bans(
               id INTEGER PRIMARY KEY, jail TEXT NOT NULL, ip TEXT NOT NULL,
               banned_at INTEGER NOT NULL, expires_at INTEGER, failures INTEGER NOT NULL,
               matches TEXT NOT NULL, unbanned_at INTEGER)",
            "CREATE INDEX IF NOT EXISTS bans_ip ON bans(ip)",
            "CREATE TABLE IF NOT EXISTS events(
               id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
               jail TEXT NOT NULL, ip TEXT NOT NULL, message TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS events_ts ON events(ts)",
            // actions that were started and not stopped again, to clean up after a crash
            "CREATE TABLE IF NOT EXISTS started_actions(jail TEXT NOT NULL, action TEXT NOT NULL)",
        ] {
            conn.execute(sql, ()).await?;
        }
        Ok(Db { _db: db, conn })
    }

    /// In-memory database for tests.
    pub async fn memory() -> Result<Db> {
        Self::open(":memory:").await
    }

    /// Append an event.
    pub async fn log_event(&self, e: &Event) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO events(ts,kind,jail,ip,message) VALUES(?1,?2,?3,?4,?5)",
                params![
                    e.ts,
                    e.kind.clone(),
                    e.jail.clone(),
                    e.ip.clone(),
                    e.message.clone()
                ],
            )
            .await?;
        Ok(())
    }

    /// Persist a new ban.
    pub async fn add_ban(&self, b: &Ban) -> Result<()> {
        let exp = match b.expires_at {
            Some(e) => turso::Value::Integer(e),
            None => turso::Value::Null,
        };
        self.conn
            .execute(
                "INSERT INTO bans(jail,ip,banned_at,expires_at,failures,matches) VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    b.jail.clone(),
                    b.ip.to_string(),
                    b.banned_at,
                    exp,
                    i64::from(b.failures),
                    serde_json::to_string(&b.matches).unwrap_or_default()
                ],
            )
            .await?;
        Ok(())
    }

    /// Mark the open ban of `ip` in `jail` as lifted.
    pub async fn end_ban(&self, jail: &str, ip: IpAddr, now: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE bans SET unbanned_at=?1 WHERE jail=?2 AND ip=?3 AND unbanned_at IS NULL",
                params![now, jail.to_string(), ip.to_string()],
            )
            .await?;
        Ok(())
    }

    /// Bans that are still in force at `now` (for restore after restart).
    pub async fn active_bans(&self, now: i64) -> Result<Vec<Ban>> {
        let mut rows = self
            .conn
            .query(
                "SELECT jail,ip,banned_at,expires_at,failures,matches FROM bans
                 WHERE unbanned_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)",
                params![now],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().await? {
            if let Ok(ip) = text(&r, 1).parse() {
                out.push(Ban {
                    jail: text(&r, 0),
                    ip,
                    banned_at: int(&r, 2),
                    expires_at: opt_int(&r, 3),
                    failures: u32::try_from(int(&r, 4)).unwrap_or(0),
                    matches: serde_json::from_str(&text(&r, 5)).unwrap_or_default(),
                });
            }
        }
        Ok(out)
    }

    /// Import ban history from a fail2ban database (`bans` table: jail, ip, timeofban,
    /// bantime, bancount, data). Bans still in force at `now` are restored on the next start;
    /// older rows keep ban-time increments working. Rows already present are skipped, so
    /// re-running is harmless. Returns `(still active, history only)`. Open a *copy* of the file
    /// fail2ban is using. Returns an error if the file has no fail2ban `bans` table.
    pub async fn import_fail2ban(&self, path: &str, now: i64) -> Result<(usize, usize)> {
        let src = Builder::new_local(path).build().await?;
        let sc = src.connect()?;
        let mut rows = sc
            .query(
                "SELECT jail,ip,timeofban,bantime,bancount,data FROM bans ORDER BY timeofban",
                (),
            )
            .await?;
        let (mut active, mut old) = (0, 0);
        while let Some(r) = rows.next().await? {
            let Ok(ip) = text(&r, 1).parse::<IpAddr>() else {
                continue;
            };
            let jail = text(&r, 0);
            let (at, bantime) = (int(&r, 2), int(&r, 3));
            let expires_at = (bantime >= 0).then_some(at + bantime);
            let data: serde_json::Value =
                serde_json::from_str(&text(&r, 5)).unwrap_or(serde_json::Value::Null);
            let matches: Vec<String> = data["matches"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let failures = data["failures"]
                .as_u64()
                .and_then(|f| u32::try_from(f).ok())
                .unwrap_or(0);
            let mut dup = self
                .conn
                .query(
                    "SELECT COUNT(*) FROM bans WHERE jail=?1 AND ip=?2 AND banned_at=?3",
                    params![jail.clone(), ip.to_string(), at],
                )
                .await?;
            if matches!(dup.next().await?, Some(d) if int(&d, 0) > 0) {
                continue;
            }
            self.add_ban(&Ban {
                jail: jail.clone(),
                ip,
                banned_at: at,
                expires_at,
                failures,
                matches,
            })
            .await?;
            if expires_at.is_some_and(|e| e <= now) {
                self.conn
                    .execute(
                        "UPDATE bans SET unbanned_at=?1 WHERE jail=?2 AND ip=?3 AND banned_at=?4",
                        params![expires_at.unwrap_or(now), jail, ip.to_string(), at],
                    )
                    .await?;
                old += 1;
            } else {
                active += 1;
            }
        }
        Ok((active, old))
    }

    /// How many bans `ip` has had in `jail` (for ban-time increments).
    pub async fn ban_count(&self, jail: &str, ip: IpAddr) -> Result<u32> {
        let mut rows = self
            .conn
            .query(
                "SELECT COUNT(*) FROM bans WHERE jail=?1 AND ip=?2",
                params![jail.to_string(), ip.to_string()],
            )
            .await?;
        Ok(match rows.next().await? {
            Some(r) => u32::try_from(int(&r, 0)).unwrap_or(0),
            None => 0,
        })
    }

    /// Time series of failures and bans over the last `window` seconds.
    pub async fn timeseries(&self, now: i64, window: i64, step: i64) -> Result<Vec<Point>> {
        let step = step.max(1);
        let start = now - window;
        let first = start - start.rem_euclid(step);
        let n = (window / step) + 2;
        let mut pts: Vec<Point> = (0..n)
            .map(|i| Point {
                t: first + i * step,
                failures: 0,
                bans: 0,
            })
            .collect();
        let mut rows = self
            .conn
            .query(
                "SELECT ts, kind FROM events WHERE ts>=?1 AND (kind='failure' OR kind='ban')",
                params![first],
            )
            .await?;
        while let Some(r) = rows.next().await? {
            let ts = int(&r, 0);
            let idx = ((ts - first) / step) as usize;
            if let Some(p) = pts.get_mut(idx) {
                if text(&r, 1) == "failure" {
                    p.failures += 1;
                } else {
                    p.bans += 1;
                }
            }
        }
        Ok(pts)
    }

    /// Most active addresses in the window.
    pub async fn top(&self, now: i64, window: i64, limit: usize) -> Result<Vec<Top>> {
        let mut rows = self
            .conn
            .query(
                "SELECT ip, SUM(CASE WHEN kind='failure' THEN 1 ELSE 0 END),
                        SUM(CASE WHEN kind='ban' THEN 1 ELSE 0 END), MAX(ts)
                 FROM events WHERE ts>=?1 AND ip<>'' AND (kind='failure' OR kind='ban')
                 GROUP BY ip",
                params![now - window],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().await? {
            out.push(Top {
                ip: text(&r, 0),
                failures: int(&r, 1),
                bans: int(&r, 2),
                last_seen: int(&r, 3),
            });
        }
        out.sort_by(|a, b| {
            b.failures
                .cmp(&a.failures)
                .then(b.last_seen.cmp(&a.last_seen))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// Recent events, newest first.
    pub async fn recent_events(&self, limit: usize) -> Result<Vec<Event>> {
        let mut rows = self
            .conn
            .query(
                "SELECT ts,kind,jail,ip,message FROM events ORDER BY ts DESC, id DESC LIMIT ?1",
                params![limit as i64],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().await? {
            out.push(Event {
                ts: int(&r, 0),
                kind: text(&r, 1),
                jail: text(&r, 2),
                ip: text(&r, 3),
                message: text(&r, 4),
            });
        }
        Ok(out)
    }

    /// Failures, bans and unbans with `from <= ts < to`, newest first, and how many there are
    /// before `limit` is applied.
    pub async fn history(&self, from: i64, to: i64, limit: usize) -> Result<(usize, Vec<Entry>)> {
        const WHERE: &str =
            "FROM events WHERE ts>=?1 AND ts<?2 AND kind IN ('failure','ban','unban')";
        let mut rows = self
            .conn
            .query(
                format!(
                    "SELECT id,ts,kind,jail,ip,message {WHERE} ORDER BY ts DESC, id DESC LIMIT ?3"
                ),
                params![from, to, limit as i64],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().await? {
            out.push(Entry {
                id: int(&r, 0),
                ts: int(&r, 1),
                kind: text(&r, 2),
                jail: text(&r, 3),
                ip: text(&r, 4),
                message: text(&r, 5),
            });
        }
        drop(rows);
        // a second pass over the range only when the limit cut something off
        let mut total = out.len();
        if total == limit {
            let mut rows = self
                .conn
                .query(format!("SELECT COUNT(*) {WHERE}"), params![from, to])
                .await?;
            if let Some(r) = rows.next().await? {
                total = usize::try_from(int(&r, 0)).unwrap_or(total);
            }
        }
        Ok((total, out))
    }

    /// Remember whether `action` of `jail` is set up (`actionstart` ran, `actionstop` did not).
    pub async fn set_started(&self, jail: &str, action: &str, started: bool) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM started_actions WHERE jail=?1 AND action=?2",
                params![jail, action],
            )
            .await?;
        if started {
            self.conn
                .execute(
                    "INSERT INTO started_actions(jail,action) VALUES(?1,?2)",
                    params![jail, action],
                )
                .await?;
        }
        Ok(())
    }

    /// The actions of `jail` that are still marked as set up.
    pub async fn started_actions(&self, jail: &str) -> Result<Vec<String>> {
        let mut rows = self
            .conn
            .query(
                "SELECT action FROM started_actions WHERE jail=?1",
                params![jail],
            )
            .await?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().await? {
            out.push(text(&r, 0));
        }
        Ok(out)
    }

    /// Delete history older than `age` seconds.
    pub async fn purge(&self, now: i64, age: i64) -> Result<()> {
        let cutoff = now - age;
        self.conn
            .execute("DELETE FROM events WHERE ts<?1", params![cutoff])
            .await?;
        self.conn
            .execute(
                "DELETE FROM bans WHERE unbanned_at IS NOT NULL AND unbanned_at<?1",
                params![cutoff],
            )
            .await?;
        self.conn
            .execute(
                "DELETE FROM bans WHERE expires_at IS NOT NULL AND expires_at<?1",
                params![cutoff],
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: i64, kind: &str, ip: &str) -> Event {
        Event {
            ts,
            kind: kind.into(),
            jail: "sshd".into(),
            ip: ip.into(),
            message: String::new(),
        }
    }

    #[tokio::test]
    async fn roundtrip_and_stats() {
        let db = Db::memory().await.unwrap();
        let b = Ban {
            jail: "sshd".into(),
            ip: "192.0.2.1".parse().unwrap(),
            banned_at: 100,
            expires_at: Some(700),
            failures: 3,
            matches: vec!["m".into()],
        };
        db.add_ban(&b).await.unwrap();
        assert_eq!(db.active_bans(200).await.unwrap(), vec![b.clone()]);
        assert!(db.active_bans(800).await.unwrap().is_empty());
        assert_eq!(db.ban_count("sshd", b.ip).await.unwrap(), 1);
        db.end_ban("sshd", b.ip, 300).await.unwrap();
        assert!(db.active_bans(200).await.unwrap().is_empty());
        for t in [100, 130, 190] {
            db.log_event(&ev(t, "failure", "192.0.2.1")).await.unwrap();
        }
        db.log_event(&ev(190, "ban", "192.0.2.1")).await.unwrap();
        let ts = db.timeseries(200, 120, 60).await.unwrap();
        assert_eq!(ts.iter().map(|p| p.failures).sum::<i64>(), 3);
        assert_eq!(ts.iter().map(|p| p.bans).sum::<i64>(), 1);
        let top = db.top(200, 3600, 5).await.unwrap();
        assert_eq!(top[0].ip, "192.0.2.1");
        assert_eq!(top[0].failures, 3);
        assert_eq!(db.recent_events(2).await.unwrap().len(), 2);
        db.purge(10_000, 100).await.unwrap();
        assert!(db.top(10_000, 99_999, 5).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn history_returns_entries_of_a_range_newest_first() {
        let db = Db::memory().await.unwrap();
        for (t, kind) in [
            (99, "failure"),
            (100, "failure"),
            (110, "start"),
            (120, "ban"),
            (130, "unban"),
            (200, "failure"),
        ] {
            db.log_event(&ev(t, kind, "192.0.2.1")).await.unwrap();
        }
        // from is included, to is not; jail start/stop/reload events are not entries
        let (total, rows) = db.history(100, 200, 10).await.unwrap();
        assert_eq!(total, 3);
        let seen: Vec<_> = rows.iter().map(|e| (e.ts, e.kind.as_str())).collect();
        assert_eq!(seen, [(130, "unban"), (120, "ban"), (100, "failure")]);
        assert!(rows[0].id != rows[1].id && rows[1].id != rows[2].id);
        // the total counts what the limit cuts off
        let (total, rows) = db.history(100, 200, 1).await.unwrap();
        assert_eq!((total, rows.len(), rows[0].ts), (3, 1, 130));
    }

    #[tokio::test]
    async fn timeseries_counts_the_whole_first_bucket() {
        let db = Db::memory().await.unwrap();
        // window starts at 80, its first bucket at 60
        db.log_event(&ev(70, "failure", "192.0.2.1")).await.unwrap();
        let ts = db.timeseries(200, 120, 60).await.unwrap();
        assert_eq!((ts[0].t, ts[0].failures), (60, 1));
    }

    #[tokio::test]
    async fn refuses_a_fail2ban_database() {
        let dir = std::env::temp_dir().join(format!("oxg-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f2b.sqlite3");
        let p = path.to_str().unwrap();
        {
            let raw = Builder::new_local(p).build().await.unwrap();
            let c = raw.connect().unwrap();
            c.execute(
                "CREATE TABLE bans(jail TEXT, ip TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER, data TEXT)",
                (),
            )
            .await
            .unwrap();
        }
        let err = Db::open(p).await.err().expect("must refuse").to_string();
        assert!(err.contains("fail2ban database"), "{err}");
        // and it did not add anything to the foreign file
        let raw = Builder::new_local(p).build().await.unwrap();
        let c = raw.connect().unwrap();
        let mut rows = c
            .query("SELECT COUNT(*) FROM sqlite_master WHERE name='events'", ())
            .await
            .unwrap();
        let n = int(&rows.next().await.unwrap().unwrap(), 0);
        assert_eq!(n, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn permanent_ban_roundtrips() {
        let db = Db::memory().await.unwrap();
        let b = Ban {
            jail: "j".into(),
            ip: "2001:db8::1".parse().unwrap(),
            banned_at: 1,
            expires_at: None,
            failures: 1,
            matches: vec![],
        };
        db.add_ban(&b).await.unwrap();
        assert_eq!(db.active_bans(i64::MAX / 4).await.unwrap(), vec![b]);
    }
}
