//! The `fail2ban-client` control socket.
//!
//! `fail2ban-client` talks pickled lists over a Unix socket, each message ended by
//! `<F2B_END_COMMAND>`; the answer is a pickled `(code, result)` tuple, code 0 for success. This
//! module serves that protocol for the commands that make sense on top of oxguard's own
//! configuration handling. `reload` ignores the configuration stream the client attaches: oxguard
//! re-reads its configuration itself.

use crate::engine::Engine;
use crate::pickle::{dumps, loads, Value};
use oxguard_core::net::parse_ip;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

const END: &[u8] = b"<F2B_END_COMMAND>";
const CLOSE: &[u8] = b"<F2B_CLOSE_COMMAND>";
const MAX_MESSAGE: usize = 4 << 20;

/// Bind the control socket (mode 0600, replacing a stale socket file) and serve it. Returns once
/// bound; the accept loop runs in the background. `quit` is notified by the `stop` command.
pub async fn serve(engine: Engine, path: &Path, quit: Arc<Notify>) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if meta.file_type().is_socket() {
            std::fs::remove_file(path)?;
        }
    }
    let listener = UnixListener::bind(path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    tokio::spawn(async move {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                continue;
            };
            let (engine, quit) = (engine.clone(), quit.clone());
            tokio::spawn(async move {
                let _ = connection(conn, engine, quit).await;
            });
        }
    });
    Ok(())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn connection(
    mut conn: UnixStream,
    engine: Engine,
    quit: Arc<Notify>,
) -> std::io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        while let Some(at) = find(&buf, END) {
            let msg: Vec<u8> = buf.drain(..at + END.len()).take(at).collect();
            if msg == CLOSE {
                return Ok(());
            }
            let reply = match loads(&msg) {
                Ok(Value::List(args)) | Ok(Value::Tuple(args)) => {
                    match command(&engine, &quit, &args).await {
                        Ok(v) => Value::Tuple(vec![Value::Int(0), v]),
                        Err(e) => Value::Tuple(vec![Value::Int(1), Value::Error(e)]),
                    }
                }
                Ok(_) => Value::Tuple(vec![Value::Int(1), Value::Error("Invalid command".into())]),
                Err(e) => Value::Tuple(vec![
                    Value::Int(1),
                    Value::Error(format!("cannot read request: {e}")),
                ]),
            };
            let mut out = dumps(&reply);
            out.extend_from_slice(END);
            conn.write_all(&out).await?;
        }
        if buf.len() > MAX_MESSAGE {
            return Ok(());
        }
        let n = conn.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

type Reply = Result<Value, String>;

fn unknown_jail(name: &str) -> String {
    format!("Sorry but the jail '{name}' does not exist")
}

fn texts(args: &[Value]) -> Vec<String> {
    args.iter().map(Value::to_text).collect()
}

fn kv(k: &str, v: Value) -> Value {
    Value::Tuple(vec![Value::str(k), v])
}

fn strs<I: IntoIterator<Item = String>>(it: I) -> Value {
    Value::List(it.into_iter().map(Value::Str).collect())
}

fn parse_ips(args: &[String]) -> Result<Vec<IpAddr>, String> {
    args.iter()
        .map(|a| parse_ip(a).ok_or_else(|| format!("Invalid IP address/network '{a}'")))
        .collect()
}

fn jail_status(engine: &Engine, name: &str) -> Reply {
    let j = engine.jail(name).map_err(|_| unknown_jail(name))?;
    let v = engine.jail_json(&j, true);
    let n = |k: &str| Value::Int(v[k].as_i64().unwrap_or(0));
    let ips: Vec<String> = engine
        .all_bans("", name, usize::MAX)
        .iter()
        .map(|b| b.ip.to_string())
        .collect();
    let source = if v["backend"] == "systemd" {
        kv(
            "Journal matches",
            strs(j.cfg.options.get("journalmatch").cloned()),
        )
    } else {
        kv("File list", strs(j.cfg.logpaths.iter().cloned()))
    };
    Ok(Value::List(vec![
        kv(
            "Filter",
            Value::List(vec![
                kv("Currently failed", n("currently_failed")),
                kv("Total failed", n("total_failed")),
                source,
            ]),
        ),
        kv(
            "Actions",
            Value::List(vec![
                kv("Currently banned", n("currently_banned")),
                kv("Total banned", n("total_banned")),
                kv("Banned IP list", strs(ips)),
            ]),
        ),
    ]))
}

fn status(engine: &Engine, args: &[String]) -> Reply {
    if let Some(jail) = args.first().filter(|a| *a != "--all") {
        return jail_status(engine, jail);
    }
    let names: Vec<String> = engine
        .jails()
        .iter()
        .filter(|j| j.cfg.enabled || j.running())
        .map(|j| j.cfg.name.clone())
        .collect();
    let mut out = vec![
        kv("Number of jail", Value::Int(names.len() as i64)),
        kv("Jail list", Value::str(names.join(", "))),
    ];
    if args.first().is_some_and(|a| a == "--all") {
        let mut d = Vec::new();
        for n in &names {
            d.push((Value::str(n.clone()), jail_status(engine, n)?));
        }
        out.push(Value::Dict(d));
    }
    Ok(Value::List(out))
}

/// `1.2.3.4 \t2015-01-01 00:00:00 + 600 = 2015-01-01 00:10:00`, the way fail2ban prints ban times.
fn with_time(ip: IpAddr, banned_at: i64, expires_at: Option<i64>) -> String {
    let fmt = |t: i64| {
        let days = t.div_euclid(86_400);
        let secs = t.rem_euclid(86_400);
        // civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        )
    };
    match expires_at {
        Some(e) => format!("{ip} \t{} + {} = {}", fmt(banned_at), e - banned_at, fmt(e)),
        None => format!("{ip} \t{} + -1 = permanent", fmt(banned_at)),
    }
}

async fn ban(engine: &Engine, jail: &str, ips: &[String]) -> Reply {
    engine.jail(jail).map_err(|_| unknown_jail(jail))?;
    let mut done = 0;
    for ip in parse_ips(ips)? {
        if engine.ban_ip(jail, ip).await.is_ok() {
            done += 1;
        }
    }
    Ok(Value::Int(done))
}

async fn unban(engine: &Engine, jail: &str, ips: &[String], report_absent: bool) -> Reply {
    engine.jail(jail).map_err(|_| unknown_jail(jail))?;
    let mut done = 0;
    for ip in parse_ips(ips)? {
        match engine.unban_ip(jail, ip).await {
            Ok(()) => done += 1,
            Err(e) if report_absent => return Err(e.to_string()),
            Err(_) => {}
        }
    }
    Ok(Value::Int(done))
}

async fn get(engine: &Engine, args: &[String]) -> Reply {
    let Some(first) = args.first() else {
        return Err("Invalid command (no get action)".into());
    };
    let g = engine.global();
    match first.as_str() {
        "loglevel" => return Ok(Value::str(g.loglevel)),
        "logtarget" => return Ok(Value::str("STDERR")),
        "syslogsocket" => return Ok(Value::str("auto")),
        "dbfile" => return Ok(Value::str(g.dbfile)),
        "dbpurgeage" => return Ok(Value::Int(g.dbpurgeage)),
        "dbmaxmatches" => return Ok(Value::Int(20)),
        _ => {}
    }
    let (name, prop) = (first, args.get(1).ok_or("Invalid command (no get action)")?);
    let j = engine.jail(name).map_err(|_| unknown_jail(name))?;
    let c = &j.cfg;
    Ok(match prop.as_str() {
        "banip" => {
            let timed = args.get(2).is_some_and(|a| a == "--with-time");
            strs(engine.all_bans("", name, usize::MAX).into_iter().map(|b| {
                if timed {
                    with_time(b.ip, b.banned_at, b.expires_at)
                } else {
                    b.ip.to_string()
                }
            }))
        }
        "logpath" => strs(c.logpaths.iter().cloned()),
        "maxretry" => Value::Int(i64::from(c.maxretry)),
        "findtime" => Value::Int(c.findtime),
        "bantime" => Value::Int(c.bantime),
        "ignoreip" => strs(c.ignoreip.iter().cloned()),
        "backend" => Value::str(match c.backend {
            oxguard_core::jail::Backend::Polling => "polling",
            oxguard_core::jail::Backend::Systemd => "systemd",
        }),
        "journalmatch" => strs(c.options.get("journalmatch").cloned()),
        "actions" => strs(
            c.actions
                .iter()
                .map(|a| a.split('[').next().unwrap_or(a).trim().to_string()),
        ),
        "ignoreself" => Value::Bool(c.ignoreself),
        other => return Err(format!("Invalid command (get {other} is not available)")),
    })
}

fn banned(engine: &Engine, ips: &[String]) -> Reply {
    let all = engine.all_bans("", "", usize::MAX);
    if ips.is_empty() {
        let mut per: Vec<(Value, Vec<String>)> = Vec::new();
        for b in &all {
            match per.iter_mut().find(|(n, _)| n.as_str() == Some(&b.jail)) {
                Some((_, v)) => v.push(b.ip.to_string()),
                None => per.push((Value::str(b.jail.clone()), vec![b.ip.to_string()])),
            }
        }
        return Ok(Value::List(
            per.into_iter()
                .map(|(n, v)| Value::Dict(vec![(n, strs(v))]))
                .collect(),
        ));
    }
    let ips = parse_ips(ips)?;
    Ok(Value::List(
        ips.iter()
            .map(|ip| strs(all.iter().filter(|b| b.ip == *ip).map(|b| b.jail.clone())))
            .collect(),
    ))
}

async fn reload(engine: &Engine, args: &[Value]) -> Reply {
    let jail = args
        .get(1)
        .map(Value::to_text)
        .unwrap_or_else(|| "--all".into());
    let opts: Vec<String> = args
        .get(2)
        .and_then(Value::as_seq)
        .map(texts)
        .unwrap_or_default();
    if jail != "--all" {
        engine.jail(&jail).map_err(|_| unknown_jail(&jail))?;
    }
    let errors = engine.reload().await.map_err(|e| e.to_string())?;
    let targets: Vec<String> = engine
        .jails()
        .iter()
        .filter(|j| jail == "--all" || j.cfg.name == jail)
        .map(|j| j.cfg.name.clone())
        .collect();
    for n in &targets {
        if opts.iter().any(|o| o == "--restart") && engine.jail(n).is_ok_and(|j| j.running()) {
            let _ = engine.stop_jail(n).await;
            let _ = engine.start_jail(n).await;
        }
        if opts.iter().any(|o| o == "--unban") {
            let _ = engine.flush_bans(n).await;
        }
    }
    if errors.is_empty() {
        Ok(Value::str("OK"))
    } else {
        Err(errors.join("; "))
    }
}

async fn command(engine: &Engine, quit: &Notify, args: &[Value]) -> Reply {
    let Some(name) = args.first().and_then(Value::as_str) else {
        return Err("Invalid command".into());
    };
    let rest = texts(&args[1..]);
    match name {
        "ping" => Ok(Value::str("pong")),
        "version" => Ok(Value::str(env!("CARGO_PKG_VERSION"))),
        "server-status" => Ok(Value::str("Server ready")),
        "echo" => Ok(Value::List(args[1..].to_vec())),
        "flushlogs" => Ok(Value::str("rolled over")),
        "sleep" => {
            let secs: f64 = rest.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
            tokio::time::sleep(std::time::Duration::from_secs_f64(secs.clamp(0.0, 60.0))).await;
            Ok(Value::None)
        }
        "status" => status(engine, &rest),
        "stats" | "statistic" | "statistics" => {
            let mut d = Vec::new();
            for j in engine
                .jails()
                .iter()
                .filter(|j| j.cfg.enabled || j.running())
            {
                let v = engine.jail_json(j, false);
                let n = |k: &str| Value::Int(v[k].as_i64().unwrap_or(0));
                d.push((
                    Value::str(j.cfg.name.clone()),
                    Value::List(vec![
                        v["backend"].as_str().map_or(Value::None, Value::str),
                        Value::List(vec![n("currently_failed"), n("total_failed")]),
                        Value::List(vec![n("currently_banned"), n("total_banned")]),
                    ]),
                ));
            }
            Ok(Value::Dict(d))
        }
        "get" => get(engine, &rest).await,
        "add" => {
            let jail = rest.first().ok_or("Invalid command (no jail name)")?;
            engine
                .jail(jail)
                .map(|_| Value::str(jail.clone()))
                .map_err(|_| format!("jail '{jail}' is not defined in the configuration; add it there and reload"))
        }
        "start" => {
            let jail = rest.first().ok_or("Invalid command (no jail name)")?;
            engine.start_jail(jail).await.map_err(|e| e.to_string())?;
            Ok(Value::None)
        }
        "stop" => {
            match rest.first().map(String::as_str) {
                None => quit.notify_one(),
                Some("--all") => {
                    for j in engine.jails().iter().filter(|j| j.running()) {
                        let _ = engine.stop_jail(&j.cfg.name).await;
                    }
                }
                Some(jail) => {
                    engine.jail(jail).map_err(|_| unknown_jail(jail))?;
                    engine.stop_jail(jail).await.map_err(|e| e.to_string())?;
                }
            }
            Ok(Value::None)
        }
        "reload" => reload(engine, args).await,
        // the client sends its own parsed configuration with these; oxguard reads its own
        "server-stream" => Ok(Value::None),
        "unban" => {
            if rest.is_empty() {
                return Err("Invalid command (nothing to unban)".into());
            }
            let mut done = 0;
            if rest == ["--all"] {
                for j in engine.jails() {
                    done += engine.flush_bans(&j.cfg.name).await.unwrap_or(0);
                }
            } else {
                for ip in parse_ips(&rest)? {
                    for b in engine
                        .all_bans("", "", usize::MAX)
                        .iter()
                        .filter(|b| b.ip == ip)
                    {
                        if engine.unban_ip(&b.jail, ip).await.is_ok() {
                            done += 1;
                        }
                    }
                }
            }
            Ok(Value::Int(done as i64))
        }
        "banned" => banned(engine, &rest),
        "set" => {
            let jail = rest.first().ok_or("Invalid command (no jail name)")?;
            match rest.get(1).map(String::as_str) {
                Some("banip") => ban(engine, jail, &rest[2..]).await,
                Some("unbanip") => {
                    let absent = rest.get(2).is_some_and(|a| a == "--report-absent");
                    unban(engine, jail, &rest[if absent { 3 } else { 2 }..], absent).await
                }
                _ => Err(format!(
                    "'set {}' is not supported: oxguard reads its settings from the configuration files, edit them and reload",
                    rest.join(" ")
                )),
            }
        }
        other => Err(format!("Invalid command '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxguard_core::action::Runner;

    struct Quiet;
    impl Runner for Quiet {
        fn run(&self, _cmd: &str) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    async fn ask(conn: &mut UnixStream, msg: &[&str]) -> Value {
        let req = Value::List(msg.iter().map(|s| Value::str(*s)).collect());
        let mut out = dumps(&req);
        out.extend_from_slice(END);
        conn.write_all(&out).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while find(&buf, END).is_none() {
            let n = conn.read(&mut chunk).await.unwrap();
            assert!(n > 0, "server closed");
            buf.extend_from_slice(&chunk[..n]);
        }
        let at = find(&buf, END).unwrap();
        // error replies hold a Python exception, which the decoder refuses on purpose
        loads(&buf[..at]).unwrap_or_else(|_| Value::Bytes(buf[..at].to_vec()))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn speaks_the_client_protocol() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("oxguard-sock-{}-{t}", std::process::id()));
        std::fs::create_dir_all(dir.join("filter.d")).unwrap();
        std::fs::create_dir_all(dir.join("action.d")).unwrap();
        std::fs::write(dir.join("fail2ban.conf"), "[Definition]\n").unwrap();
        std::fs::write(dir.join("log"), "").unwrap();
        std::fs::write(
            dir.join("filter.d/t.conf"),
            "[Definition]\nfailregex = ^bad <HOST>$\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("action.d/rec.conf"),
            "[Definition]\nactionban = ban <ip>\nactionunban = unban <ip>\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("jail.conf"),
            format!(
                "[t]\nenabled = true\nfilter = t\nlogpath = {}/log\naction = rec\n",
                dir.display()
            ),
        )
        .unwrap();
        let db = dir.join("db");
        let engine = Engine::new(
            dir.to_str().unwrap(),
            Some(db.to_str().unwrap()),
            Arc::new(Quiet),
        )
        .await
        .unwrap();
        engine.start_enabled().await;
        let quit = Arc::new(Notify::new());
        let sock = dir.join("f2b.sock");
        serve(engine.clone(), &sock, quit.clone()).await.unwrap();
        let mut c = UnixStream::connect(&sock).await.unwrap();

        let ok = |v: Value| match v {
            Value::Tuple(t) if t[0] == Value::Int(0) => t[1].clone(),
            other => panic!("not ok: {other:?}"),
        };
        assert_eq!(ok(ask(&mut c, &["ping"]).await), Value::str("pong"));
        assert_eq!(
            ok(ask(&mut c, &["set", "t", "banip", "192.0.2.3"]).await),
            Value::Int(1)
        );
        assert_eq!(
            ok(ask(&mut c, &["get", "t", "banip"]).await),
            Value::List(vec![Value::str("192.0.2.3")])
        );
        let st = ok(ask(&mut c, &["status", "t"]).await);
        assert!(format!("{st:?}").contains("Banned IP list"));
        assert_eq!(
            ok(ask(&mut c, &["unban", "192.0.2.3"]).await),
            Value::Int(1)
        );
        match ask(&mut c, &["status", "nope"]).await {
            Value::Bytes(raw) => {
                let text = String::from_utf8_lossy(&raw);
                assert!(text.contains("builtins\nException"), "{text}");
                assert!(text.contains("does not exist"), "{text}");
            }
            other => panic!("{other:?}"),
        }
        // the stop command wakes whoever waits on `quit`
        ask(&mut c, &["stop"]).await;
        tokio::time::timeout(std::time::Duration::from_secs(2), quit.notified())
            .await
            .expect("quit notified");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
