//! oxguard: fail2ban rewritten in Rust, with a management dashboard.
#![forbid(unsafe_code)]

mod clock;
mod engine;
mod geoip;
mod journal;
mod mcp;
mod pickle;
mod socket;
mod tail;
mod web;
mod whois;

use clap::{Parser, Subcommand};
use oxguard_core::action::ShellRunner;
use oxguard_core::filter::{Filter, FilterDef, Outcome, UseDns};
use oxguard_core::ini::{ConfigDir, Options};
use std::future::IntoFuture;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal::unix::{signal, SignalKind};

#[derive(Parser)]
#[command(
    name = "oxguard",
    version,
    about = "Block the brute force. See it happen."
)]
struct Cli {
    /// Configuration directory (default: /etc/oxguard, else /etc/fail2ban).
    #[arg(short, long, global = true)]
    config: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon and the dashboard.
    Run {
        /// Dashboard listen address.
        #[arg(long, default_value = "127.0.0.1:8710")]
        listen: String,
        /// Database file (default: dbfile from fail2ban.conf).
        #[arg(long)]
        db: Option<String>,
        /// File holding the API token; created with mode 0600 when missing.
        #[arg(long, default_value = "/var/lib/oxguard/token")]
        token_file: PathBuf,
        /// Log the ban/unban commands instead of running them.
        #[arg(long)]
        dry_run: bool,
        /// Control socket for `fail2ban-client -s <path>` (same default path as fail2ban).
        #[arg(long, default_value = "/var/run/fail2ban/fail2ban.sock")]
        socket: PathBuf,
        /// Do not open the control socket.
        #[arg(long)]
        no_socket: bool,
        /// Let MCP clients ban and unban addresses (the MCP tools are read-only without it).
        #[arg(long)]
        mcp_write: bool,
    },
    /// Load every jail, filter and action and report problems.
    Check,
    /// Import ban history from a copy of fail2ban's database, before the first `run`.
    ImportBans {
        /// Copy of fail2ban's `fail2ban.sqlite3` (never the live file).
        from: PathBuf,
        /// oxguard database to import into (default: dbfile from fail2ban.conf).
        #[arg(long)]
        db: Option<String>,
    },
    /// Run a filter over a log file, like fail2ban-regex.
    Regex {
        /// Filter name, e.g. `sshd` or `sshd[mode=aggressive]`.
        filter: String,
        /// Log file to read.
        logfile: PathBuf,
    },
}

fn config_dir(arg: &Option<String>) -> String {
    arg.clone().unwrap_or_else(|| {
        if std::path::Path::new("/etc/oxguard").is_dir() {
            "/etc/oxguard".into()
        } else {
            "/etc/fail2ban".into()
        }
    })
}

/// Read or create the API token (32 random bytes, hex).
fn load_token(path: &PathBuf) -> std::io::Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let mut raw = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(token.as_bytes())?;
    Ok(token)
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let dir = config_dir(&cli.config);
    let code = match cli.cmd {
        Cmd::Check => check(&dir),
        Cmd::ImportBans { from, db } => import_bans(&dir, &from, db).await,
        Cmd::Regex { filter, logfile } => regex(&dir, &filter, &logfile),
        Cmd::Run {
            listen,
            db,
            token_file,
            dry_run,
            socket,
            no_socket,
            mcp_write,
        } => {
            let socket = (!no_socket).then_some(socket);
            run(&dir, &listen, db, &token_file, dry_run, socket, mcp_write).await
        }
    };
    std::process::exit(code);
}

async fn import_bans(dir: &str, from: &PathBuf, db: Option<String>) -> i32 {
    let target = match db {
        Some(d) => d,
        None => match oxguard_core::jail::load_global(&ConfigDir::new(dir)) {
            Ok(g) => g.dbfile,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        },
    };
    if std::fs::canonicalize(from).ok() == std::fs::canonicalize(&target).ok() {
        eprintln!("refusing to import {} into itself", from.display());
        return 1;
    }
    let db = match oxguard_core::db::Db::open(&target).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{target}: {e}");
            return 1;
        }
    };
    match db
        .import_fail2ban(&from.to_string_lossy(), engine::now())
        .await
    {
        Ok((active, old)) => {
            println!("imported {active} active bans and {old} past bans into {target}");
            0
        }
        Err(e) => {
            eprintln!("import failed: {e}");
            1
        }
    }
}

fn check(dir: &str) -> i32 {
    let cfg = ConfigDir::new(dir);
    let jails = match oxguard_core::jail::load_jails(&cfg) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut bad = 0;
    for jc in jails.into_iter().filter(|j| j.enabled) {
        let name = jc.name.clone();
        match engine::build_jail(&cfg, jc) {
            Ok(_) => println!("ok    {name}"),
            Err(e) => {
                bad += 1;
                println!("FAIL  {name}: {e}");
            }
        }
    }
    i32::from(bad > 0)
}

fn regex(dir: &str, filter: &str, logfile: &PathBuf) -> i32 {
    let cfg = ConfigDir::new(dir);
    let mut f = match FilterDef::load(&cfg, filter, &Options::new())
        .and_then(|d| Filter::compile(d, UseDns::Raw))
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let text = match std::fs::read(logfile) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            eprintln!("{}: {e}", logfile.display());
            return 1;
        }
    };
    let now = engine::now();
    let (mut lines, mut matched, mut ignored) = (0, 0, 0);
    let mut hosts = std::collections::BTreeMap::<String, u32>::new();
    for l in text.lines() {
        lines += 1;
        match f.process_line(l, now) {
            Outcome::Failure(x) => {
                matched += 1;
                *hosts.entry(x.id).or_default() += 1;
            }
            Outcome::Ignored => ignored += 1,
            Outcome::NoMatch => {}
        }
    }
    println!(
        "Lines: {lines} lines, {ignored} ignored, {matched} matched, {} missed",
        lines - matched - ignored
    );
    let mut top: Vec<_> = hosts.into_iter().collect();
    top.sort_by_key(|t| std::cmp::Reverse(t.1));
    for (h, n) in top.into_iter().take(20) {
        println!("  {h}\t{n}");
    }
    0
}

async fn run(
    dir: &str,
    listen: &str,
    db: Option<String>,
    token_file: &PathBuf,
    dry_run: bool,
    socket: Option<PathBuf>,
    mcp_write: bool,
) -> i32 {
    let token = match std::env::var("OXGUARD_TOKEN")
        .ok()
        .filter(|t| t.len() >= 16)
    {
        Some(t) => t,
        None => match load_token(token_file) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "cannot read or create token file {}: {e}",
                    token_file.display()
                );
                return 1;
            }
        },
    };
    let runner: Arc<dyn oxguard_core::action::Runner> = if dry_run {
        Arc::new(engine::DryRunner)
    } else {
        Arc::new(ShellRunner)
    };
    let engine = match engine::Engine::new(dir, db.as_deref(), runner).await {
        Ok(e) => e,
        Err(e) => {
            eprintln!("startup failed: {e}");
            return 1;
        }
    };
    engine.start_enabled().await;
    let quit = Arc::new(tokio::sync::Notify::new());
    if let Some(path) = &socket {
        match socket::serve(engine.clone(), path, quit.clone()).await {
            Ok(()) => eprintln!("control socket {} (fail2ban-client -s)", path.display()),
            Err(e) => eprintln!("control socket {} not available: {e}", path.display()),
        }
    }
    let app = web::App {
        engine: engine.clone(),
        token: Arc::new(token),
        mcp_write,
    };
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on {listen}: {e}");
            return 1;
        }
    };
    eprintln!(
        "oxguard {} listening on http://{listen} (API token in {})",
        env!("CARGO_PKG_VERSION"),
        token_file.display()
    );
    // `systemctl stop` and `restart` send SIGTERM: without handling it, `actionstop` never runs
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot handle SIGTERM: {e}");
            engine.shutdown().await;
            return 1;
        }
    };
    let stop = Arc::new(tokio::sync::Notify::new());
    let stopped = stop.clone();
    let server = axum::serve(listener, web::router(app))
        .with_graceful_shutdown(async move { stopped.notified().await })
        .into_future();
    tokio::pin!(server);
    let finished = tokio::select! {
        r = &mut server => Some(r),
        _ = tokio::signal::ctrl_c() => None,
        _ = term.recv() => None,
        _ = quit.notified() => None,
    };
    let result = match finished {
        Some(r) => r,
        None => {
            stop.notify_one();
            // a dashboard's live feed never ends by itself: give requests a moment, then go on
            tokio::time::timeout(std::time::Duration::from_secs(2), server)
                .await
                .unwrap_or(Ok(()))
        }
    };
    if let Err(e) = result {
        eprintln!("server error: {e}");
    }
    engine.shutdown().await;
    if let Some(path) = &socket {
        let _ = std::fs::remove_file(path);
    }
    0
}
