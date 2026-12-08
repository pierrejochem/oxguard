//! Runtime: jails, log readers, ban actions, events and metrics.

use crate::tail;
use oxguard_core::action::{Action, Runner};
use oxguard_core::db::{Db, Event};
use oxguard_core::filter::{Filter, FilterDef, Outcome};
use oxguard_core::ini::{ConfigDir, Options};
use oxguard_core::jail::{load_global, load_jails, Backend, GlobalConfig, JailConfig};
use oxguard_core::tracker::{Ban, Tracker};
use oxguard_core::{Error, Result};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use tokio::sync::{broadcast, mpsc, watch};

/// Current epoch seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct JailState {
    filter: Filter,
    tracker: Tracker,
}

/// One configured jail and its live state.
pub struct JailRt {
    /// Effective configuration.
    pub cfg: JailConfig,
    state: Mutex<JailState>,
    actions: Vec<Action>,
    built: bool,
    running: AtomicBool,
    stop: Mutex<Option<watch::Sender<bool>>>,
    lines: AtomicU64,
    ignore_cache: Mutex<std::collections::HashMap<IpAddr, (i64, bool)>>,
}

/// Process-wide counters for `/metrics`.
#[derive(Default)]
pub struct Metrics {
    /// Log lines read.
    pub lines: AtomicU64,
    /// Failures counted.
    pub failures: AtomicU64,
    /// Bans issued.
    pub bans: AtomicU64,
    /// Bans lifted.
    pub unbans: AtomicU64,
    /// Failed action executions.
    pub action_errors: AtomicU64,
}

/// Shared engine handle.
#[derive(Clone)]
pub struct Engine(Arc<Inner>);

struct Inner {
    cfg: ConfigDir,
    global: RwLock<GlobalConfig>,
    db: tokio::sync::Mutex<Db>,
    jails: RwLock<BTreeMap<String, Arc<JailRt>>>,
    events: broadcast::Sender<Event>,
    runner: Arc<dyn Runner>,
    started: i64,
    /// Counters.
    metrics: Metrics,
}

/// A runner that only logs what it would execute.
pub struct DryRunner;
impl Runner for DryRunner {
    fn run(&self, cmd: &str) -> std::result::Result<(), String> {
        eprintln!("[dry-run] {}", cmd.replace('\n', " ; "));
        Ok(())
    }
}

pub fn build_jail(cfg: &ConfigDir, jc: JailConfig) -> Result<JailRt> {
    let mut params = Options::new();
    params.insert(
        "usedns".into(),
        jc.options.get("usedns").cloned().unwrap_or_default(),
    );
    let def = FilterDef::load(cfg, &jc.filter, &params)?;
    let filter = Filter::compile(def, jc.usedns)?;
    let mut tracker = Tracker::new(
        &jc.name,
        jc.maxretry,
        jc.findtime,
        jc.bantime,
        jc.ignore_nets(),
    );
    if jc.bantime_increment {
        tracker = tracker.with_increment(jc.bantime_factor, jc.bantime_maxtime);
    }
    let mut tags = Options::new();
    for k in [
        "port", "protocol", "chain", "bantime", "findtime", "maxretry",
    ] {
        if let Some(v) = jc.options.get(k) {
            tags.insert(k.into(), v.clone());
        }
    }
    tags.insert("name".into(), jc.name.clone());
    let mut actions = Vec::new();
    for spec in &jc.actions {
        if spec.trim().is_empty() {
            continue;
        }
        actions.push(Action::load(cfg, spec, &tags)?);
    }
    Ok(JailRt {
        cfg: jc,
        built: true,
        state: Mutex::new(JailState { filter, tracker }),
        actions,
        running: AtomicBool::new(false),
        stop: Mutex::new(None),
        lines: AtomicU64::new(0),
        ignore_cache: Mutex::default(),
    })
}

/// A jail whose filter and actions are compiled on first start (keeps startup fast).
fn stub_jail(jc: JailConfig) -> JailRt {
    let filter = Filter::from_parts(None, vec!["^$".into()], vec![], None).expect("static regex");
    let tracker = Tracker::new(
        &jc.name,
        jc.maxretry,
        jc.findtime,
        jc.bantime,
        jc.ignore_nets(),
    );
    JailRt {
        cfg: jc,
        built: false,
        state: Mutex::new(JailState { filter, tracker }),
        actions: vec![],
        running: AtomicBool::new(false),
        stop: Mutex::new(None),
        lines: AtomicU64::new(0),
        ignore_cache: Mutex::default(),
    }
}

impl Engine {
    /// Load configuration and open the database. Jails are built but not started.
    pub async fn new(
        config_dir: &str,
        db_path: Option<&str>,
        runner: Arc<dyn Runner>,
    ) -> Result<Engine> {
        let cfg = ConfigDir::new(config_dir);
        let global = load_global(&cfg)?;
        let path = db_path
            .map(str::to_string)
            .unwrap_or_else(|| global.dbfile.clone());
        let db = Db::open(&path).await?;
        let (events, _) = broadcast::channel(512);
        let e = Engine(Arc::new(Inner {
            cfg,
            global: RwLock::new(global),
            db: tokio::sync::Mutex::new(db),
            jails: RwLock::new(BTreeMap::new()),
            events,
            runner,
            started: now(),
            metrics: Metrics::default(),
        }));
        e.load_jails_from_config(&mut Vec::new());
        Ok(e)
    }

    /// Config directory in use.
    pub fn config_dir(&self) -> &ConfigDir {
        &self.0.cfg
    }
    /// Counters.
    pub fn metrics(&self) -> &Metrics {
        &self.0.metrics
    }
    /// Seconds since start.
    pub fn uptime(&self) -> i64 {
        now() - self.0.started
    }
    /// Subscribe to the live event stream.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.events.subscribe()
    }
    /// Global settings snapshot.
    pub fn global(&self) -> GlobalConfig {
        self.0
            .global
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    /// Database access.
    pub async fn db(&self) -> tokio::sync::MutexGuard<'_, Db> {
        self.0.db.lock().await
    }

    fn load_jails_from_config(&self, errors: &mut Vec<String>) {
        let mut map = BTreeMap::new();
        match load_jails(&self.0.cfg) {
            Ok(list) => {
                for jc in list {
                    let name = jc.name.clone();
                    if !jc.enabled {
                        map.insert(name, Arc::new(stub_jail(jc)));
                        continue;
                    }
                    match build_jail(&self.0.cfg, jc) {
                        Ok(j) => {
                            map.insert(name, Arc::new(j));
                        }
                        Err(e) => errors.push(format!("jail {name}: {e}")),
                    }
                }
            }
            Err(e) => errors.push(e.to_string()),
        }
        *self.0.jails.write().unwrap_or_else(|e| e.into_inner()) = map;
    }

    /// All jails, name order.
    pub fn jails(&self) -> Vec<Arc<JailRt>> {
        self.0
            .jails
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// One jail.
    pub fn jail(&self, name: &str) -> Result<Arc<JailRt>> {
        self.0
            .jails
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
            .ok_or_else(|| Error::NotFound {
                kind: "jail",
                name: name.into(),
            })
    }

    async fn emit(&self, kind: &str, jail: &str, ip: &str, message: String) {
        let ev = Event {
            ts: now(),
            kind: kind.into(),
            jail: jail.into(),
            ip: ip.into(),
            message,
        };
        if let Err(e) = self.0.db.lock().await.log_event(&ev).await {
            eprintln!("db: {e}");
        }
        let _ = self.0.events.send(ev);
    }

    async fn run_actions(&self, jail: &Arc<JailRt>, what: &'static str, ban: Option<Ban>) {
        self.run_actions_for(jail, what, ban, false).await;
    }

    /// Run one step on every action of `jail`. With `restored`, actions marked `norestored` are
    /// skipped (the ban comes from the database, not from a fresh failure).
    async fn run_actions_for(
        &self,
        jail: &Arc<JailRt>,
        what: &'static str,
        ban: Option<Ban>,
        restored: bool,
    ) {
        for a in &jail.actions {
            if restored && a.norestored() {
                continue;
            }
            let (a, runner, ban) = (a.clone(), self.0.runner.clone(), ban.clone());
            let res = tokio::task::spawn_blocking(move || match (what, &ban) {
                ("start", _) => a.start(&*runner),
                ("stop", _) => a.stop(&*runner),
                ("ban", Some(b)) => a.ban(&*runner, b),
                ("unban", Some(b)) => a.unban(&*runner, b),
                _ => Ok(()),
            })
            .await;
            if let Ok(Err(e)) = res {
                self.0.metrics.action_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("action error in {}: {e}", jail.cfg.name);
            }
        }
    }

    /// Start every jail with `enabled = true`.
    pub async fn start_enabled(&self) {
        for j in self.jails() {
            if j.cfg.enabled {
                if let Err(e) = self.start_jail(&j.cfg.name).await {
                    eprintln!("cannot start jail {}: {e}", j.cfg.name);
                }
            }
        }
        let e = self.clone();
        tokio::spawn(async move { e.maintenance().await });
    }

    async fn maintenance(&self) {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let age = self.global().dbpurgeage;
            let _ = self.0.db.lock().await.purge(now(), age).await;
        }
    }

    /// Start a jail: run `actionstart`, restore persisted bans, begin reading logs.
    pub async fn start_jail(&self, name: &str) -> Result<()> {
        let mut j = self.jail(name)?;
        if !j.built {
            let full = Arc::new(build_jail(&self.0.cfg, j.cfg.clone())?);
            self.0
                .jails
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(name.to_string(), full.clone());
            j = full;
        }
        if j.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let restored = self.0.db.lock().await.active_bans(now()).await?;
        self.run_actions(&j, "start", None).await;
        for b in restored.into_iter().filter(|b| b.jail == name) {
            lock(&j.state).tracker.restore(b.clone());
            self.run_actions_for(&j, "ban", Some(b), true).await;
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        *lock(&j.stop) = Some(stop_tx);
        let (tx, rx) = mpsc::channel::<String>(4096);
        match j.cfg.backend {
            Backend::Systemd => {
                tokio::spawn(tail::follow_journal(
                    j.cfg.options.get("journalmatch").cloned(),
                    tx.clone(),
                    stop_rx.clone(),
                ));
            }
            Backend::Polling => {
                for pat in &j.cfg.logpaths {
                    for p in tail::expand_glob(pat) {
                        tokio::spawn(tail::follow_file(p, tx.clone(), stop_rx.clone()));
                    }
                }
            }
        }
        drop(tx);
        let eng = self.clone();
        let jr = j.clone();
        tokio::spawn(async move { eng.jail_loop(jr, rx, stop_rx).await });
        self.emit("start", name, "", format!("jail {name} started"))
            .await;
        Ok(())
    }

    /// Stop a jail and run `actionstop` (which removes its firewall rules).
    pub async fn stop_jail(&self, name: &str) -> Result<()> {
        let j = self.jail(name)?;
        if !j.running.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(tx) = lock(&j.stop).take() {
            let _ = tx.send(true);
        }
        self.run_actions(&j, "stop", None).await;
        self.emit("stop", name, "", format!("jail {name} stopped"))
            .await;
        Ok(())
    }

    async fn jail_loop(
        &self,
        j: Arc<JailRt>,
        mut rx: mpsc::Receiver<String>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        // the first tick resolves DNS names in `ignoreip` right away, then every 10 minutes
        let mut dns_tick = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            tokio::select! {
                _ = dns_tick.tick() => self.refresh_ignore(&j).await,
                line = rx.recv() => match line {
                    Some(l) => self.handle_line(&j, &l).await,
                    None => {
                        // no readers (e.g. no matching log files): keep expiring bans
                        if *stop.borrow() { return; }
                        tokio::select! {
                            _ = tick.tick() => self.expire(&j).await,
                            _ = stop.changed() => return,
                        }
                    }
                },
                _ = tick.tick() => self.expire(&j).await,
                _ = stop.changed() => return,
            }
        }
    }

    /// Re-resolve `ignoreip` (DNS names, `file:` entries, own addresses) off the async threads.
    async fn refresh_ignore(&self, j: &Arc<JailRt>) {
        let cfg = j.cfg.clone();
        if let Ok(nets) = tokio::task::spawn_blocking(move || cfg.ignore_nets_dns()).await {
            lock(&j.state).tracker.set_ignore(nets);
        }
    }

    async fn handle_line(&self, j: &Arc<JailRt>, line: &str) {
        j.lines.fetch_add(1, Ordering::Relaxed);
        self.0.metrics.lines.fetch_add(1, Ordering::Relaxed);
        let t = now();
        let outcome = lock(&j.state).filter.process_line(line, t);
        let mut failure = None;
        let mut ban = None;
        if let Outcome::Failure(f) = outcome {
            if let Some(ip) = f.ip.filter(|_| !f.nofail) {
                let ignored = lock(&j.state).tracker.is_ignored(ip)
                    || self.ignored_by_command(j, ip, t).await;
                if !ignored {
                    ban = lock(&j.state).tracker.add_failure(&f, t);
                    failure = Some(f);
                }
            }
        }
        if let Some(f) = failure {
            self.0.metrics.failures.fetch_add(1, Ordering::Relaxed);
            let ip = f.ip.map(|i| i.to_string()).unwrap_or_default();
            self.emit(
                "failure",
                &j.cfg.name,
                &ip,
                f.line.trim().chars().take(300).collect(),
            )
            .await;
        }
        if let Some(b) = ban {
            self.apply_ban(j, b).await;
        }
    }

    /// Run the jail's `ignorecommand` (`<ip>` is substituted); exit status 0 means ignore. Cached for 60 s.
    async fn ignored_by_command(&self, j: &Arc<JailRt>, ip: IpAddr, t: i64) -> bool {
        let Some(cmd) = j
            .cfg
            .options
            .get("ignorecommand")
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
        else {
            return false;
        };
        if let Some((at, v)) = lock(&j.ignore_cache).get(&ip).copied() {
            if t - at < 60 {
                return v;
            }
        }
        let mut tags = Options::new();
        tags.insert("ip".into(), ip.to_string());
        let Ok(rendered) = oxguard_core::ini::substitute_tags(&cmd, &tags) else {
            return false;
        };
        let runner = self.0.runner.clone();
        let res = tokio::task::spawn_blocking(move || runner.run(&rendered)).await;
        let ignored = matches!(res, Ok(Ok(())));
        let mut cache = lock(&j.ignore_cache);
        if cache.len() > 10_000 {
            cache.clear();
        }
        cache.insert(ip, (t, ignored));
        ignored
    }

    async fn apply_ban(&self, j: &Arc<JailRt>, b: Ban) {
        self.0.metrics.bans.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = self.0.db.lock().await.add_ban(&b).await {
            eprintln!("db: {e}");
        }
        self.run_actions(j, "ban", Some(b.clone())).await;
        self.emit(
            "ban",
            &j.cfg.name,
            &b.ip.to_string(),
            format!("banned after {} failures", b.failures),
        )
        .await;
    }

    async fn lift(&self, j: &Arc<JailRt>, b: Ban, why: &str) {
        self.0.metrics.unbans.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .0
            .db
            .lock()
            .await
            .end_ban(&j.cfg.name, b.ip, now())
            .await;
        self.run_actions(j, "unban", Some(b.clone())).await;
        self.emit("unban", &j.cfg.name, &b.ip.to_string(), why.into())
            .await;
    }

    async fn expire(&self, j: &Arc<JailRt>) {
        let due = lock(&j.state).tracker.expire(now());
        for b in due {
            self.lift(j, b, "ban expired").await;
        }
    }

    /// Ban `ip` in `jail` by hand.
    pub async fn ban_ip(&self, jail: &str, ip: IpAddr) -> Result<()> {
        let j = self.jail(jail)?;
        let b = lock(&j.state).tracker.manual_ban(ip, now());
        match b {
            Some(b) => {
                self.apply_ban(&j, b).await;
                Ok(())
            }
            None => Err(Error::Invalid {
                what: "ban",
                detail: format!("{ip} is already banned in {jail}"),
            }),
        }
    }

    /// Lift every ban in `jail` at once: `actionflush` where an action has one, `actionunban`
    /// per address otherwise. Returns how many bans were lifted.
    pub async fn flush_bans(&self, jail: &str) -> Result<usize> {
        let j = self.jail(jail)?;
        let bans = lock(&j.state).tracker.bans();
        for b in &bans {
            lock(&j.state).tracker.unban(b.ip);
        }
        if j.running.load(Ordering::SeqCst) {
            for a in &j.actions {
                let (a, runner, bans) = (a.clone(), self.0.runner.clone(), bans.clone());
                let res = tokio::task::spawn_blocking(move || -> Vec<String> {
                    let mut errs = Vec::new();
                    match a.flush(&*runner) {
                        Ok(true) => {}
                        Ok(false) => {
                            for b in &bans {
                                if let Err(e) = a.unban(&*runner, b) {
                                    errs.push(e.to_string());
                                }
                            }
                        }
                        Err(e) => errs.push(e.to_string()),
                    }
                    errs
                })
                .await;
                for e in res.unwrap_or_default() {
                    self.0.metrics.action_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!("action error in {}: {e}", j.cfg.name);
                }
            }
        }
        for b in &bans {
            self.0.metrics.unbans.fetch_add(1, Ordering::Relaxed);
            let _ = self
                .0
                .db
                .lock()
                .await
                .end_ban(&j.cfg.name, b.ip, now())
                .await;
            self.emit("unban", &j.cfg.name, &b.ip.to_string(), "flushed".into())
                .await;
        }
        Ok(bans.len())
    }

    /// Lift the ban on `ip` in `jail`.
    pub async fn unban_ip(&self, jail: &str, ip: IpAddr) -> Result<()> {
        let j = self.jail(jail)?;
        let b = lock(&j.state).tracker.unban(ip);
        match b {
            Some(b) => {
                self.lift(&j, b, "unbanned manually").await;
                Ok(())
            }
            None => Err(Error::Invalid {
                what: "unban",
                detail: format!("{ip} is not banned in {jail}"),
            }),
        }
    }

    /// Re-read configuration; running jails restart with the new settings.
    pub async fn reload(&self) -> Result<Vec<String>> {
        let was: Vec<String> = self
            .jails()
            .iter()
            .filter(|j| j.running.load(Ordering::SeqCst))
            .map(|j| j.cfg.name.clone())
            .collect();
        for n in &was {
            let _ = self.stop_jail(n).await;
        }
        let mut errors = Vec::new();
        match load_global(&self.0.cfg) {
            Ok(g) => *self.0.global.write().unwrap_or_else(|e| e.into_inner()) = g,
            Err(e) => errors.push(e.to_string()),
        }
        self.load_jails_from_config(&mut errors);
        for j in self.jails() {
            let was_running = was.contains(&j.cfg.name);
            if j.cfg.enabled || was_running {
                if let Err(e) = self.start_jail(&j.cfg.name).await {
                    errors.push(format!("{}: {e}", j.cfg.name));
                }
            }
        }
        self.emit("reload", "", "", "configuration reloaded".into())
            .await;
        Ok(errors)
    }

    /// Stop everything (flushes firewall rules).
    pub async fn shutdown(&self) {
        for j in self.jails() {
            let _ = self.stop_jail(&j.cfg.name).await;
        }
    }

    /// Status numbers for the overview tiles.
    pub fn status(&self) -> serde_json::Value {
        let jails = self.jails();
        let (mut banned, mut failing, mut tf, mut tb) = (0, 0, 0u64, 0u64);
        for j in &jails {
            let st = lock(&j.state);
            banned += st.tracker.bans().len();
            failing += st.tracker.currently_failed();
            tf += st.tracker.total_failed;
            tb += st.tracker.total_banned;
        }
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_s": self.uptime(),
            "jails_total": jails.len(),
            "jails_active": jails.iter().filter(|j| j.running.load(Ordering::SeqCst)).count(),
            "banned_current": banned,
            "failures_current": failing,
            "failures_total": tf,
            "bans_total": tb,
        })
    }

    /// JSON summary of a jail.
    pub fn jail_json(&self, j: &JailRt, detail: bool) -> serde_json::Value {
        let st = lock(&j.state);
        let bans = st.tracker.bans();
        let mut v = serde_json::json!({
            "name": j.cfg.name,
            "enabled": j.cfg.enabled,
            "running": j.running.load(Ordering::SeqCst),
            "filter": j.cfg.filter,
            "backend": match j.cfg.backend { Backend::Polling => "polling", Backend::Systemd => "systemd" },
            "logpaths": j.cfg.logpaths,
            "maxretry": j.cfg.maxretry,
            "findtime": j.cfg.findtime,
            "bantime": j.cfg.bantime,
            "currently_failed": st.tracker.currently_failed(),
            "total_failed": st.tracker.total_failed,
            "currently_banned": bans.len(),
            "total_banned": st.tracker.total_banned,
            "actions": j.cfg.actions.iter().map(|a| a.split('[').next().unwrap_or(a).trim().to_string()).collect::<Vec<_>>(),
            "ignoreip": j.cfg.ignoreip,
        });
        if detail {
            v["banned"] = serde_json::to_value(&bans).unwrap_or_default();
            v["options"] = serde_json::to_value(&j.cfg.options).unwrap_or_default();
        }
        v
    }

    /// All active bans, optionally filtered.
    pub fn all_bans(&self, q: &str, jail: &str, limit: usize) -> Vec<Ban> {
        let mut out: Vec<Ban> = self
            .jails()
            .iter()
            .filter(|j| jail.is_empty() || j.cfg.name == jail)
            .flat_map(|j| lock(&j.state).tracker.bans())
            .filter(|b| q.is_empty() || b.ip.to_string().contains(q))
            .collect();
        out.sort_by_key(|b| std::cmp::Reverse(b.banned_at));
        out.truncate(limit);
        out
    }
}
