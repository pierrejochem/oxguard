//! Runtime: jails, log readers, ban actions, events and metrics.

use crate::geoip::Geo;
use crate::tail;
use crate::whois::Whois;
use oxguard_core::action::{redact_secrets, Action, Runner};
use oxguard_core::db::{Db, Event};
use oxguard_core::filter::{Filter, FilterDef, Outcome};
use oxguard_core::ini::{ConfigDir, Options};
use oxguard_core::jail::{load_global, load_jails, Backend, GlobalConfig, JailConfig};
use oxguard_core::tracker::{Ban, Tracker};
use oxguard_core::{Error, Result};
use serde::Serialize;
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
    /// Everything the jail was built from (settings, filter definition, rendered actions); two
    /// builds with the same fingerprint behave identically, so a reload leaves them alone.
    fingerprint: String,
    /// Fingerprint of the rendered actions alone: while it is unchanged the firewall rules stay.
    action_fp: String,
    running: AtomicBool,
    stop: Mutex<Option<watch::Sender<bool>>>,
    lines: AtomicU64,
    ignore_cache: Mutex<std::collections::HashMap<IpAddr, (i64, bool)>>,
}

impl JailRt {
    /// Whether the jail is started.
    pub fn running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

/// What one action of a jail runs when the jail starts (`actionstart`).
#[derive(Debug, Serialize)]
pub struct RuleSetup {
    pub jail: String,
    pub action: String,
    /// Rendered `actionstart`, or `None` when the action has none.
    pub start: Option<String>,
    /// Why rendering failed.
    pub error: Option<String>,
}

/// The command one action runs for one active ban (`actionban`).
#[derive(Debug, Serialize)]
pub struct Rule {
    pub jail: String,
    pub action: String,
    pub ip: IpAddr,
    /// `inet4` or `inet6`.
    pub family: &'static str,
    /// Rendered `actionban` with secrets masked; `None` when rendering failed.
    pub command: Option<String>,
    /// Why rendering failed.
    pub error: Option<String>,
    pub banned_at: i64,
    /// `None` = permanent.
    pub expires_at: Option<i64>,
}

/// Firewall commands oxguard has rendered for its jails and active bans.
#[derive(Debug, Serialize)]
pub struct Rules {
    pub setup: Vec<RuleSetup>,
    pub rules: Vec<Rule>,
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
    geo: Geo,
    whois: Whois,
    /// Keeps a slow `reload_global` from applying settings older than a newer one.
    global_reload: Mutex<()>,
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
        eprintln!(
            "[dry-run] {}",
            oxguard_core::action::redact_secrets(&cmd.replace('\n', " ; "))
        );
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
    let action_fp = actions
        .iter()
        .map(Action::fingerprint)
        .collect::<Vec<_>>()
        .join("\n");
    let fingerprint = format!("{jc:?}\n{:?}\n{action_fp}", filter.def);
    Ok(JailRt {
        cfg: jc,
        built: true,
        fingerprint,
        action_fp,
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
        fingerprint: String::new(),
        action_fp: String::new(),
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
        let geo = Geo::new(global.geoip, &global.geoip_db);
        let whois = Whois::new(global.whois);
        let (events, _) = broadcast::channel(512);
        let e = Engine(Arc::new(Inner {
            cfg,
            global: RwLock::new(global),
            geo,
            whois,
            global_reload: Mutex::new(()),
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
    /// Country lookups.
    pub fn geo(&self) -> &Geo {
        &self.0.geo
    }
    /// WHOIS lookups.
    pub fn whois(&self) -> &Whois {
        &self.0.whois
    }
    /// Re-read the global settings and apply the GeoIP and WHOIS ones. Reads files: call it from a
    /// blocking context.
    pub fn reload_global(&self) -> Result<()> {
        let _serial = lock(&self.0.global_reload);
        let g = load_global(&self.0.cfg)?;
        self.0.geo.configure(g.geoip, &g.geoip_db);
        self.0.whois.configure(g.whois);
        *self.0.global.write().unwrap_or_else(|e| e.into_inner()) = g;
        Ok(())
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

    /// Write a fail2ban-style `Ban`/`Unban` line when `logtarget` is a file, so jails that
    /// read that log (`recidive`) see oxguard's actions.
    fn log_action(&self, jail: &str, verb: &str, ip: &str) {
        let target = self.global().logtarget;
        if oxguard_core::actlog::is_file_target(&target) {
            if let Err(e) = oxguard_core::actlog::append(&target, jail, verb, ip) {
                eprintln!("logtarget {target}: {e}");
            }
        }
    }

    async fn emit(&self, kind: &str, jail: &str, ip: &str, message: String) {
        match kind {
            "ban" => self.log_action(jail, "Ban", ip),
            "unban" => self.log_action(jail, "Unban", ip),
            _ => {}
        }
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
        let name = &jail.cfg.name;
        // still marked at start: the last process ended without `actionstop` (crash, SIGKILL)
        let leftover = if what == "start" {
            let db = self.0.db.lock().await;
            db.started_actions(name).await.unwrap_or_else(|e| {
                eprintln!("db: {e}");
                Vec::new()
            })
        } else {
            Vec::new()
        };
        for a in &jail.actions {
            if restored && a.norestored() {
                continue;
            }
            let action = a.name.clone();
            let stale = leftover.contains(&action);
            if what == "start" {
                // marked before it runs, so a crash in the middle is covered too
                self.mark_started(name, &action, true).await;
            }
            let (a, runner, ban) = (a.clone(), self.0.runner.clone(), ban.clone());
            let res = tokio::task::spawn_blocking(move || match (what, &ban) {
                ("start", _) => {
                    // `actionstart` adds its rules again: clear the old ones first. Failing is
                    // fine, after a reboot there is nothing left to remove.
                    if stale {
                        a.cleanup(&*runner);
                    }
                    a.start(&*runner)
                }
                ("stop", _) => a.stop(&*runner),
                ("ban", Some(b)) => a.ban(&*runner, b),
                ("unban", Some(b)) => a.unban(&*runner, b),
                ("reload", _) => a.reload(&*runner),
                _ => Ok(()),
            })
            .await;
            if what == "stop" && matches!(res, Ok(Ok(()))) {
                self.mark_started(name, &action, false).await;
            }
            if let Ok(Err(e)) = res {
                self.0.metrics.action_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("action error in {}: {e}", jail.cfg.name);
            }
        }
    }

    async fn mark_started(&self, jail: &str, action: &str, started: bool) {
        if let Err(e) = self
            .0
            .db
            .lock()
            .await
            .set_started(jail, action, started)
            .await
        {
            eprintln!("db: {e}");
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
            self.log_action(name, "Restore Ban", &b.ip.to_string());
            self.run_actions_for(&j, "ban", Some(b), true).await;
        }
        self.spawn_jail_tasks(&j);
        self.emit("start", name, "", format!("jail {name} started"))
            .await;
        Ok(())
    }

    /// Start the log readers and the jail's event loop.
    fn spawn_jail_tasks(&self, j: &Arc<JailRt>) {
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
    }

    /// Stop a jail and run `actionstop` (which removes its firewall rules).
    pub async fn stop_jail(&self, name: &str) -> Result<()> {
        let j = self.jail(name)?;
        self.stop_rt(&j).await;
        Ok(())
    }

    /// Stop one jail runtime (which may no longer be in the jail map).
    async fn stop_rt(&self, j: &Arc<JailRt>) {
        if !j.running.swap(false, Ordering::SeqCst) {
            return;
        }
        if let Some(tx) = lock(&j.stop).take() {
            let _ = tx.send(true);
        }
        self.run_actions(j, "stop", None).await;
        let name = &j.cfg.name;
        self.emit("stop", name, "", format!("jail {name} stopped"))
            .await;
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

    /// Re-read configuration and bring the running jails in line with it, touching as little as
    /// possible so that firewall rules and bans survive:
    ///
    /// - a jail whose settings, filter and actions are all unchanged keeps running as is and only
    ///   gets `actionreload`;
    /// - a jail whose actions are unchanged but whose filter, thresholds, logs or ignore list
    ///   changed swaps those in place (current bans carry over, no `actionstop`/`actionstart`);
    /// - a jail whose actions changed is stopped and started again (bans come back from the
    ///   database);
    /// - a jail that no longer exists is stopped; a jail that fails to build keeps its old setup.
    pub async fn reload(&self) -> Result<Vec<String>> {
        let mut errors = Vec::new();
        let engine = self.clone();
        match tokio::task::spawn_blocking(move || engine.reload_global()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => errors.push(e.to_string()),
            Err(e) => errors.push(e.to_string()),
        }
        let configs = match load_jails(&self.0.cfg) {
            Ok(list) => list,
            Err(e) => {
                // an unreadable configuration must not take the running jails down
                errors.push(e.to_string());
                return Ok(errors);
            }
        };
        let old: BTreeMap<String, Arc<JailRt>> = self
            .0
            .jails
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut next: BTreeMap<String, Arc<JailRt>> = BTreeMap::new();
        let (mut to_stop, mut to_start, mut to_reload) = (Vec::new(), Vec::new(), Vec::new());
        for jc in configs {
            let name = jc.name.clone();
            let running = old
                .get(&name)
                .filter(|o| o.running.load(Ordering::SeqCst))
                .cloned();
            let Some(oj) = running else {
                if !jc.enabled {
                    next.insert(name, Arc::new(stub_jail(jc)));
                    continue;
                }
                match build_jail(&self.0.cfg, jc) {
                    Ok(j) => {
                        next.insert(name.clone(), Arc::new(j));
                        to_start.push(name);
                    }
                    Err(e) => errors.push(format!("jail {name}: {e}")),
                }
                continue;
            };
            match build_jail(&self.0.cfg, jc) {
                Err(e) => {
                    errors.push(format!("jail {name}: {e} (keeping the running one)"));
                    next.insert(name, oj);
                }
                Ok(nj) if nj.fingerprint == oj.fingerprint => {
                    to_reload.push(oj.clone());
                    next.insert(name, oj);
                }
                Ok(nj) if nj.action_fp == oj.action_fp => {
                    let swapped = self.hot_swap(&oj, nj);
                    to_reload.push(swapped.clone());
                    next.insert(name, swapped);
                }
                Ok(nj) => {
                    to_stop.push(oj);
                    next.insert(name.clone(), Arc::new(nj));
                    to_start.push(name);
                }
            }
        }
        for (name, oj) in &old {
            if !next.contains_key(name) && oj.running.load(Ordering::SeqCst) {
                to_stop.push(oj.clone());
            }
        }
        *self.0.jails.write().unwrap_or_else(|e| e.into_inner()) = next;
        for oj in to_stop {
            self.stop_rt(&oj).await;
        }
        for name in to_start {
            if let Err(e) = self.start_jail(&name).await {
                errors.push(format!("{name}: {e}"));
            }
        }
        for j in to_reload {
            self.run_actions(&j, "reload", None).await;
        }
        self.emit("reload", "", "", "configuration reloaded".into())
            .await;
        Ok(errors)
    }

    /// Replace a running jail by one with the same actions but a new filter or settings: stop the
    /// old readers (without `actionstop`), carry the current bans and counters over, start the
    /// new readers.
    fn hot_swap(&self, old: &Arc<JailRt>, mut new: JailRt) -> Arc<JailRt> {
        // the same commands (equal `action_fp`): keep the instances, which know what is set up
        new.actions = old.actions.clone();
        if let Some(tx) = lock(&old.stop).take() {
            let _ = tx.send(true);
        }
        old.running.store(false, Ordering::SeqCst);
        let (bans, failed, banned) = {
            let st = lock(&old.state);
            (
                st.tracker.bans(),
                st.tracker.total_failed,
                st.tracker.total_banned,
            )
        };
        {
            let mut st = lock(&new.state);
            for b in bans {
                st.tracker.restore(b);
            }
            st.tracker.total_failed = failed;
            st.tracker.total_banned = banned;
        }
        new.lines
            .store(old.lines.load(Ordering::Relaxed), Ordering::Relaxed);
        new.running.store(true, Ordering::SeqCst);
        let new = Arc::new(new);
        self.spawn_jail_tasks(&new);
        new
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

    /// The commands oxguard runs for the active bans: each jail's `actionstart` and, per ban and
    /// action, the rendered `actionban`. `jail` empty = all jails; `q` is an IP substring.
    /// Commands pass through `redact_secrets`, and `<matches>` shows as `<log lines>`. Jails that
    /// are not built yet have no actions.
    pub fn rules(&self, jail: &str, q: &str, limit: usize) -> Rules {
        let jails: Vec<Arc<JailRt>> = self
            .jails()
            .into_iter()
            .filter(|j| j.built && (jail.is_empty() || j.cfg.name == jail))
            .collect();
        let mut setup = Vec::new();
        for j in &jails {
            for a in &j.actions {
                let (start, error) = match a.preview_start() {
                    Ok(c) => (c.map(|c| redact_secrets(&c)), None),
                    Err(e) => (None, Some(e.to_string())),
                };
                setup.push(RuleSetup {
                    jail: j.cfg.name.clone(),
                    action: a.name.clone(),
                    start,
                    error,
                });
            }
        }
        let mut rules = Vec::new();
        for b in self.all_bans(q, jail, limit) {
            let Some(j) = jails.iter().find(|j| j.cfg.name == b.jail) else {
                continue;
            };
            // Log lines are written by attackers and can name tags such as `<abuseipdb_apikey>`:
            // show a placeholder instead of rendering them into the command.
            let shown = Ban {
                matches: vec!["<log lines>".into()],
                ..b.clone()
            };
            for a in &j.actions {
                let (command, error) = match a.preview_ban(&shown) {
                    Ok(None) => continue,
                    Ok(Some(c)) => (Some(redact_secrets(&c)), None),
                    Err(e) => (None, Some(e.to_string())),
                };
                rules.push(Rule {
                    jail: b.jail.clone(),
                    action: a.name.clone(),
                    ip: b.ip,
                    family: if b.ip.is_ipv4() { "inet4" } else { "inet6" },
                    command,
                    error,
                    banned_at: b.banned_at,
                    expires_at: b.expires_at,
                });
            }
        }
        rules.truncate(limit);
        Rules { setup, rules }
    }

    /// Put a ban straight into a jail's tracker, as a restore would (tests only).
    #[cfg(test)]
    pub(crate) fn test_restore(&self, ban: Ban) {
        let j = self.jail(&ban.jail).unwrap();
        lock(&j.state).tracker.restore(ban);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[derive(Default)]
    struct Rec(Mutex<Vec<String>>);
    impl Runner for Rec {
        fn run(&self, cmd: &str) -> std::result::Result<(), String> {
            lock(&self.0).push(cmd.to_string());
            Ok(())
        }
    }
    impl Rec {
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *lock(&self.0))
        }
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(tag: &str) -> Dir {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir().join(format!("oxguard-{tag}-{}-{t}", std::process::id()));
            std::fs::create_dir_all(p.join("filter.d")).unwrap();
            std::fs::create_dir_all(p.join("action.d")).unwrap();
            Dir(p)
        }
        fn write(&self, rel: &str, text: &str) {
            std::fs::write(self.0.join(rel), text).unwrap();
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn jail_conf(d: &Dir, maxretry: u32, filter: &str) -> String {
        format!(
            "[t]\nenabled = true\nfilter = {filter}\nlogpath = {}/log\nmaxretry = {maxretry}\naction = rec\nignoreself = false\n",
            d.path().display()
        )
    }

    const ACTION: &str = "[Definition]\nactionstart = start\nactionstop = stop\nactionban = ban <ip>\nactionunban = unban <ip>\nactionreload = reload\n";

    async fn engine(d: &Dir, rec: &Arc<Rec>) -> Engine {
        d.write("fail2ban.conf", "[Definition]\n");
        d.write("log", "");
        d.write(
            "filter.d/t.conf",
            "[Definition]\nfailregex = ^bad <HOST>$\n",
        );
        d.write(
            "filter.d/t2.conf",
            "[Definition]\nfailregex = ^worse <HOST>$\n",
        );
        d.write("action.d/rec.conf", ACTION);
        d.write("jail.conf", &jail_conf(d, 3, "t"));
        let db = d.path().join("db.sqlite3");
        let runner: Arc<dyn Runner> = rec.clone();
        let e = Engine::new(
            d.path().to_str().unwrap(),
            Some(db.to_str().unwrap()),
            runner,
        )
        .await
        .unwrap();
        e.start_enabled().await;
        e
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reload_keeps_firewall_rules_and_bans() {
        let d = Dir::new("reload");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        assert_eq!(rec.take(), ["start"]);
        e.ban_ip("t", "192.0.2.7".parse().unwrap()).await.unwrap();
        assert_eq!(rec.take(), ["ban 192.0.2.7"]);

        // nothing changed: only actionreload runs
        assert!(e.reload().await.unwrap().is_empty());
        assert_eq!(rec.take(), ["reload"]);

        // thresholds and filter change, actions do not: swapped in place, ban survives
        d.write("jail.conf", &jail_conf(&d, 9, "t2"));
        assert!(e.reload().await.unwrap().is_empty());
        assert_eq!(rec.take(), ["reload"]);
        let j = e.jail("t").unwrap();
        assert_eq!(j.cfg.maxretry, 9);
        assert!(j.running.load(Ordering::SeqCst));
        assert!(lock(&j.state)
            .tracker
            .is_banned("192.0.2.7".parse().unwrap()));

        // the action changes: stop, start, and the ban is applied again
        d.write("action.d/rec.conf", &ACTION.replace("start\n", "start2\n"));
        assert!(e.reload().await.unwrap().is_empty());
        let cmds = rec.take();
        assert_eq!(cmds, ["stop", "start2", "ban 192.0.2.7"]);

        // a broken jail keeps the old one running
        d.write("filter.d/t2.conf", "[Definition]\nfailregex = (\n");
        let errs = e.reload().await.unwrap();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(e.jail("t").unwrap().running.load(Ordering::SeqCst));
        assert!(rec.take().is_empty());

        // removing the jail stops it
        d.write("jail.conf", "");
        e.reload().await.unwrap();
        assert_eq!(rec.take(), ["stop"]);
    }

    fn restore(
        e: &Engine,
        jail: &str,
        ip: &str,
        banned_at: i64,
        expires: Option<i64>,
        matches: &[&str],
    ) {
        let j = e.jail(jail).unwrap();
        lock(&j.state).tracker.restore(Ban {
            jail: jail.into(),
            ip: ip.parse().unwrap(),
            banned_at,
            expires_at: expires,
            failures: 3,
            matches: matches.iter().map(|m| m.to_string()).collect(),
        });
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_lists_one_rule_per_ban_and_action() {
        let d = Dir::new("rules-basic");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        let t = now();
        restore(&e, "t", "192.0.2.1", t - 20, Some(t + 3600), &[]);
        restore(&e, "t", "192.0.2.2", t - 10, Some(t + 3600), &[]);
        let r = e.rules("", "", 100);
        assert_eq!(r.setup.len(), 1);
        assert_eq!(
            (r.setup[0].jail.as_str(), r.setup[0].action.as_str()),
            ("t", "rec")
        );
        assert_eq!(r.setup[0].start.as_deref(), Some("start"));
        assert_eq!(r.rules.len(), 2);
        // newest ban first
        assert_eq!(r.rules[0].command.as_deref(), Some("ban 192.0.2.2"));
        assert_eq!(r.rules[1].command.as_deref(), Some("ban 192.0.2.1"));
        assert_eq!(r.rules[0].family, "inet4");
        assert_eq!(r.rules[0].action, "rec");
        assert!(r.rules[0].error.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_ipv6_and_permanent() {
        let d = Dir::new("rules-v6");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        restore(&e, "t", "2001:db8::9", now() - 5, None, &[]);
        let r = e.rules("", "", 100);
        assert_eq!(r.rules.len(), 1);
        assert_eq!(r.rules[0].family, "inet6");
        assert_eq!(r.rules[0].expires_at, None);
        assert_eq!(r.rules[0].command.as_deref(), Some("ban 2001:db8::9"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_redacts_secrets() {
        let d = Dir::new("rules-secret");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        d.write(
            "action.d/sec.conf",
            "[Definition]\nactionban = curl -H \"Authorization: Bearer s3cret\" http://x/<ip>\n",
        );
        d.write(
            "jail.conf",
            &jail_conf(&d, 3, "t").replace("= rec", "= sec"),
        );
        assert!(e.reload().await.unwrap().is_empty());
        restore(&e, "t", "192.0.2.5", now() - 5, None, &[]);
        let cmd = e.rules("", "", 100).rules[0].command.clone().unwrap();
        assert!(cmd.contains("Authorization: ***"), "{cmd}");
        assert!(!cmd.contains("s3cret"), "{cmd}");
        assert!(cmd.contains("192.0.2.5"), "{cmd}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_never_show_log_lines() {
        let d = Dir::new("rules-loglines");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        d.write(
            "action.d/echoes.conf",
            "[Definition]\nactionban = log <matches>\n",
        );
        d.write(
            "jail.conf",
            &jail_conf(&d, 3, "t").replace("= rec", "= rec\n         echoes"),
        );
        assert!(e.reload().await.unwrap().is_empty());
        // attacker text, including one that spells a tag name
        restore(
            &e,
            "t",
            "192.0.2.6",
            now() - 5,
            None,
            &["<matches>", "Invalid user <port>"],
        );
        let r = e.rules("", "", 100);
        assert_eq!(r.rules.len(), 2, "{:?}", r.rules);
        let echoes = r.rules.iter().find(|x| x.action == "echoes").unwrap();
        assert_eq!(echoes.command.as_deref(), Some("log '<log lines>'"));
        assert!(echoes.error.is_none());
        let ok = r.rules.iter().find(|x| x.action == "rec").unwrap();
        assert_eq!(ok.command.as_deref(), Some("ban 192.0.2.6"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_unbuilt_jail_has_no_rules() {
        let d = Dir::new("rules-stub");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        let off = format!(
            "\n[off]\nenabled = false\nfilter = t\nlogpath = {}/log\naction = rec\n",
            d.path().display()
        );
        d.write("jail.conf", &(jail_conf(&d, 3, "t") + &off));
        assert!(e.reload().await.unwrap().is_empty());
        assert!(e.jail("off").is_ok());
        let r = e.rules("", "", 100);
        assert!(r.setup.iter().all(|s| s.jail != "off"), "{:?}", r.setup);
        assert!(r.rules.iter().all(|x| x.jail != "off"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_filters_by_jail_and_ip_and_limit() {
        let d = Dir::new("rules-filter");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        let u = jail_conf(&d, 3, "t").replace("[t]", "[u]");
        d.write("jail.conf", &(jail_conf(&d, 3, "t") + "\n" + &u));
        assert!(e.reload().await.unwrap().is_empty());
        let t = now();
        restore(&e, "t", "192.0.2.1", t - 30, None, &[]);
        restore(&e, "t", "192.0.2.2", t - 20, None, &[]);
        restore(&e, "u", "198.51.100.1", t - 10, None, &[]);
        assert_eq!(e.rules("", "", 100).rules.len(), 3);
        let only_u = e.rules("u", "", 100);
        assert_eq!(only_u.rules.len(), 1);
        assert_eq!(only_u.rules[0].jail, "u");
        assert!(only_u.setup.iter().all(|s| s.jail == "u"));
        assert_eq!(e.rules("", "192.0.2.2", 100).rules.len(), 1);
        let one = e.rules("", "", 1);
        assert_eq!(one.rules.len(), 1);
        assert_eq!(one.rules[0].ip.to_string(), "198.51.100.1");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn flush_uses_unban_without_actionflush() {
        let d = Dir::new("flush");
        let rec = Arc::new(Rec::default());
        let e = engine(&d, &rec).await;
        rec.take();
        e.ban_ip("t", "192.0.2.1".parse().unwrap()).await.unwrap();
        e.ban_ip("t", "192.0.2.2".parse().unwrap()).await.unwrap();
        rec.take();
        assert_eq!(e.flush_bans("t").await.unwrap(), 2);
        let mut cmds = rec.take();
        cmds.sort();
        assert_eq!(cmds, ["unban 192.0.2.1", "unban 192.0.2.2"]);
    }
}
