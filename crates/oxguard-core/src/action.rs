//! Ban actions: `action.d` definitions rendered into shell commands.

use crate::error::{Error, Result};
use crate::ini::{parse_spec, substitute_tags, ConfigDir, Ini, Options};
use crate::tracker::Ban;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// Something that can execute a rendered command line.
pub trait Runner: Send + Sync {
    /// Run `cmd` through a shell; `Err` carries stderr / exit status.
    fn run(&self, cmd: &str) -> std::result::Result<(), String>;
}

/// Runs commands with `sh -c`.
#[derive(Debug, Default)]
pub struct ShellRunner;

impl Runner for ShellRunner {
    fn run(&self, cmd: &str) -> std::result::Result<(), String> {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "exit {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

/// Mask credentials in a command line before it is printed.
///
/// Stands in for `<matches>` while tags are expanded; no config text has a NUL.
const MATCHES_HOLE: &str = "\0matches\0";

/// Dry-run output ends up in logs (for example the system journal), and actions such as
/// fail2ban-ui's callback carry a secret in a header. A `name: value` pair is masked when the
/// word before the colon ends in `secret`, `token`, `key`, `password`, `passwd` or
/// `authorization` (any case). The value runs up to the closing quote when the header is quoted
/// (`-H 'X-Callback-Secret: abc'`), otherwise up to the next whitespace.
pub fn redact_secrets(cmd: &str) -> String {
    const SENSITIVE: [&str; 6] = [
        "secret",
        "token",
        "key",
        "password",
        "passwd",
        "authorization",
    ];
    let b = cmd.as_bytes();
    let (mut out, mut last, mut i) = (String::with_capacity(cmd.len()), 0, 0);
    while i < b.len() {
        if b[i] == b':' {
            let mut s = i;
            while s > 0
                && !b[s - 1].is_ascii_whitespace()
                && !matches!(b[s - 1], b':' | b'\'' | b'"')
            {
                s -= 1;
            }
            let word = cmd[s..i].to_ascii_lowercase();
            if SENSITIVE.iter().any(|k| word.ends_with(k)) {
                let mut v = i + 1;
                while v < b.len() && b[v] == b' ' {
                    v += 1;
                }
                let quote = s
                    .checked_sub(1)
                    .map(|p| b[p])
                    .filter(|c| matches!(c, b'\'' | b'"'));
                let end = (v..b.len())
                    .find(|&p| match quote {
                        Some(q) => b[p] == q,
                        None => b[p].is_ascii_whitespace(),
                    })
                    .unwrap_or(b.len());
                if end > v {
                    out.push_str(&cmd[last..v]);
                    out.push_str("***");
                    last = end;
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&cmd[last..]);
    out
}

/// Single-quote a value for `sh`.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// An action instance bound to one jail.
#[derive(Debug, Clone)]
pub struct Action {
    /// Action name (file stem).
    pub name: String,
    v4: Options,
    v6: Options,
    /// Whether `actionstart` has run for IPv6. Shared by clones, which act on the same firewall.
    v6_started: Arc<Mutex<bool>>,
}

impl Action {
    /// Load `action.d/<spec>`; `jail_tags` are visible as `<name>`, `<port>`, ….
    pub fn load(cfg: &ConfigDir, spec: &str, jail_tags: &Options) -> Result<Action> {
        let (name, params) = parse_spec(spec)?;
        let ini = cfg.read_layered("action.d", &name)?;
        Action::from_ini(name, &ini, &params, jail_tags)
    }

    /// Build an action from an already parsed definition.
    pub fn from_ini(
        name: String,
        ini: &Ini,
        params: &Options,
        jail_tags: &Options,
    ) -> Result<Action> {
        if !ini.has_section("Definition") {
            return Err(Error::NotFound {
                kind: "action",
                name,
            });
        }
        let mut combined = ini.clone();
        if let Some(init) = ini.sections.get("Init").cloned() {
            combined
                .sections
                .entry("Definition".into())
                .or_default()
                .extend(init);
        }
        // `[Init?opt=value]` sections apply when option `opt` equals `value`; `family` is
        // decided per address family, every other option from the resolved definition.
        let conds: Vec<(&String, String, String)> = ini
            .sections
            .keys()
            .filter_map(|sec| {
                let (k, v) = sec.strip_prefix("Init?")?.split_once('=')?;
                Some((sec, k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
        let build = |family: Option<&str>| -> Result<Options> {
            let mut c = combined.clone();
            let mut extra = jail_tags.clone();
            extra.extend(params.clone());
            if !conds.is_empty() {
                let base = combined.resolved_cross("Definition", &extra)?;
                for (sec, k, v) in &conds {
                    let cur = if k == "family" {
                        family.map(str::to_string)
                    } else {
                        base.get(k).or_else(|| extra.get(k)).cloned()
                    };
                    if cur.is_some_and(|c| c.trim() == v) {
                        if let Some(over) = ini.sections.get(*sec).cloned() {
                            c.sections
                                .entry("Definition".into())
                                .or_default()
                                .extend(over);
                        }
                    }
                }
            }
            // `<known/x>` is the action file's own value of `x`, before jail parameters
            let extra_known = c.resolved_cross("Definition", &Options::new())?;
            let mut o = c.resolved_cross("Definition", &extra)?;
            o.extend(extra.into_iter().filter(|(_, v)| !v.contains("<known/")));
            // `<known/x>` names the value of `x` before local overrides
            o.entry("sp".into()).or_insert_with(|| " ".into());
            o.entry("br".into()).or_insert_with(|| "\n".into());
            for (k, v) in &extra_known {
                o.entry(format!("known/{k}")).or_insert_with(|| v.clone());
            }
            Ok(o)
        };
        Ok(Action {
            name,
            v4: build(Some("inet4"))?,
            v6: build(Some("inet6"))?,
            v6_started: Arc::default(),
        })
    }

    fn render(&self, key: &str, ban: Option<&Ban>) -> Result<Option<String>> {
        let v6 = ban.is_some_and(|b| b.ip.is_ipv6());
        self.render_family(key, ban, v6)
    }

    /// Render `key` with the IPv4 or IPv6 options; `ban`, when given, is of the same family.
    fn render_family(&self, key: &str, ban: Option<&Ban>, v6: bool) -> Result<Option<String>> {
        let mut tags = if v6 { self.v6.clone() } else { self.v4.clone() };
        if let Some(b) = ban {
            tags.insert("ip".into(), b.ip.to_string());
            tags.insert("failures".into(), b.failures.to_string());
            tags.insert("time".into(), b.banned_at.to_string());
            tags.insert(
                "family".into(),
                if b.ip.is_ipv4() { "inet4" } else { "inet6" }.into(),
            );
            // Log text is attacker-controlled: it joins the command only after every configured
            // tag is expanded, so a tag inside a log line is never looked up again.
            tags.insert("matches".into(), MATCHES_HOLE.into());
            tags.insert("jail".into(), b.jail.clone());
            if let Some(e) = b.expires_at {
                tags.insert("bantime".into(), (e - b.banned_at).to_string());
            }
        }
        // fail2ban's dynamic tags: this host's fully-qualified and short name
        for (tag, fqdn) in [("fq-hostname", true), ("sh-hostname", false)] {
            let used = format!("<{tag}>");
            if !tags.contains_key(tag) && tags.values().any(|v| v.contains(&used)) {
                tags.insert(tag.into(), own_hostname(fqdn));
            }
        }
        match tags.get(key).filter(|v| !v.trim().is_empty()) {
            None => Ok(None),
            Some(raw) => {
                let cmd = substitute_tags(raw, &tags)?;
                Ok(Some(match ban {
                    Some(b) => cmd.replace(MATCHES_HOLE, &shell_quote(&b.matches.join("\n"))),
                    None => cmd,
                }))
            }
        }
    }

    fn exec(&self, runner: &dyn Runner, key: &str, ban: Option<&Ban>) -> Result<()> {
        let v6 = ban.is_some_and(|b| b.ip.is_ipv6());
        self.exec_family(runner, key, ban, v6)
    }

    fn exec_family(
        &self,
        runner: &dyn Runner,
        key: &str,
        ban: Option<&Ban>,
        v6: bool,
    ) -> Result<()> {
        if let Some(cmd) = self.render_family(key, ban, v6)? {
            runner
                .run(&cmd)
                .map_err(|e| Error::config(format!("action {} {key}: {e}", self.name)))?;
        }
        Ok(())
    }

    /// Whether the action defines a non-empty `key` (`actioncheck`, `actionflush`, …).
    pub fn defines(&self, key: &str) -> bool {
        self.v4.get(key).is_some_and(|v| !v.trim().is_empty())
    }
    /// `norestored`: bans restored from the database at start are not sent to this action.
    pub fn norestored(&self) -> bool {
        self.v4
            .get("norestored")
            .and_then(|v| crate::jail::parse_bool(v))
            .unwrap_or(false)
    }
    /// A fingerprint of what this action would run: every command rendered for a sample IPv4 and
    /// IPv6 ban. Two loads with the same fingerprint run the same commands, so a jail whose
    /// settings changed in ways an action never uses (say `maxretry`) keeps its firewall rules.
    pub fn fingerprint(&self) -> String {
        let sample = |ip: &str| Ban {
            jail: "-".into(),
            ip: ip.parse().expect("literal address"),
            banned_at: 0,
            expires_at: Some(600),
            failures: 1,
            matches: vec![],
        };
        let mut out = format!("{}|norestored={}", self.name, self.norestored());
        for ban in [sample("192.0.2.1"), sample("2001:db8::1")] {
            for key in [
                "actionstart",
                "actionstop",
                "actioncheck",
                "actionflush",
                "actionreload",
                "actionban",
                "actionunban",
            ] {
                let r = match self.render(key, Some(&ban)) {
                    Ok(v) => v.unwrap_or_default(),
                    Err(e) => format!("error: {e}"),
                };
                out.push_str(&format!("\n{key}={r}"));
            }
        }
        out
    }
    /// Whether IPv6 needs its own environment (`[Init?family=inet6]` changes `actionstart`, as
    /// for the nftables and iptables actions). Like fail2ban, it is then set up when the first
    /// IPv6 address is banned.
    fn separate_v6(&self) -> bool {
        let start = |v6| self.render_family("actionstart", None, v6).ok().flatten();
        start(true).is_some() && start(true) != start(false)
    }
    fn lock_v6(&self) -> MutexGuard<'_, bool> {
        self.v6_started.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Run `actionstart` (IPv4; IPv6 follows with the first IPv6 ban).
    pub fn start(&self, r: &dyn Runner) -> Result<()> {
        self.exec(r, "actionstart", None)
    }
    /// Run `actionstop`, for IPv6 too if it was started.
    pub fn stop(&self, r: &dyn Runner) -> Result<()> {
        let v6 = {
            let mut started = self.lock_v6();
            if *started {
                let res = self.exec_family(r, "actionstop", None, true);
                *started = res.is_err();
                res
            } else {
                Ok(())
            }
        };
        self.exec(r, "actionstop", None).and(v6)
    }
    /// Remove whatever an earlier process left behind, in both families. It is unknown which
    /// were set up, so failures are expected and ignored.
    pub fn cleanup(&self, r: &dyn Runner) {
        if self.separate_v6() {
            let _ = self.exec_family(r, "actionstop", None, true);
        }
        *self.lock_v6() = false;
        let _ = self.exec(r, "actionstop", None);
    }
    /// Run `actioncheck` (the invariant that the start step set up).
    pub fn check(&self, r: &dyn Runner) -> Result<()> {
        self.exec(r, "actioncheck", None)
    }
    /// Run `actionflush`: drop every ban at once. Returns `false` when the action has none.
    pub fn flush(&self, r: &dyn Runner) -> Result<bool> {
        if !self.defines("actionflush") {
            return Ok(false);
        }
        self.exec(r, "actionflush", None)?;
        if *self.lock_v6() {
            self.exec_family(r, "actionflush", None, true)?;
        }
        Ok(true)
    }
    /// Run `actionreload`: the jail was reloaded and this action did not change.
    pub fn reload(&self, r: &dyn Runner) -> Result<()> {
        self.exec(r, "actionreload", None)?;
        if *self.lock_v6() {
            self.exec_family(r, "actionreload", None, true)?;
        }
        Ok(())
    }
    /// Like fail2ban: when `actioncheck` fails, run `actionstop` and `actionstart` once to rebuild
    /// the environment, then check again before running `key`.
    fn exec_checked(&self, r: &dyn Runner, key: &str, ban: &Ban) -> Result<()> {
        let v6 = ban.ip.is_ipv6() && self.separate_v6();
        if v6 {
            let mut started = self.lock_v6();
            if !*started {
                // nothing was ever added for this family, so there is nothing to remove
                if key == "actionunban" {
                    return Ok(());
                }
                self.exec_family(r, "actionstart", None, true)?;
                *started = true;
            }
        }
        let check = |v6| self.exec_family(r, "actioncheck", None, v6);
        if self.defines("actioncheck") && check(v6).is_err() {
            let _ = self.exec_family(r, "actionstop", None, v6);
            self.exec_family(r, "actionstart", None, v6)?;
            check(v6)?;
        }
        self.exec(r, key, Some(ban))
    }
    /// Run `actionban` for `ban`.
    pub fn ban(&self, r: &dyn Runner, ban: &Ban) -> Result<()> {
        self.exec_checked(r, "actionban", ban)
    }
    /// Run `actionunban` for `ban`.
    pub fn unban(&self, r: &dyn Runner, ban: &Ban) -> Result<()> {
        self.exec_checked(r, "actionunban", ban)
    }
    /// Rendered `actionstart` text (no ban involved), for the firewall view.
    pub fn preview_start(&self) -> Result<Option<String>> {
        self.render("actionstart", None)
    }
    /// Rendered `actionban` text, for the dashboard preview.
    pub fn preview_ban(&self, ban: &Ban) -> Result<Option<String>> {
        self.render("actionban", Some(ban))
    }
}

/// This host's name for `<fq-hostname>` (`fqdn`) and `<sh-hostname>`, looked up once.
///
/// The short name is the kernel hostname. The fully-qualified one comes from `hostname -f`
/// (the resolver's canonical name, like fail2ban's getaddrinfo lookup) and falls back to the
/// short name when that is unavailable.
pub fn own_hostname(fqdn: bool) -> String {
    static SHORT: OnceLock<String> = OnceLock::new();
    static FQDN: OnceLock<String> = OnceLock::new();
    let short = SHORT.get_or_init(|| {
        ["/proc/sys/kernel/hostname", "/etc/hostname"]
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".into())
    });
    if !fqdn {
        return short.clone();
    }
    FQDN.get_or_init(|| {
        std::process::Command::new("hostname")
            .arg("-f")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
            .unwrap_or_else(|| short.clone())
    })
    .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Rec(Mutex<Vec<String>>);
    impl Runner for Rec {
        fn run(&self, cmd: &str) -> std::result::Result<(), String> {
            self.0.lock().unwrap().push(cmd.to_string());
            Ok(())
        }
    }

    fn cfg() -> ConfigDir {
        ConfigDir::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config"))
    }

    fn ban(ip: &str) -> Ban {
        Ban {
            jail: "sshd".into(),
            ip: ip.parse().unwrap(),
            banned_at: 1000,
            expires_at: Some(1600),
            failures: 5,
            matches: vec!["x'y".into()],
        }
    }

    #[test]
    fn iptables_multiport_renders() {
        let mut tags = Options::new();
        tags.insert("name".into(), "sshd".into());
        tags.insert("port".into(), "ssh".into());
        tags.insert("protocol".into(), "tcp".into());
        tags.insert("chain".into(), "INPUT".into());
        let a = Action::load(&cfg(), "iptables-multiport", &tags).unwrap();
        let r = Rec::default();
        a.ban(&r, &ban("192.0.2.4")).unwrap();
        let cmds = r.0.lock().unwrap();
        // `actioncheck` runs first, the ban is the last command
        let ban_cmd = cmds.last().unwrap();
        assert!(ban_cmd.contains("192.0.2.4"), "{ban_cmd}");
        assert!(ban_cmd.contains("f2b-sshd"), "{ban_cmd}");
        assert!(!ban_cmd.contains("<ip>"));
    }

    #[test]
    fn ipv6_uses_ip6tables() {
        let mut tags = Options::new();
        tags.insert("name".into(), "sshd".into());
        tags.insert("port".into(), "ssh".into());
        tags.insert("protocol".into(), "tcp".into());
        tags.insert("chain".into(), "INPUT".into());
        let a = Action::load(&cfg(), "iptables-multiport", &tags).unwrap();
        let s = a.preview_ban(&ban("2001:db8::9")).unwrap().unwrap();
        assert!(s.contains("ip6tables"), "{s}");
    }

    fn inline(def: &str) -> Action {
        let ini = Ini::parse(def, "test").unwrap();
        Action::from_ini("t".into(), &ini, &Options::new(), &Options::new()).unwrap()
    }

    fn ban_with(matches: &[&str]) -> Ban {
        Ban {
            matches: matches.iter().map(|m| m.to_string()).collect(),
            ..ban("192.0.2.4")
        }
    }

    // A log line is attacker text: a tag inside it must reach the command as literal text and
    // never expand to a configured value such as an API key.
    #[test]
    fn log_text_tags_are_not_expanded() {
        let a = inline(
            "[Definition]\nabuseipdb_apikey = SECRET-KEY\n\
             actionban = report <ip> <matches> key=<abuseipdb_apikey>\n",
        );
        for line in [
            "<abuseipdb_apikey>",
            "<<abuseipdb_apikey>>",
            "<ip> <failures> <jail> <known/abuseipdb_apikey>",
            "<matches>",
        ] {
            let cmd = a.preview_ban(&ban_with(&[line])).unwrap().unwrap();
            assert!(cmd.contains("key=SECRET-KEY"), "{cmd}");
            assert_eq!(cmd.matches("SECRET-KEY").count(), 1, "leaked in {cmd}");
            assert!(cmd.contains(&shell_quote(line)), "{line}: {cmd}");
        }
    }

    #[test]
    fn matches_inside_other_tags_stay_literal() {
        // `<matches>` reached through another configured tag is still log text
        let a = inline(
            "[Definition]\nk = SECRET\nnote = m=<matches>\n\
             actionban = echo <note> <k>\n",
        );
        let cmd = a.preview_ban(&ban_with(&["<k>"])).unwrap().unwrap();
        assert_eq!(cmd.matches("SECRET").count(), 1, "{cmd}");
        assert!(cmd.contains("m='<k>'"), "{cmd}");
    }

    #[test]
    fn log_text_containing_the_placeholder_is_literal() {
        let a = inline("[Definition]\nactionban = echo <matches> <matches>\n");
        let cmd = a
            .preview_ban(&ban_with(&["\0matches\0 a"]))
            .unwrap()
            .unwrap();
        assert_eq!(cmd.matches("a'").count(), 2, "{cmd}");
        assert_eq!(cmd.matches("\0matches\0 a").count(), 2, "{cmd}");
    }

    #[test]
    fn redacts_credential_headers() {
        let cmd = "curl -X POST 'http://192.168.1.200:8888/api/ban' -H \"Content-Type: application/json\" -H 'X-Callback-Secret: yQkPeR_uHON15K' -H \"X-Callback-Event-ID: $id\"";
        let r = redact_secrets(cmd);
        assert!(!r.contains("yQkPeR"), "{r}");
        assert!(
            r.contains("-H 'X-Callback-Secret: ***' -H \"X-Callback-Event-ID: $id\""),
            "{r}"
        );
        // everything else is left alone, including the URL and its port
        assert!(
            r.contains("'http://192.168.1.200:8888/api/ban' -H \"Content-Type: application/json\"")
        );
    }

    #[test]
    fn redacts_bearer_and_key_headers() {
        let r = redact_secrets("curl -H \"Authorization: Bearer abc.def\" -H 'Key: k3y' --url x");
        assert_eq!(r, "curl -H \"Authorization: ***\" -H 'Key: ***' --url x");
        // unquoted: up to the next whitespace
        assert_eq!(
            redact_secrets("send X-Api-Key:abc123 now"),
            "send X-Api-Key:*** now"
        );
    }

    #[test]
    fn redaction_leaves_plain_commands_and_non_ascii_alone() {
        for c in [
            "nft add element inet f2b-table addr-set-sshd { 1.2.3.4 }",
            "echo ünïcode: ok",
            "a: b",
            "",
        ] {
            assert_eq!(redact_secrets(c), c);
        }
        assert_eq!(
            redact_secrets("echo 'wörd-secret: éé' done"),
            "echo 'wörd-secret: ***' done"
        );
        assert_eq!(redact_secrets("x 'Secret:"), "x 'Secret:");
    }

    #[test]
    fn hostname_tags_expand() {
        let a = inline(
            "[Definition]\nactionstart = echo <fq-hostname>|<sh-hostname>\nactionstop = echo <_h>\n_h = <fq-hostname>\n",
        );
        let short = own_hostname(false);
        assert!(!short.is_empty());
        let start = a.render("actionstart", None).unwrap().unwrap();
        let (fq, sh) = start
            .strip_prefix("echo ")
            .and_then(|s| s.split_once('|'))
            .unwrap();
        assert_eq!(sh, short);
        assert!(fq.starts_with(&short), "{fq} should extend {short}");
        assert!(!start.contains('<'));
        // reached through another tag, too
        assert_eq!(
            a.render("actionstop", None).unwrap().unwrap(),
            format!("echo {fq}")
        );
    }

    #[test]
    fn user_defined_hostname_tag_wins() {
        let a = inline("[Definition]\nactionstart = echo <fq-hostname>\nfq-hostname = mine\n");
        assert_eq!(a.render("actionstart", None).unwrap().unwrap(), "echo mine");
    }

    /// Records commands; those containing `fail_on` fail until `heal` is run.
    struct Flaky {
        log: Mutex<Vec<String>>,
        broken: Mutex<bool>,
    }
    impl Runner for Flaky {
        fn run(&self, cmd: &str) -> std::result::Result<(), String> {
            self.log.lock().unwrap().push(cmd.to_string());
            if cmd == "check" && *self.broken.lock().unwrap() {
                return Err("gone".into());
            }
            if cmd == "start" {
                *self.broken.lock().unwrap() = false;
            }
            Ok(())
        }
    }

    #[test]
    fn actioncheck_failure_restarts_before_ban() {
        let a = inline(
            "[Definition]\nactionstart = start\nactionstop = stop\nactioncheck = check\nactionban = ban <ip>\nactionunban = unban <ip>\n",
        );
        let r = Flaky {
            log: Mutex::default(),
            broken: Mutex::new(true),
        };
        a.ban(&r, &ban("192.0.2.4")).unwrap();
        let log = r.log.lock().unwrap().clone();
        assert_eq!(log, ["check", "stop", "start", "check", "ban 192.0.2.4"]);
    }

    #[test]
    fn actioncheck_ok_runs_ban_directly() {
        let a = inline("[Definition]\nactioncheck = check\nactionban = ban <ip>\n");
        let r = Flaky {
            log: Mutex::default(),
            broken: Mutex::new(false),
        };
        a.ban(&r, &ban("192.0.2.4")).unwrap();
        assert_eq!(*r.log.lock().unwrap(), ["check", "ban 192.0.2.4"]);
    }

    #[test]
    fn flush_reload_and_norestored() {
        let a =
            inline("[Definition]\nactionflush = flush\nactionreload = reload\nnorestored = 1\n");
        let r = Rec::default();
        assert!(a.flush(&r).unwrap());
        a.reload(&r).unwrap();
        assert_eq!(*r.0.lock().unwrap(), ["flush", "reload"]);
        assert!(a.norestored());
        let b = inline("[Definition]\nactionban = x\n");
        assert!(!b.flush(&r).unwrap());
        assert!(!b.norestored());
    }

    #[test]
    fn generic_init_sections() {
        let def = "[Definition]\nmode = \nactionban = <cmd> <extra>\n\n[Init]\nmode = strict\ncmd = base\nextra = none\n\n[Init?mode=strict]\nextra = S-<mode>\n\n[Init?mode=lax]\nextra = L\n\n[Init?family=inet6]\ncmd = six\n";
        let a = inline(def);
        assert_eq!(
            a.preview_ban(&ban("192.0.2.4")).unwrap().unwrap(),
            "base S-strict"
        );
        assert_eq!(
            a.preview_ban(&ban("2001:db8::9")).unwrap().unwrap(),
            "six S-strict"
        );
    }

    const FAMILIES: &str = "[Definition]\nactionstart = start <set>\nactionstop = stop <set>\nactioncheck = check <set>\nactionflush = flush <set>\nactionban = ban <set> <ip>\nactionunban = unban <set> <ip>\n\n[Init]\nset = v4\n\n[Init?family=inet6]\nset = v6\n";

    fn ran(r: &Rec) -> Vec<String> {
        std::mem::take(&mut *r.0.lock().unwrap())
    }

    #[test]
    fn ipv6_is_started_with_the_first_ipv6_ban() {
        let a = inline(FAMILIES);
        let r = Rec::default();
        a.start(&r).unwrap();
        assert_eq!(ran(&r), ["start v4"]);
        a.ban(&r, &ban("192.0.2.4")).unwrap();
        assert_eq!(ran(&r), ["check v4", "ban v4 192.0.2.4"]);
        a.ban(&r, &ban("2001:db8::9")).unwrap();
        assert_eq!(ran(&r), ["start v6", "check v6", "ban v6 2001:db8::9"]);
        // once only, also through a clone
        a.clone().ban(&r, &ban("2001:db8::a")).unwrap();
        assert_eq!(ran(&r), ["check v6", "ban v6 2001:db8::a"]);
        assert!(a.flush(&r).unwrap());
        assert_eq!(ran(&r), ["flush v4", "flush v6"]);
        a.stop(&r).unwrap();
        assert_eq!(ran(&r), ["stop v6", "stop v4"]);
        a.stop(&r).unwrap();
        assert_eq!(ran(&r), ["stop v4"]);
    }

    #[test]
    fn ipv6_unban_without_a_start_runs_nothing_and_cleanup_covers_both() {
        let a = inline(FAMILIES);
        let r = Rec::default();
        a.unban(&r, &ban("2001:db8::9")).unwrap();
        assert!(ran(&r).is_empty());
        a.cleanup(&r);
        assert_eq!(ran(&r), ["stop v6", "stop v4"]);
    }

    #[test]
    fn actions_without_family_options_start_once() {
        let a =
            inline("[Definition]\nactionstart = start\nactionstop = stop\nactionban = ban <ip>\n");
        let r = Rec::default();
        a.start(&r).unwrap();
        a.ban(&r, &ban("2001:db8::9")).unwrap();
        a.stop(&r).unwrap();
        a.cleanup(&r);
        assert_eq!(ran(&r), ["start", "ban 2001:db8::9", "stop", "stop"]);
    }

    #[test]
    fn preview_start_renders_actionstart() {
        let mut tags = Options::new();
        tags.insert("name".into(), "sshd".into());
        let ini = Ini::parse("[Definition]\nactionstart = echo start <name>\n", "test").unwrap();
        let a = Action::from_ini("t".into(), &ini, &Options::new(), &tags).unwrap();
        assert_eq!(
            a.preview_start().unwrap().as_deref(),
            Some("echo start sshd")
        );
    }

    #[test]
    fn preview_start_none_when_undefined() {
        let a = inline("[Definition]\nactionban = x\n");
        assert_eq!(a.preview_start().unwrap(), None);
    }

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }
}
