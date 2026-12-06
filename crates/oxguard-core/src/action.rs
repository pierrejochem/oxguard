//! Ban actions: `action.d` definitions rendered into shell commands.

use crate::error::{Error, Result};
use crate::ini::{parse_spec, substitute_tags, ConfigDir, Options};
use crate::tracker::Ban;
use std::net::IpAddr;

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
}

impl Action {
    /// Load `action.d/<spec>`; `jail_tags` are visible as `<name>`, `<port>`, ….
    pub fn load(cfg: &ConfigDir, spec: &str, jail_tags: &Options) -> Result<Action> {
        let (name, params) = parse_spec(spec)?;
        let ini = cfg.read_layered("action.d", &name)?;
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
        let build = |family: Option<&str>| -> Result<Options> {
            let mut c = combined.clone();
            if let Some(f) = family {
                if let Some(over) = ini.sections.get(&format!("Init?family={f}")).cloned() {
                    c.sections
                        .entry("Definition".into())
                        .or_default()
                        .extend(over);
                }
            }
            let mut extra = jail_tags.clone();
            extra.extend(params.clone());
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
        })
    }

    fn render(&self, key: &str, ban: Option<&Ban>) -> Result<Option<String>> {
        let ip = ban.map(|b| b.ip);
        let mut tags = if matches!(ip, Some(IpAddr::V6(_))) {
            self.v6.clone()
        } else {
            self.v4.clone()
        };
        if let Some(b) = ban {
            tags.insert("ip".into(), b.ip.to_string());
            tags.insert("failures".into(), b.failures.to_string());
            tags.insert("time".into(), b.banned_at.to_string());
            tags.insert(
                "family".into(),
                if b.ip.is_ipv4() { "inet4" } else { "inet6" }.into(),
            );
            tags.insert("matches".into(), shell_quote(&b.matches.join("\n")));
            tags.insert("jail".into(), b.jail.clone());
            if let Some(e) = b.expires_at {
                tags.insert("bantime".into(), (e - b.banned_at).to_string());
            }
        }
        match tags.get(key).filter(|v| !v.trim().is_empty()) {
            None => Ok(None),
            Some(raw) => Ok(Some(substitute_tags(raw, &tags)?)),
        }
    }

    fn exec(&self, runner: &dyn Runner, key: &str, ban: Option<&Ban>) -> Result<()> {
        if let Some(cmd) = self.render(key, ban)? {
            runner
                .run(&cmd)
                .map_err(|e| Error::config(format!("action {} {key}: {e}", self.name)))?;
        }
        Ok(())
    }

    /// Run `actionstart` (and `actioncheck` knowledge is left to the caller).
    pub fn start(&self, r: &dyn Runner) -> Result<()> {
        self.exec(r, "actionstart", None)
    }
    /// Run `actionstop`.
    pub fn stop(&self, r: &dyn Runner) -> Result<()> {
        self.exec(r, "actionstop", None)
    }
    /// Run `actionban` for `ban`.
    pub fn ban(&self, r: &dyn Runner, ban: &Ban) -> Result<()> {
        self.exec(r, "actionban", Some(ban))
    }
    /// Run `actionunban` for `ban`.
    pub fn unban(&self, r: &dyn Runner, ban: &Ban) -> Result<()> {
        self.exec(r, "actionunban", Some(ban))
    }
    /// Rendered `actionban` text, for the dashboard preview.
    pub fn preview_ban(&self, ban: &Ban) -> Result<Option<String>> {
        self.render("actionban", Some(ban))
    }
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
        assert!(cmds[0].contains("192.0.2.4"), "{}", cmds[0]);
        assert!(cmds[0].contains("f2b-sshd"), "{}", cmds[0]);
        assert!(!cmds[0].contains("<ip>"));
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

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }
}
