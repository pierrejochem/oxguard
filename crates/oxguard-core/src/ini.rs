//! Parser for fail2ban-style INI files: `%(name)s` interpolation, `[DEFAULT]`
//! inheritance, `[INCLUDES]` before/after, `.local` and `.d/` overrides.

use crate::error::{Error, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Option map of one section.
pub type Options = BTreeMap<String, String>;

/// A parsed (possibly layered) configuration with raw, uninterpolated values.
#[derive(Debug, Clone, Default)]
pub struct Ini {
    /// `[DEFAULT]` values, visible from every section.
    pub defaults: Options,
    /// All other sections in name order.
    pub sections: BTreeMap<String, Options>,
}

/// Strip an inline `;` comment (must follow whitespace, like Python's configparser).
fn strip_inline_comment(v: &str) -> &str {
    let b = v.as_bytes();
    for i in 1..b.len() {
        if b[i] == b';' && b[i - 1].is_ascii_whitespace() {
            return &v[..i];
        }
    }
    v
}

impl Ini {
    /// Parse the text of one file into raw sections.
    pub fn parse(text: &str, origin: &str) -> Result<Ini> {
        let mut ini = Ini::default();
        let mut section: Option<String> = None;
        let mut last_key: Option<String> = None;
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim_end();
            let trimmed = line.trim_start();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let indented = line.starts_with(char::is_whitespace);
            if indented {
                if let (Some(sec), Some(key)) = (&section, &last_key) {
                    let target = ini.target(sec);
                    let v = strip_inline_comment(trimmed).trim_end();
                    if let Some(cur) = target.get_mut(key) {
                        cur.push('\n');
                        cur.push_str(v);
                    }
                    continue;
                }
                return Err(Error::config(format!(
                    "{origin}:{}: unexpected indentation",
                    n + 1
                )));
            }
            if let Some(rest) = trimmed.strip_prefix('[') {
                let name = rest.split_once(']').map(|(a, _)| a.trim()).ok_or_else(|| {
                    Error::config(format!("{origin}:{}: bad section header", n + 1))
                })?;
                section = Some(name.to_string());
                last_key = None;
                if !name.eq_ignore_ascii_case("DEFAULT") {
                    ini.sections.entry(name.to_string()).or_default();
                }
                continue;
            }
            let Some(sec) = &section else {
                return Err(Error::config(format!(
                    "{origin}:{}: option outside a section",
                    n + 1
                )));
            };
            let pos = trimmed.find(['=', ':']);
            let (k, v) = match pos {
                Some(p) => (
                    trimmed[..p].trim(),
                    strip_inline_comment(&trimmed[p + 1..]).trim(),
                ),
                None => (trimmed, ""),
            };
            let key = k.to_string();
            ini.target(sec).insert(key.clone(), v.to_string());
            last_key = Some(key);
        }
        Ok(ini)
    }

    fn target(&mut self, sec: &str) -> &mut Options {
        if sec.eq_ignore_ascii_case("DEFAULT") {
            &mut self.defaults
        } else {
            self.sections.entry(sec.to_string()).or_default()
        }
    }

    /// Overlay `other` onto `self`; `%(known/x)s` in the new value expands to the old value of `x`.
    pub fn merge(&mut self, other: Ini) {
        merge_opts(&mut self.defaults, other.defaults, None);
        for (name, opts) in other.sections {
            let defaults = self.defaults.clone();
            let dst = self.sections.entry(name).or_default();
            merge_opts(dst, opts, Some(&defaults));
        }
    }

    /// Resolved option map for `section` (defaults + section + `extra`, interpolated).
    pub fn resolved(&self, section: &str, extra: &Options) -> Result<Options> {
        self.resolve(section, extra, false)
    }

    /// Like [`Ini::resolved`], also exposing other sections' options as `section/option`.
    pub fn resolved_cross(&self, section: &str, extra: &Options) -> Result<Options> {
        self.resolve(section, extra, true)
    }

    fn resolve(&self, section: &str, extra: &Options, cross: bool) -> Result<Options> {
        let mut raw = self.defaults.clone();
        if let Some(s) = self.sections.get(section) {
            raw.extend(s.clone());
        }
        // `section/option` names expose other sections' values to interpolation and tags
        if cross {
            // unresolved `sec/key` values, so references between sections resolve in any scope
            let mut all: Options = Options::new();
            for (sec, opts) in &self.sections {
                let mut scope = self.defaults.clone();
                scope.extend(opts.clone());
                for (k, v) in scope {
                    all.insert(format!("{sec}/{k}"), v);
                }
            }
            for (sec, opts) in &self.sections {
                if sec == section {
                    continue;
                }
                // values of another section interpolate in that section's own scope;
                // a section inherits `[DEFAULT]`, so `sec/key` falls back to the default value
                let mut scope = self.defaults.clone();
                scope.extend(opts.clone());
                scope.extend(extra.clone());
                let own = scope.clone();
                scope.extend(all.iter().map(|(k, v)| (k.clone(), v.clone())));
                for (k, v) in &own {
                    let val = interpolate(v, &scope, 0).unwrap_or_else(|_| v.clone());
                    raw.entry(format!("{sec}/{k}")).or_insert(val);
                }
            }
        }
        raw.insert("__name__".into(), section.to_string());
        raw.extend(extra.clone());
        let mut out = Options::new();
        for (k, v) in &raw {
            // an unresolvable reference only matters if the option is used; keep it raw
            out.insert(
                k.clone(),
                interpolate(v, &raw, 0).unwrap_or_else(|_| v.clone()),
            );
        }
        Ok(out)
    }

    /// Whether the section exists.
    pub fn has_section(&self, section: &str) -> bool {
        self.sections.contains_key(section)
    }
}

fn merge_opts(dst: &mut Options, src: Options, fallback: Option<&Options>) {
    for (k, v) in src {
        let v = if v.contains("%(known/") {
            expand_known(&v, dst, fallback)
        } else {
            v
        };
        dst.insert(k, v);
    }
}

fn expand_known(v: &str, dst: &Options, fallback: Option<&Options>) -> String {
    let mut out = String::new();
    let mut rest = v;
    while let Some(p) = rest.find("%(known/") {
        out.push_str(&rest[..p]);
        let after = &rest[p + 8..];
        if let Some(e) = after.find(")s") {
            let name = &after[..e];
            let old = dst.get(name).or_else(|| fallback.and_then(|f| f.get(name)));
            out.push_str(old.map(String::as_str).unwrap_or(""));
            rest = &after[e + 2..];
        } else {
            out.push_str(&rest[p..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

/// Expand `%(name)s` references (and `%%`) against `vars`.
pub fn interpolate(value: &str, vars: &Options, depth: u32) -> Result<String> {
    if depth > 12 {
        return Err(Error::config(format!(
            "interpolation too deep near `{value}`"
        )));
    }
    if !value.contains('%') {
        return Ok(value.to_string());
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.peek().map(|&(_, n)| n) {
            Some('%') => {
                chars.next();
                out.push('%');
            }
            Some('(') => {
                let tail = &value[i + 2..];
                if let Some(end) = tail.find(")s") {
                    let name = &tail[..end];
                    match vars.get(name) {
                        Some(v) => out.push_str(&interpolate(v, vars, depth + 1)?),
                        None => {
                            return Err(Error::config(format!(
                                "unknown interpolation key `{name}`"
                            )))
                        }
                    }
                    let skip = end + 3; // name chars + ")s" (the "(" is consumed below)
                    for _ in 0..skip {
                        chars.next();
                    }
                } else {
                    out.push('%');
                }
            }
            _ => out.push('%'),
        }
    }
    Ok(out)
}

/// Reads config files with fail2ban's layering rules.
#[derive(Debug, Clone)]
pub struct ConfigDir {
    /// Base directory (`/etc/oxguard` or `/etc/fail2ban`).
    pub root: PathBuf,
}

impl ConfigDir {
    /// New reader rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        ConfigDir { root: root.into() }
    }

    fn read_file(path: &Path) -> Result<Option<String>> {
        match std::fs::read(path) {
            Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io(path, e)),
        }
    }

    /// Read `stem.conf`, `stem.local`, `stem.d/*.conf`, `stem.d/*.local` (relative to `dir`),
    /// following `[INCLUDES]` before/after. Returns `None`-equivalent empty Ini if nothing exists.
    pub fn read_layered(&self, dir: &str, stem: &str) -> Result<Ini> {
        self.read_layered_depth(dir, stem, 0)
    }

    fn read_layered_depth(&self, dir: &str, stem: &str, depth: u32) -> Result<Ini> {
        if depth > 8 {
            return Err(Error::config(format!("include nesting too deep at {stem}")));
        }
        let base = if dir.is_empty() {
            self.root.clone()
        } else {
            self.root.join(dir)
        };
        let mut files = vec![
            base.join(format!("{stem}.conf")),
            base.join(format!("{stem}.local")),
        ];
        let dd = base.join(format!("{stem}.d"));
        if let Ok(rd) = std::fs::read_dir(&dd) {
            let mut extra: Vec<PathBuf> = rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    matches!(
                        p.extension().and_then(|e| e.to_str()),
                        Some("conf") | Some("local")
                    )
                })
                .collect();
            extra.sort_by_key(|p| {
                (
                    p.extension().map(|e| e.to_os_string()),
                    p.file_name().map(|e| e.to_os_string()),
                )
            });
            // all .conf first, then all .local
            files.extend(extra);
        }
        let mut merged = Ini::default();
        for f in files {
            let Some(text) = Self::read_file(&f)? else {
                continue;
            };
            let one = Ini::parse(&text, &f.display().to_string())?;
            let mut before = Vec::new();
            let mut after = Vec::new();
            if let Some(inc) = one.sections.get("INCLUDES") {
                if let Some(b) = inc.get("before") {
                    before = list_names(b);
                }
                if let Some(a) = inc.get("after") {
                    after = list_names(a);
                }
            }
            for b in before {
                merged.merge(self.read_include(dir, &b, depth)?);
            }
            let mut one = one;
            one.sections.remove("INCLUDES");
            merged.merge(one);
            for a in after {
                merged.merge(self.read_include(dir, &a, depth)?);
            }
        }
        Ok(merged)
    }

    fn read_include(&self, dir: &str, name: &str, depth: u32) -> Result<Ini> {
        if let Some(single) = name.strip_suffix(".local") {
            // an explicit `.local` include is exactly that file (plus its own includes)
            let base = if dir.is_empty() {
                self.root.clone()
            } else {
                self.root.join(dir)
            };
            let path = base.join(format!("{single}.local"));
            return match Self::read_file(&path)? {
                Some(t) => Ini::parse(&t, &path.display().to_string()),
                None => Ok(Ini::default()),
            };
        }
        let stem = name
            .strip_suffix(".conf")
            .or_else(|| name.strip_suffix(".local"))
            .unwrap_or(name);
        self.read_layered_depth(dir, stem, depth + 1)
    }

    /// Names (without extension) of `*.conf` files in a subdirectory, sorted.
    pub fn list_names(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.root.join(dir))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".conf").map(str::to_string)
            })
            .collect();
        v.sort();
        v
    }
}

fn list_names(v: &str) -> Vec<String> {
    v.split_whitespace().map(str::to_string).collect()
}

/// Split `name[k=v, k2="v 2"]` into the name and its parameters.
pub fn parse_spec(spec: &str) -> Result<(String, Options)> {
    let spec = spec.trim();
    let Some(open) = spec.find('[') else {
        return Ok((spec.to_string(), Options::new()));
    };
    if !spec.ends_with(']') {
        return Err(Error::config(format!("unbalanced `[` in `{spec}`")));
    }
    let name = spec[..open].trim().to_string();
    let inner = &spec[open + 1..spec.len() - 1];
    let mut opts = Options::new();
    let mut key = String::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_value = false;
    let flush = |k: &mut String, c: &mut String, v: bool, o: &mut Options| {
        if v {
            o.insert(k.trim().to_string(), c.trim().to_string());
        } else if !c.trim().is_empty() {
            o.insert(c.trim().to_string(), String::new());
        }
        k.clear();
        c.clear();
    };
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        match (quote, ch) {
            // `name[a=1][b=2]` (fail2ban's `\]\s*\[` separator): one parameter list
            (None, ']') if chars[i..].iter().find(|c| !c.is_whitespace()) == Some(&'[') => {
                flush(&mut key, &mut cur, in_value, &mut opts);
                in_value = false;
                while chars[i] != '[' {
                    i += 1;
                }
                i += 1;
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => quote = Some(ch),
            (None, '=') if !in_value => {
                key = std::mem::take(&mut cur);
                in_value = true;
            }
            (None, ',') => {
                flush(&mut key, &mut cur, in_value, &mut opts);
                in_value = false;
            }
            (None, c) => cur.push(c),
        }
    }
    flush(&mut key, &mut cur, in_value, &mut opts);
    Ok((name, opts))
}

/// Replace `<name>` tags that name keys of `tags`, repeatedly, innermost first.
pub fn substitute_tags(value: &str, tags: &Options) -> Result<String> {
    let mut v = value.to_string();
    for _ in 0..2000 {
        let mut replaced = false;
        let bytes = v.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'<' {
                let mut j = i + 1;
                while j < bytes.len() && !matches!(bytes[j], b'<' | b'>' | b' ' | b'\n') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'>' && j > i + 1 {
                    let name = &v[i + 1..j];
                    if let Some(rep) = tags.get(name) {
                        if rep.contains(&format!("<{name}>")) {
                            return Err(Error::config(format!("tag `{name}` references itself")));
                        }
                        v = format!("{}{}{}", &v[..i], rep, &v[j + 1..]);
                        replaced = true;
                        break;
                    }
                }
            }
            i += 1;
        }
        if !replaced {
            return Ok(v);
        }
    }
    Err(Error::config(
        "tag substitution did not converge (recursive definition)",
    ))
}

#[cfg(test)]
mod spec_chain_tests {
    use super::parse_spec;

    // fail2ban reads `name[a=1][b=2]` (what `banaction_allports = nftables[type=allports]`
    // yields once `action_` appends its own options) as one parameter list.
    #[test]
    fn chained_bracket_groups_merge() {
        let (name, o) =
            parse_spec(r#"nftables[type=allports][name=recidive, port="0:65535", protocol="tcp"]"#)
                .unwrap();
        assert_eq!(name, "nftables");
        assert_eq!(o.get("type").map(String::as_str), Some("allports"));
        assert_eq!(o.get("name").map(String::as_str), Some("recidive"));
        assert_eq!(o.get("port").map(String::as_str), Some("0:65535"));
        assert_eq!(o.get("protocol").map(String::as_str), Some("tcp"));
    }

    #[test]
    fn chained_groups_with_space_and_later_wins() {
        let (_, o) = parse_spec("x[a=1] [a=2, b=3]").unwrap();
        assert_eq!(o.get("a").map(String::as_str), Some("2"));
        assert_eq!(o.get("b").map(String::as_str), Some("3"));
    }

    #[test]
    fn bracket_inside_quotes_is_kept() {
        let (_, o) = parse_spec(r#"x[a="p][q"]"#).unwrap();
        assert_eq!(o.get("a").map(String::as_str), Some("p][q"));
    }
}
