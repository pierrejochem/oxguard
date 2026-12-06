//! Differential parity: fail2ban's own `failJSON`-annotated sample logs
//! replayed through the stock `filter.d` definitions using the Rust engine.

use chrono::{Local, NaiveDateTime, TimeZone};
use oxguard_core::filter::{Filter, FilterDef, Outcome, UseDns};
use oxguard_core::ini::{ConfigDir, Options};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// 2005-08-14 12:00:00 UTC, the clock fail2ban's sample tests pretend it is.
const NOW: i64 = 1_124_013_600;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn param_sets(first_line: &str) -> Vec<Options> {
    let Some(j) = first_line.strip_prefix("# filterOptions:") else {
        return vec![Options::new()];
    };
    let v: Value = serde_json::from_str(j.trim()).unwrap_or(Value::Null);
    let list = match v {
        Value::Array(a) => a,
        Value::Object(_) => vec![v],
        _ => vec![Value::Object(Default::default())],
    };
    list.iter()
        .map(|o| {
            o.as_object()
                .map(|m| {
                    m.iter()
                        .filter(|(k, _)| !k.contains('.'))
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                v.as_str()
                                    .map(str::to_string)
                                    .unwrap_or_else(|| v.to_string()),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect()
}

/// Evaluate the tiny constraint language of failJSON (`opts.get('k') == 'v'`, `name == 'x'`, `!=`).
fn constraint_holds(c: &str, name: &str, opts: &Options) -> bool {
    let (lhs, op, rhs) = if let Some((l, r)) = c.split_once("!=") {
        (l.trim(), false, r.trim())
    } else if let Some((l, r)) = c.split_once("==") {
        (l.trim(), true, r.trim())
    } else {
        return true;
    };
    let rhs = rhs.trim_matches(|ch| ch == '\'' || ch == '"');
    let actual: Option<String> = if lhs == "name" {
        Some(name.to_string())
    } else if let Some(k) = lhs
        .strip_prefix("opts.get(")
        .and_then(|x| x.strip_suffix(')'))
    {
        opts.get(k.trim_matches(|ch| ch == '\'' || ch == '"'))
            .cloned()
    } else {
        return true;
    };
    (actual.as_deref() == Some(rhs)) == op
}

fn iso_epoch(s: &str) -> Option<i64> {
    let n = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").ok()?;
    Some(Local.from_local_datetime(&n).earliest()?.timestamp())
}

struct Stats {
    total: usize,
    ok: usize,
    failures: Vec<String>,
}

type Segment<'a> = (Vec<Options>, Vec<(usize, &'a str)>);

fn run_file(cfg: &ConfigDir, path: &Path, name: &str, st: &mut Stats) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    // a `# filterOptions:` line applies to the lines after it, up to the next such line
    let mut segments: Vec<Segment> = vec![(vec![Options::new()], vec![])];
    for (n, line) in text.lines().enumerate() {
        if line.starts_with("# filterOptions:") {
            segments.push((param_sets(line), vec![]));
        } else if let Some(seg) = segments.last_mut() {
            seg.1.push((n, line));
        }
    }
    for (sets, lines) in segments {
        for params in sets {
            run_segment(cfg, name, &params, &lines, st);
        }
    }
}

fn run_segment(
    cfg: &ConfigDir,
    name: &str,
    params: &Options,
    lines: &[(usize, &str)],
    st: &mut Stats,
) {
    {
        let def = match FilterDef::load(cfg, name, params) {
            Ok(d) => d,
            Err(e) => {
                // some sample logs belong to filters that only exist in fail2ban's test suite
                if cfg
                    .root
                    .join("filter.d")
                    .join(format!("{name}.conf"))
                    .exists()
                {
                    st.failures.push(format!("{name}: cannot load filter: {e}"));
                }
                return;
            }
        };
        let mut filter = match Filter::compile(def, UseDns::Raw) {
            Ok(f) => f,
            Err(e) => {
                st.failures.push(format!("{name}: cannot compile: {e}"));
                return;
            }
        };
        let mut expect: Option<Value> = None;
        for &(n, line) in lines {
            if let Some(j) = line.strip_prefix("# failJSON:") {
                expect = serde_json::from_str(j.trim()).ok();
                continue;
            }
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let Some(exp) = expect.take() else {
                // unannotated lines still feed multi-line state
                filter.process_line(line, NOW);
                continue;
            };
            let prefixed;
            let line = match params.get("test.prefix-line") {
                Some(p) => {
                    prefixed = format!("{p}{line}");
                    prefixed.as_str()
                }
                None => line,
            };
            if let Some(c) = exp["constraint"].as_str() {
                if !constraint_holds(c, name, params) {
                    filter.process_line(line, NOW);
                    continue;
                }
            }
            st.total += 1;
            let out = if params.get("logtype").is_some_and(|t| t == "journal")
                && exp.get("time").is_none()
            {
                // journal entries arrive with their own timestamp, so nothing is detected in the text
                filter.process_line_at(line, NOW as f64, NOW)
            } else {
                filter.process_line(line, NOW)
            };
            let want_match = exp["match"].as_bool().unwrap_or(false);
            let mut problem = None;
            match (&out, want_match) {
                (Outcome::Failure(f), true) => {
                    if let Some(h) = exp["host"].as_str() {
                        if f.id != h && f.groups.get("ip4").map(String::as_str) != Some(h) {
                            problem = Some(format!("host {} != {}", f.id, h));
                        }
                    }
                    if let (Some(t), None) = (exp["time"].as_str().and_then(iso_epoch), &problem) {
                        if (f.time - t as f64).abs() > 1.5 {
                            problem = Some(format!("time {} != {}", f.time, t));
                        }
                    }
                    if let (Some(u), None) = (exp["user"].as_str(), &problem) {
                        if f.groups.get("user").map(String::as_str) != Some(u) {
                            problem = Some(format!("user {:?} != {u}", f.groups.get("user")));
                        }
                    }
                }
                (Outcome::Failure(f), false) if f.nofail => {}
                (Outcome::Failure(_), false) => problem = Some("matched but should not".into()),
                (_, true) => problem = Some(format!("no match ({out:?})")),
                (_, false) => {}
            }
            match problem {
                None => st.ok += 1,
                Some(p) => st
                    .failures
                    .push(format!("{name}:{} {p}\n    {line}", n + 1)),
            }
        }
    }
}

#[test]
fn replay_fail2ban_samples() {
    // fail2ban expects its sample times in this zone; fixed so the result does not depend on the host
    std::env::set_var("TZ", "Europe/Zurich");
    let cfg = ConfigDir::new(root().join("config"));
    let logs = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/logs");
    let mut st = Stats {
        total: 0,
        ok: 0,
        failures: vec![],
    };
    let mut names: Vec<_> = std::fs::read_dir(&logs)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        run_file(&cfg, &logs.join(&name), &name, &mut st);
    }
    let pct = 100.0 * st.ok as f64 / st.total.max(1) as f64;
    println!("sample parity: {}/{} lines ({pct:.1}%)", st.ok, st.total);
    for f in st.failures.iter().take(100000) {
        println!("FAIL {f}");
    }
    println!("failure count: {}", st.failures.len());
    let min: f64 = std::env::var("OXGUARD_MIN_PARITY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(99.0);
    assert!(pct >= min, "parity {pct:.1}% below required {min}%");
}
