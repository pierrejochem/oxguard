//! The literal pre-check must never change what a regex finds: run every regex of every stock
//! filter over every sample log line, with and without it.

use oxguard_core::failregex::FailRegex;
use oxguard_core::filter::FilterDef;
use oxguard_core::ini::{ConfigDir, Options};
use std::path::{Path, PathBuf};

fn collect_lines(dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p: PathBuf = e.path();
        if p.is_dir() {
            collect_lines(&p, out);
        } else if let Ok(b) = std::fs::read(&p) {
            out.extend(
                String::from_utf8_lossy(&b)
                    .lines()
                    .filter(|l| !l.starts_with('#'))
                    .map(str::to_string),
            );
        }
    }
}

#[test]
fn prefilter_never_changes_a_result() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cfg = ConfigDir::new(root.join("config"));
    let mut lines = Vec::new();
    collect_lines(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/logs"),
        &mut lines,
    );
    assert!(lines.len() > 1000, "sample logs are there");
    let (mut regexes, mut filtered, mut checks) = (0, 0, 0u64);
    for e in std::fs::read_dir(root.join("config/filter.d"))
        .unwrap()
        .flatten()
    {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("conf") {
            continue;
        }
        let name = p.file_stem().unwrap().to_string_lossy().into_owned();
        let Ok(def) = FilterDef::load(&cfg, &name, &Options::new()) else {
            continue;
        };
        let all = def
            .failregex
            .iter()
            .chain(def.ignoreregex.iter())
            .chain(def.prefregex.iter());
        for raw in all {
            for multiline in [false, true] {
                let Ok(re) = FailRegex::with_multiline(raw, true, multiline) else {
                    continue;
                };
                regexes += 1;
                filtered += usize::from(re.required().is_some());
                for l in &lines {
                    checks += 1;
                    let a = re.search(l).map(|h| (h.start, h.end, h.groups));
                    let b = re.search_unfiltered(l).map(|h| (h.start, h.end, h.groups));
                    assert_eq!(a, b, "filter {name}, regex {raw:?}, line {l:?}");
                }
            }
        }
    }
    println!("{filtered} of {regexes} regexes have a pre-check; {checks} comparisons agree");
    assert!(
        filtered * 2 > regexes,
        "the pre-check applies to most regexes"
    );
}
