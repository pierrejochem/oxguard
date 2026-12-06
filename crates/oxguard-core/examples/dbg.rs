//! Debug helper: `cargo run --example dbg -- <filter> '<log line>'`.
use oxguard_core::filter::{Filter, FilterDef, UseDns};
use oxguard_core::ini::{ConfigDir, Options};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let cfg = ConfigDir::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config"));
    let mut opts = Options::new();
    for kv in std::env::var("DBG_OPTS")
        .unwrap_or_default()
        .split(";;")
        .filter(|x| !x.is_empty())
    {
        if let Some((k, v)) = kv.split_once('=') {
            opts.insert(k.to_string(), v.to_string());
        }
    }
    let def = FilterDef::load(&cfg, &a[1], &opts).unwrap();
    println!("PREF: {:?}", def.prefregex);
    for f in def.failregex.iter().take(1) {
        println!("FAIL: {f}");
    }
    if let Some(p) = &def.prefregex {
        let r = oxguard_core::failregex::FailRegex::new(p, false).unwrap();
        let stripped = " digital-mlhhyiqscv sshd[13709]: error: PAM: Authentication failure for myhlj1374 from 192.030.0.6";
        println!(
            "pref on stripped: {:?}",
            r.search(stripped).map(|h| h.groups)
        );
    }
    for (i, p) in def.failregex.iter().enumerate() {
        match oxguard_core::failregex::FailRegex::new(p, false) {
            Ok(r) => {
                if let Some(h) = r.search("Authentication failure for myhlj1374 from 192.030.0.6") {
                    println!("regex #{i} matches: {:?}", h.groups);
                }
            }
            Err(e) => println!("regex #{i} compile error: {e}"),
        }
    }
    let mut dd = oxguard_core::date::DateDetector::with_defaults();
    let line = a[2].as_str();
    println!("date: {:?}", dd.detect(line, 1_124_013_600));
    println!("datepattern: {:?}", def.datepattern);
    if let Some(dp) = &def.datepattern {
        let mut d2 = oxguard_core::date::DateDetector::with_pattern(dp).unwrap();
        println!("date2: {:?}", d2.detect(line, 1_124_013_600));
    }
    let mut f = Filter::compile(def, UseDns::No).unwrap();
    for l in &a[2..] {
        println!("{:?}", f.process_line(l, 1_124_013_600));
    }
}

#[allow(dead_code)]
fn unused() {}
