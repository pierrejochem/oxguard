//! Follow log files (polling, rotation aware) and the systemd journal.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};
use tokio::sync::{mpsc, watch};

/// Expand `*`/`?` in the last path component (no shell involved).
pub fn expand_glob(pattern: &str) -> Vec<PathBuf> {
    let p = Path::new(pattern);
    let (Some(dir), Some(file)) = (p.parent(), p.file_name().and_then(|f| f.to_str())) else {
        return vec![p.to_path_buf()];
    };
    if !file.contains(['*', '?']) {
        return vec![p.to_path_buf()];
    }
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| glob_match(file, &e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

fn glob_match(pat: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pat.chars().collect(), name.chars().collect());
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some('?') => !n.is_empty() && go(&p[1..], &n[1..]),
            Some(c) => n.first() == Some(c) && go(&p[1..], &n[1..]),
        }
    }
    go(&p, &n)
}

/// Follow `path` from its current end, sending each new line, until `stop` flips.
pub async fn follow_file(path: PathBuf, tx: mpsc::Sender<String>, mut stop: watch::Receiver<bool>) {
    let mut pos: Option<u64> = None;
    let mut ino: Option<u64> = None;
    let mut partial: Vec<u8> = Vec::new();
    loop {
        if *stop.borrow() {
            return;
        }
        if let Ok(meta) = tokio::fs::metadata(&path).await {
            let rotated = ino.is_some_and(|i| i != meta.ino());
            let truncated = pos.is_some_and(|p| meta.len() < p);
            if rotated || truncated {
                pos = Some(0);
                partial.clear();
            }
            ino = Some(meta.ino());
            let start = *pos.get_or_insert(meta.len());
            if meta.len() > start {
                if let Ok(mut f) = tokio::fs::File::open(&path).await {
                    if f.seek(std::io::SeekFrom::Start(start)).await.is_ok() {
                        let mut buf = Vec::new();
                        let mut limited = (&mut f).take(8 * 1024 * 1024);
                        if let Ok(n) = limited.read_to_end(&mut buf).await {
                            pos = Some(start + n as u64);
                            partial.extend_from_slice(&buf);
                            while let Some(i) = partial.iter().position(|b| *b == b'\n') {
                                let line: Vec<u8> = partial.drain(..=i).collect();
                                let text =
                                    String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
                                if tx.send(text).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
            _ = stop.changed() => {}
        }
    }
}

/// Follow the systemd journal, optionally restricted by match expressions. The journal files are
/// read natively; only when that is impossible (no readable journal directory, say) does it fall
/// back to running `journalctl -f`.
pub async fn follow_journal(
    matches: Option<String>,
    tx: mpsc::Sender<String>,
    stop: watch::Receiver<bool>,
) {
    if let Err(e) = crate::journal::follow(None, matches.clone(), tx.clone(), stop.clone()).await {
        eprintln!("journal: cannot read the journal natively ({e}); using journalctl");
        follow_journalctl(matches, tx, stop).await;
    }
}

/// Follow the systemd journal via `journalctl`.
async fn follow_journalctl(
    matches: Option<String>,
    tx: mpsc::Sender<String>,
    mut stop: watch::Receiver<bool>,
) {
    let mut cmd = tokio::process::Command::new("journalctl");
    cmd.args(["-f", "-n", "0", "-o", "short-iso", "--no-pager"]);
    if let Some(m) = matches {
        cmd.args(
            m.split_whitespace()
                .filter(|a| a.contains('=') || *a == "+"),
        );
    }
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let Ok(mut child) = cmd.spawn() else { return };
    let Some(out) = child.stdout.take() else {
        return;
    };
    let mut lines = BufReader::new(out).lines();
    loop {
        tokio::select! {
            l = lines.next_line() => match l {
                Ok(Some(l)) => { if tx.send(l).await.is_err() { return; } }
                _ => return,
            },
            _ = stop.changed() => { let _ = child.kill().await; return; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob_match("*.log", "auth.log"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("*.log", "auth.log.1"));
    }

    #[tokio::test]
    async fn follows_appends_and_rotation() {
        let dir = std::env::temp_dir().join(format!("oxg-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.log");
        std::fs::write(&f, "old\n").unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = watch::channel(false);
        let h = tokio::spawn(follow_file(f.clone(), tx, stop_rx));
        tokio::time::sleep(Duration::from_millis(500)).await;
        {
            use std::io::Write;
            let mut w = std::fs::OpenOptions::new().append(true).open(&f).unwrap();
            w.write_all(b"one\ntw").unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            w.write_all(b"o\n").unwrap();
        }
        assert_eq!(rx.recv().await.unwrap(), "one");
        assert_eq!(rx.recv().await.unwrap(), "two");
        std::fs::remove_file(&f).unwrap();
        std::fs::write(&f, "three\n").unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap(),
            "three"
        );
        stop_tx.send(true).unwrap();
        h.await.unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
