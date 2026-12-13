//! Stopping the daemon must run `actionstop`, or firewall rules pile up and bans outlive it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "shutdown-test-token-0123456789";

fn config(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxg-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("filter.d")).unwrap();
    std::fs::create_dir_all(dir.join("action.d")).unwrap();
    let d = dir.display();
    let put = |file: &str, text: String| std::fs::write(dir.join(file), text).unwrap();
    put("fail2ban.conf", "[Definition]\ndbfile = :memory:\n".into());
    put(
        "jail.conf",
        format!("[t]\nenabled = true\nfilter = t\nbackend = polling\nlogpath = {d}/x.log\naction = mark\n"),
    );
    put(
        "filter.d/t.conf",
        "[Definition]\nfailregex = fail from <HOST>\n".into(),
    );
    put(
        "action.d/mark.conf",
        format!("[Definition]\nactionstart = touch {d}/started\nactionstop = touch {d}/stopped\n"),
    );
    put("x.log", String::new());
    dir
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start(dir: &Path) -> (Child, u16) {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(env!("CARGO_BIN_EXE_oxguard"))
        .arg("-c")
        .arg(dir)
        .args([
            "run",
            "--no-socket",
            "--listen",
            &format!("127.0.0.1:{port}"),
        ])
        .env("OXGUARD_TOKEN", TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("actionstart", || dir.join("started").exists());
    wait_for("the dashboard", || {
        TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    // the signal handlers are installed right after the listener
    std::thread::sleep(Duration::from_millis(300));
    (child, port)
}

fn signal(child: &Child, name: &str) {
    let ok = Command::new("kill")
        .args([format!("-{name}"), child.id().to_string()])
        .status()
        .unwrap();
    assert!(ok.success());
}

fn assert_stops_cleanly(mut child: Child, dir: &Path) {
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            panic!("still running 10s after the signal");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "exit status {status}");
    assert!(dir.join("stopped").exists(), "actionstop did not run");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sigterm_runs_actionstop() {
    let dir = config("term");
    let (child, _) = start(&dir);
    signal(&child, "TERM");
    assert_stops_cleanly(child, &dir);
}

#[test]
fn an_open_live_feed_does_not_block_shutdown() {
    let dir = config("sse");
    let (child, port) = start(&dir);
    let mut feed = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        feed,
        "GET /api/v1/events HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
    )
    .unwrap();
    let mut head = [0u8; 12];
    feed.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    signal(&child, "INT");
    assert_stops_cleanly(child, &dir);
    drop(feed);
}
