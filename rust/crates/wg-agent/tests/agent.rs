//! End-to-end: run the real `wg-agent` binary and talk to it on its socket.
#![cfg(unix)]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use wg_agent::ipc::request;

const AGENT: &str = env!("CARGO_BIN_EXE_wg-agent");

struct Env {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    sock: PathBuf,
    watch: PathBuf,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let watch = tmp.path().join("docs");
    std::fs::create_dir_all(&watch).unwrap();
    std::fs::write(watch.join("a.txt"), "hello").unwrap();
    Env {
        sock: tmp.path().join("run").join("agent.sock"),
        home,
        watch,
        _tmp: tmp,
    }
}

fn cmd(e: &Env) -> Command {
    let mut c = Command::new(AGENT);
    c.env("WAREGONE_HOME", &e.home)
        .env("WG_AGENT_SOCKET", &e.sock);
    c
}

fn start(e: &Env) -> Child {
    let mut child = cmd(e)
        .args([
            "run",
            "--quiet",
            "--no-scan",
            "--path",
            e.watch.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if request(&e.sock, &json!({"cmd": "ping"})).is_ok() {
            return child;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("agent did not start");
}

fn wait_exit(child: &mut Child, secs: u64) -> Option<std::process::ExitStatus> {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if let Ok(Some(s)) = child.try_wait() {
            return Some(s);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
fn status_alerts_and_stop() {
    let e = env();
    let mut child = start(&e);

    // Permissions of the socket and its folder.
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&e.sock), 0o600);
    assert_eq!(mode(e.sock.parent().unwrap()), 0o700);

    let st = request(&e.sock, &json!({"cmd": "status"})).unwrap();
    assert_eq!(st["ok"], true);
    assert_eq!(st["canaries"], 2);
    assert_eq!(st["paths"][0], e.watch.to_str().unwrap());
    let canary = e.watch.join("!000_waregone_canary.docx");
    assert!(canary.exists());

    // A second agent on the same socket is refused.
    let out = cmd(&e)
        .args([
            "run",
            "--quiet",
            "--no-scan",
            "--path",
            e.watch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));

    // Touch the canary: the agent records an alert.
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write(&canary, b"encrypted by a test").unwrap();
    let mut alerts = Vec::new();
    for _ in 0..100 {
        let v = request(&e.sock, &json!({"cmd": "alerts", "after": 0})).unwrap();
        alerts = v["events"].as_array().cloned().unwrap();
        if !alerts.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let a = alerts
        .iter()
        .find(|a| a["kind"] == "canary_touched")
        .unwrap_or_else(|| panic!("{alerts:#?}"));
    let seq = a["seq"].as_u64().unwrap();
    assert!(seq >= 1);
    let none = request(&e.sock, &json!({"cmd": "alerts", "after": seq})).unwrap();
    assert!(none["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["seq"].as_u64().unwrap() > seq));
    let st = request(&e.sock, &json!({"cmd": "status"})).unwrap();
    assert!(st["alerts_total"].as_u64().unwrap() >= 1);
    assert_eq!(st["last_alert"]["kind"], "canary_touched");

    // The CLI client shows the same.
    let out = cmd(&e).args(["status"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("The agent is running"));

    // Bad requests get an error, not a crash.
    let bad = request(&e.sock, &json!({"cmd": "nope"})).unwrap();
    assert_eq!(bad["ok"], false);
    let mut s = UnixStream::connect(&e.sock).unwrap();
    writeln!(s, "{{not json").unwrap();
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).unwrap();
    assert!(line.contains("bad JSON"));
    let mut s = UnixStream::connect(&e.sock).unwrap();
    let _ = s.write_all(&vec![b'x'; 70 * 1024]);
    let mut line = String::new();
    let _ = BufReader::new(&s).read_line(&mut line);
    assert!(line.contains("too large"), "{line}");

    // Events also go to events.log.
    let log = std::fs::read_to_string(e.home.join("events.log")).unwrap();
    assert!(log.contains("canary_touched"));

    // Stop through the socket: the process ends, canaries and socket are removed.
    let out = cmd(&e).args(["stop"]).output().unwrap();
    assert!(out.status.success());
    let status = wait_exit(&mut child, 10).expect("agent exited");
    assert!(status.success());
    assert!(!e.watch.join("~zzz_waregone_canary.pdf").exists());
    assert!(!e.sock.exists());
    let out = cmd(&e).args(["status"]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn sigterm_removes_canaries() {
    let e = env();
    let mut child = start(&e);
    let c1 = e.watch.join("!000_waregone_canary.docx");
    assert!(c1.exists());
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = wait_exit(&mut child, 10).expect("agent exited on SIGTERM");
    assert!(status.success());
    assert!(!c1.exists());
    assert!(!e.sock.exists());
}

#[test]
fn stale_socket_is_replaced() {
    let e = env();
    std::fs::create_dir_all(e.sock.parent().unwrap()).unwrap();
    std::fs::write(&e.sock, b"").unwrap(); // a leftover file, nobody listens
    let mut child = start(&e);
    assert_eq!(
        request(&e.sock, &json!({"cmd": "ping"})).unwrap()["ok"],
        true
    );
    let _ = request(&e.sock, &json!({"cmd": "stop"}));
    wait_exit(&mut child, 10).expect("exit");
}

#[test]
fn service_unit_print() {
    let e = env();
    let out = cmd(&e).args(["service", "print"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ExecStart=") && text.contains(" run\n"));
    let _: Value = json!(null);
}
