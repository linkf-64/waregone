//! End-to-end: the real guard watches a sandbox while `fake-ransom` attacks it.

use std::path::Path;
use std::process::{Child, Command};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wg_guard::{Guard, GuardConfig, GuardEvent, Mode};

const SIM: &str = env!("CARGO_BIN_EXE_fake-ransom");

fn prepare(files: usize) -> (tempfile::TempDir, std::path::PathBuf) {
    let base = tempfile::tempdir().unwrap();
    let sb = base.path().join("sandbox");
    let ok = Command::new(SIM)
        .args([
            "prepare",
            sb.to_str().unwrap(),
            "--files",
            &files.to_string(),
        ])
        .status()
        .unwrap();
    assert!(ok.success());
    (base, sb)
}

fn start(
    sb: &Path,
    home: &Path,
    canaries: bool,
    response: Mode,
) -> (Guard, mpsc::Receiver<GuardEvent>) {
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let cfg = GuardConfig {
        paths: vec![sb.to_path_buf()],
        canaries,
        response,
        manifest: Some(home.join("canaries.json")),
        debounce: Duration::from_millis(100),
        ..GuardConfig::default()
    };
    let g = Guard::start(
        cfg,
        None,
        Arc::new(move |e| {
            let _ = tx.lock().unwrap().send(e);
        }),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300)); // let the watcher settle
    (g, rx)
}

fn attack(sb: &Path, linger: u64) -> Child {
    Command::new(SIM)
        .args([
            "attack",
            sb.to_str().unwrap(),
            "--delay-ms",
            "5",
            "--linger",
            &linger.to_string(),
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

fn collect(
    rx: &mpsc::Receiver<GuardEvent>,
    secs: u64,
    done: impl Fn(&[GuardEvent]) -> bool,
) -> Vec<GuardEvent> {
    let end = Instant::now() + Duration::from_secs(secs);
    let mut got = Vec::new();
    while Instant::now() < end && !done(&got) {
        if let Ok(e) = rx.recv_timeout(Duration::from_millis(100)) {
            got.push(e);
        }
    }
    got
}

#[test]
fn mass_encryption_is_detected() {
    let home = tempfile::tempdir().unwrap();
    let (_base, sb) = prepare(40);
    let (mut g, rx) = start(&sb, home.path(), false, Mode::Alert);
    let mut child = attack(&sb, 0);
    let got = collect(&rx, 20, |ev| ev.iter().any(|e| e.kind == "mass_encryption"));
    let _ = child.wait();
    g.stop();
    let me = got
        .iter()
        .find(|e| e.kind == "mass_encryption")
        .unwrap_or_else(|| panic!("no detection: {got:#?}"));
    assert!(
        me.detail.starts_with("Possible mass encryption: score"),
        "{}",
        me.detail
    );
    assert!(
        me.detail.contains(".locked") || me.detail.contains("high-entropy"),
        "{}",
        me.detail
    );
    assert_eq!(me.action, "alerted");
}

#[cfg(target_os = "linux")]
#[test]
fn canary_touch_suspends_the_attacker() {
    let home = tempfile::tempdir().unwrap();
    let (_base, sb) = prepare(40);
    let (mut g, rx) = start(&sb, home.path(), true, Mode::Suspend);
    assert_eq!(g.canary_paths.len(), 2);
    let mut child = attack(&sb, 20);
    let pid = child.id();
    let got = collect(&rx, 20, |ev| {
        ev.iter().any(|e| e.action == "process_suspended")
    });
    let _ = child.kill(); // SIGKILL also ends a stopped process
    let _ = child.wait();
    g.stop();
    assert!(got.iter().any(|e| e.kind == "canary_touched"), "{got:#?}");
    let sus = got
        .iter()
        .find(|e| e.action == "process_suspended")
        .unwrap_or_else(|| panic!("not suspended: {got:#?}"));
    assert_eq!(sus.pid, Some(pid), "{sus:#?}");
    assert_eq!(sus.process.as_deref(), Some("fake-ransom"));
    // How many files did the attacker reach before it was stopped?
    let locked = std::fs::read_dir(&sb)
        .unwrap()
        .flatten()
        .filter(|e| e.path().to_string_lossy().ends_with(".locked"))
        .count();
    assert!(
        locked < 42,
        "the attack was stopped early ({locked} of 42 files)"
    );
}

#[test]
fn canaries_are_removed_on_stop_and_edits_do_not_alert() {
    let home = tempfile::tempdir().unwrap();
    let (_base, sb) = prepare(3);
    let (mut g, rx) = start(&sb, home.path(), true, Mode::Alert);
    let canaries = g.canary_paths.clone();
    assert!(canaries.iter().all(|p| p.exists()));
    // Normal work: edit a few text files.
    for i in 0..3 {
        std::fs::write(
            sb.join(format!("report_{i:03}.txt")),
            format!("edited {i}\n"),
        )
        .unwrap();
    }
    let got = collect(&rx, 3, |_| false);
    g.stop();
    assert!(
        got.iter().all(|e| e.kind == "info"),
        "no alerts for normal edits: {got:#?}"
    );
    assert!(canaries.iter().all(|p| !p.exists()), "canaries removed");
}

/// Drop the EICAR test file into a watched sandbox; return the malware event.
fn drop_eicar(
    quarantine: Option<std::path::PathBuf>,
) -> (GuardEvent, tempfile::TempDir, std::path::PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let (base, sb) = prepare(1);
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let scanner = wg_core::Scanner::load(&wg_core::Options {
        user_signatures: false,
        allowlist: false,
        ..Default::default()
    })
    .unwrap();
    let cfg = GuardConfig {
        paths: vec![sb.clone()],
        canaries: false,
        manifest: Some(home.path().join("c.json")),
        debounce: Duration::from_millis(100),
        quarantine,
        ..GuardConfig::default()
    };
    let mut g = Guard::start(
        cfg,
        Some(Arc::new(scanner)),
        Arc::new(move |e| {
            let _ = tx.lock().unwrap().send(e);
        }),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut eicar = String::from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
    eicar.push_str("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    std::fs::write(sb.join("download.com"), eicar).unwrap();
    let got = collect(&rx, 10, |ev| ev.iter().any(|e| e.kind == "malware"));
    g.stop();
    let m = got
        .into_iter()
        .find(|e| e.kind == "malware")
        .expect("a malware event");
    (m, base, sb)
}

#[test]
fn malware_drop_is_scanned() {
    let (m, _base, sb) = drop_eicar(None);
    assert!(
        m.detail.contains("Known-bad hash: EICAR-Test-File"),
        "{}",
        m.detail
    );
    assert_eq!(m.action, "alerted");
    assert!(sb.join("download.com").exists());
}

#[test]
fn malware_drop_is_quarantined() {
    let vault_dir = tempfile::tempdir().unwrap();
    let vault = vault_dir.path().join("vault");
    let (m, _base, sb) = drop_eicar(Some(vault.clone()));
    assert_eq!(m.action, "quarantined", "{}", m.detail);
    assert!(m.detail.contains("-> quarantined as "), "{}", m.detail);
    assert!(!sb.join("download.com").exists());
    let q = wg_core::quarantine::Quarantine::open(&vault).unwrap();
    let items = q.list().unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].original_path.ends_with("download.com"));
    assert!(m.detail.ends_with(&items[0].id));
}
