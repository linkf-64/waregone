//! Root-only tests of the eBPF sensor. They load real eBPF programs into the kernel.
//!
//! They are ignored by default. Run them as root (see docs/sensor-linux.md):
//!
//!   scripts/build-ebpf.sh
//!   scripts/test-ebpf-root.sh
#![cfg(all(feature = "ebpf", target_os = "linux"))]

use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wg_guard::sensor::{start_ebpf, FileOp, SensorEvent};
use wg_guard::{Guard, GuardConfig, GuardEvent, Mode};

const SIM: &str = env!("CARGO_BIN_EXE_fake-ransom");

fn need_root() {
    // SAFETY: geteuid has no arguments and cannot fail.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "this test needs root (run it with sudo)"
    );
}

#[test]
#[ignore = "needs root and the eBPF object (scripts/test-ebpf-root.sh)"]
fn sensor_reports_the_real_pid_and_name() {
    need_root();
    let handle = start_ebpf().unwrap_or_else(|e| panic!("sensor did not start: {e}"));
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("victim.doc");
    let script = format!(
        "echo data > '{f}'; mv '{f}' '{f}.locked'; rm '{f}.locked'",
        f = file.display()
    );
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(script)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (mut open, mut rename, mut unlink) = (None, None, None);
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end && (open.is_none() || rename.is_none() || unlink.is_none()) {
        let Ok(mut ev) = handle.rx.recv_timeout(Duration::from_millis(200)) else {
            continue;
        };
        // `mv` and `rm` are child processes of the shell with their own pid, so select
        // the events by folder. The test uses absolute paths only.
        if ev.is_relative() || !ev.path.starts_with(dir.path().to_str().unwrap()) {
            continue;
        }
        let _ = ev.resolve(None);
        match ev.op {
            FileOp::OpenWrite { .. } if ev.path.ends_with("victim.doc") => open = Some(ev),
            FileOp::Rename => rename = Some(ev),
            FileOp::Unlink => unlink = Some(ev),
            _ => {}
        }
    }
    let _ = child.wait();
    let open: SensorEvent = open.expect("no open-for-write event");
    assert_eq!((open.pid, open.comm.as_str()), (pid, "sh"));
    let rename = rename.expect("no rename event");
    assert_eq!(rename.comm, "mv");
    assert!(rename.path.ends_with("victim.doc"), "{rename:?}");
    assert!(
        rename
            .path2
            .as_deref()
            .unwrap()
            .ends_with("victim.doc.locked"),
        "{rename:?}"
    );
    let unlink = unlink.expect("no unlink event");
    assert_eq!(unlink.comm, "rm");
    assert!(unlink.path.ends_with("victim.doc.locked"), "{unlink:?}");
}

#[test]
#[ignore = "needs root and the eBPF object (scripts/test-ebpf-root.sh)"]
fn guard_names_the_attacking_process() {
    need_root();
    let home = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    let sb = base.path().join("sandbox");
    assert!(Command::new(SIM)
        .args(["prepare", sb.to_str().unwrap(), "--files", "40"])
        .status()
        .unwrap()
        .success());
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let cfg = GuardConfig {
        paths: vec![sb.clone()],
        canaries: true,
        response: Mode::Alert,
        manifest: Some(home.path().join("canaries.json")),
        debounce: Duration::from_millis(100),
        ebpf: true,
        ..GuardConfig::default()
    };
    let mut guard = Guard::start(
        cfg,
        None,
        Arc::new(move |e: GuardEvent| {
            let _ = tx.lock().unwrap().send(e);
        }),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let mut child = Command::new(SIM)
        .args([
            "attack",
            sb.to_str().unwrap(),
            "--delay-ms",
            "5",
            "--linger",
            "0",
        ])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut got: Vec<GuardEvent> = Vec::new();
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end
        && !got
            .iter()
            .any(|e| e.kind == "mass_encryption" || e.kind == "canary_touched")
    {
        if let Ok(e) = rx.recv_timeout(Duration::from_millis(100)) {
            got.push(e);
        }
    }
    let _ = child.wait();
    guard.stop();
    assert!(
        got.iter()
            .any(|e| e.kind == "info" && e.detail.starts_with("eBPF sensor active")),
        "sensor did not start: {got:#?}"
    );
    let alert = got
        .iter()
        .find(|e| e.kind == "mass_encryption" || e.kind == "canary_touched")
        .unwrap_or_else(|| panic!("no alert: {got:#?}"));
    assert_eq!(alert.pid, Some(pid), "{alert:#?}");
    assert_eq!(alert.process.as_deref(), Some("fake-ransom"));
    assert!(alert.detail.contains("kernel_event"), "{}", alert.detail);
}
