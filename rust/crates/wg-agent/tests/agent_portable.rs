//! End-to-end on Linux and Windows: run the real `wg-agent`, talk to it on its socket
//! (Linux) or named pipe (Windows), and stop it with a request.

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wg_agent::ipc::request;

const AGENT: &str = env!("CARGO_BIN_EXE_wg-agent");

fn endpoint(tmp: &Path) -> PathBuf {
    if cfg!(windows) {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        PathBuf::from(format!(
            r"\\.\pipe\wg-agent-test-{}-{n}",
            std::process::id()
        ))
    } else {
        tmp.join("run").join("agent.sock")
    }
}

fn spawn(home: &Path, ep: &Path, watch: &Path) -> Child {
    Command::new(AGENT)
        .env("WAREGONE_HOME", home)
        .env("WG_AGENT_SOCKET", ep)
        .args([
            "run",
            "--quiet",
            "--no-scan",
            "--path",
            watch.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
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
fn status_and_stop_over_the_local_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let watch = tmp.path().join("docs");
    std::fs::create_dir_all(&watch).unwrap();
    let ep = endpoint(tmp.path());
    let mut child = spawn(&home, &ep, &watch);

    let end = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Ok(v) = request(&ep, &json!({"cmd": "status"})) {
            break v;
        }
        if Instant::now() > end || child.try_wait().ok().flatten().is_some() {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "agent did not answer: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["canaries"], 2, "{status}");
    let canary = watch.join("!000_waregone_canary.docx");
    assert!(canary.exists());

    // Many requests in a row (each one a new connection).
    for _ in 0..20 {
        let v = request(&ep, &json!({"cmd": "ping"})).unwrap();
        assert_eq!(v["ok"], true);
    }
    let bad = request(&ep, &json!({"cmd": "nope"})).unwrap();
    assert_eq!(bad["ok"], false);

    // A second agent on the same endpoint refuses to start.
    let mut second = spawn(&home, &ep, &watch);
    let st = wait_exit(&mut second, 15).expect("the second agent must exit");
    assert!(!st.success());

    let v = request(&ep, &json!({"cmd": "stop"})).unwrap();
    assert_eq!(v["ok"], true);
    let st = wait_exit(&mut child, 15).unwrap_or_else(|| {
        let _ = child.kill();
        panic!("the agent did not stop")
    });
    assert!(st.success(), "{st:?}");
    assert!(!canary.exists(), "canaries are removed on stop");
    assert!(request(&ep, &json!({"cmd": "ping"})).is_err());
}

/// The windowless program that the Windows login start runs: same agent, no console.
#[test]
fn windowless_agent_runs_and_stops() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let watch = tmp.path().join("docs");
    std::fs::create_dir_all(&watch).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    // wg-agentw has no options: it reads the settings file.
    std::fs::write(
        home.join("agent.json"),
        serde_json::to_string(&json!({"paths": [watch], "scan": false})).unwrap(),
    )
    .unwrap();
    let ep = endpoint(tmp.path());
    let mut child = Command::new(env!("CARGO_BIN_EXE_wg-agentw"))
        .env("WAREGONE_HOME", &home)
        .env("WG_AGENT_SOCKET", &ep)
        .arg("run")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Ok(v) = request(&ep, &json!({"cmd": "status"})) {
            break v;
        }
        if Instant::now() > end || child.try_wait().ok().flatten().is_some() {
            let _ = child.kill();
            let _ = child.wait();
            let log = std::fs::read_to_string(home.join("wg-agentw.log")).unwrap_or_default();
            panic!("wg-agentw did not answer: {log}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["paths"][0], watch.to_str().unwrap(), "{status}");
    request(&ep, &json!({"cmd": "stop"})).unwrap();
    let st = wait_exit(&mut child, 15).unwrap_or_else(|| {
        let _ = child.kill();
        panic!("wg-agentw did not stop")
    });
    assert!(st.success(), "{st:?}");
}
