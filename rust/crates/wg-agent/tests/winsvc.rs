//! Windows only: install the real service, start it, ask it, stop it, remove it.
//!
//! The test changes the machine (it makes a service, a folder in Program Files and one in
//! ProgramData), and it needs administrator rights. So it is `#[ignore]`: a normal
//! `cargo test` skips it. CI runs it on windows-latest (an administrator account) with
//!
//!   cargo test -p wg-agent --test winsvc -- --ignored --test-threads=1
#![cfg(windows)]

use serde_json::json;
use std::path::PathBuf;
use std::process::{Command, Output};
use wg_agent::ipc::{request, system_socket_path};
use wg_agent::service::{SERVICE_EXE, SERVICE_NAME};

const AGENT: &str = env!("CARGO_BIN_EXE_wg-agent");

fn agent(args: &[&str]) -> Output {
    Command::new(AGENT)
        .args(args)
        .output()
        .expect("run wg-agent")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn program_data() -> PathBuf {
    wg_agent::winsvc::data_dir()
}

/// Removes a folder when the test ends.
struct RemoveDir(PathBuf);

impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Removes the service when the test ends, also after a failed assert.
struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = agent(&["service", "uninstall", "--system"]);
        let _ = std::fs::remove_dir_all(program_data());
    }
}

#[test]
#[ignore = "changes the machine: needs administrator rights (run in CI)"]
fn service_install_run_stop_uninstall() {
    // Start from a clean machine.
    let _ = agent(&["service", "uninstall", "--system"]);
    let _ = std::fs::remove_dir_all(program_data());

    // A test profile with a Documents folder, so the service has a folder to watch
    // (the CI account may have none). Removed at the end.
    let users = wg_agent::service::users_dir(std::env::var_os("SystemDrive").as_deref());
    let profile = users.join(format!("wg-test-{}", std::process::id()));
    std::fs::create_dir_all(profile.join("Documents")).unwrap();
    let _profile_guard = RemoveDir(profile.clone());
    let _cleanup = Cleanup;

    // A folder that a user planted before the install: install must move it away, not
    // reuse it.
    let data = program_data();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("planted.txt"), "x").unwrap();

    let before = agent(&["service", "status", "--system"]);
    assert_eq!(before.status.code(), Some(3), "{}", text(&before));
    assert!(text(&before).contains("not installed"), "{}", text(&before));

    // Install makes the service and starts it.
    let o = agent(&["service", "install", "--system"]);
    assert!(o.status.success(), "install failed: {}", text(&o));
    let installed = wg_agent::winsvc::install_dir().join(SERVICE_EXE);
    assert!(
        installed.is_file(),
        "the program is copied to Program Files"
    );

    // The service manager says Running.
    let st = agent(&["service", "status", "--system"]);
    assert!(st.status.success(), "{}", text(&st));
    assert!(text(&st).contains("runs"), "{}", text(&st));
    let sc = Command::new("sc.exe")
        .args(["qc", SERVICE_NAME])
        .output()
        .unwrap();
    let qc = text(&sc);
    assert!(qc.contains("AUTO_START"), "{qc}");
    assert!(qc.contains("LocalSystem"), "{qc}");
    let fail = Command::new("sc.exe")
        .args(["qfailure", SERVICE_NAME])
        .output()
        .unwrap();
    assert!(text(&fail).contains("RESTART"), "{}", text(&fail));

    // The agent answers on the service pipe, and refuses `stop` on it.
    let pipe = system_socket_path();
    let v = request(&pipe, &json!({"cmd": "status"})).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert!(
        v["paths"]
            .as_array()
            .map(|a| a
                .iter()
                .any(|p| p.as_str().unwrap_or("").contains("wg-test-")))
            .unwrap_or(false),
        "watches the Documents folder of the test profile: {v}"
    );
    let denied = request(&pipe, &json!({"cmd": "stop"})).unwrap();
    assert_eq!(denied["ok"], false, "{denied}");
    assert!(
        denied["error"]
            .as_str()
            .unwrap_or("")
            .contains("permission denied"),
        "{denied}"
    );
    // `wg-agent status --system` reads the same pipe.
    let s = agent(&["status", "--system", "--json"]);
    assert!(s.status.success(), "{}", text(&s));

    // A second install is refused, and changes nothing.
    let again = agent(&["service", "install", "--system"]);
    assert!(!again.status.success());
    assert!(
        text(&again).contains("already installed"),
        "{}",
        text(&again)
    );
    assert!(installed.is_file());

    // Stop: the service manager says Stopped, and the pipe is gone.
    let o = agent(&["service", "stop", "--system"]);
    assert!(o.status.success(), "stop failed: {}", text(&o));
    let st = agent(&["service", "status", "--system"]);
    assert_eq!(st.status.code(), Some(3), "{}", text(&st));
    assert!(text(&st).contains("Stopped"), "{}", text(&st));
    assert!(request(&pipe, &json!({"cmd": "ping"})).is_err());

    // Start again, then uninstall (it stops a running service).
    let o = agent(&["service", "start", "--system"]);
    assert!(o.status.success(), "start failed: {}", text(&o));
    assert_eq!(request(&pipe, &json!({"cmd": "ping"})).unwrap()["ok"], true);
    let o = agent(&["service", "uninstall", "--system"]);
    assert!(o.status.success(), "uninstall failed: {}", text(&o));
    assert!(!installed.exists(), "the program is removed");
    let gone = agent(&["service", "status", "--system"]);
    assert_eq!(gone.status.code(), Some(3), "{}", text(&gone));
    assert!(text(&gone).contains("not installed"), "{}", text(&gone));
    assert!(request(&pipe, &json!({"cmd": "ping"})).is_err());

    // Uninstall of a missing service is not an error.
    let o = agent(&["service", "uninstall", "--system"]);
    assert!(o.status.success(), "{}", text(&o));
}
