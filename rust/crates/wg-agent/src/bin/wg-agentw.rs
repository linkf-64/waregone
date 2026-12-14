//! `wg-agentw run`: the agent without a console window.
//!
//! The Windows login start (`wg-agent service install`) runs this program, so that no
//! console window opens at login. It does the same as `wg-agent run --quiet`. It has
//! no console, so it writes start errors to `$WAREGONE_HOME/wg-agentw.log`. Stop it with
//! `wg-agent stop` or from the desktop app.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use wg_agent::agent::{run, RunOptions};
use wg_agent::config::AgentConfig;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().map(String::as_str).ne(["run"]) {
        log("usage: wg-agentw run");
        return ExitCode::from(2);
    }
    let r = AgentConfig::load(&AgentConfig::file()).and_then(|config| {
        run(RunOptions {
            config,
            socket: wg_agent::ipc::socket_path(),
            print: false,
            stop: Arc::new(AtomicBool::new(false)),
            system: false,
        })
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&e);
            ExitCode::from(2)
        }
    }
}

/// Add one line to the log file (and to stderr, if there is one).
fn log(msg: &str) {
    eprintln!("wg-agentw: {msg}");
    let home = wg_core::home::waregone_home();
    let _ = std::fs::create_dir_all(&home);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(home.join("wg-agentw.log"))
    {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "{t} {msg}");
    }
}
