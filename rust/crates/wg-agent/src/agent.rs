//! The agent: runs the guard, keeps the events, answers clients on the socket.

use crate::config::AgentConfig;
use crate::ipc;
use crate::store::EventStore;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wg_guard::{Guard, GuardConfig, GuardEvent, Mode};

pub struct RunOptions {
    pub config: AgentConfig,
    pub socket: PathBuf,
    /// Also print each event to stdout (the systemd journal).
    pub print: bool,
    pub stop: Arc<AtomicBool>,
    /// The Windows service for all users: the pipe gets the all-users security, and
    /// the `stop` request is refused (the service manager stops the service).
    pub system: bool,
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Run until `opts.stop` is set (by a signal or the `stop` request).
pub fn run(opts: RunOptions) -> Result<(), String> {
    let cfg = opts.config.clone();
    let response: Mode = cfg.response.parse()?;
    let paths = cfg.watch_paths();
    let listener = ipc::bind_for(&opts.socket, opts.system)?;

    let home = wg_core::home::waregone_home();
    std::fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    let log_path = home.join("events.log");
    let store = Arc::new(Mutex::new(EventStore::default()));

    let print = opts.print;
    let store2 = store.clone();
    let log2 = log_path.clone();
    let on_event: wg_guard::OnEvent = Arc::new(move |ev: GuardEvent| {
        let line = serde_json::to_string(&ev).unwrap_or_default();
        if print {
            println!(
                "[{}] {} ({}) {}",
                ev.kind.to_uppercase(),
                ev.path,
                ev.action,
                ev.detail
            );
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log2)
        {
            let _ = writeln!(f, "{line}");
        }
        if let Ok(mut s) = store2.lock() {
            s.push(ev);
        }
    });

    let scanner = if cfg.scan {
        Some(Arc::new(
            wg_core::Scanner::load(&wg_core::Options::default()).map_err(|e| e.to_string())?,
        ))
    } else {
        None
    };
    let gcfg = GuardConfig {
        paths: paths.clone(),
        canaries: cfg.canaries,
        response,
        detector: wg_guard::DetectorConfig {
            threshold: cfg.threshold,
            ..Default::default()
        },
        quarantine: if cfg.scan {
            cfg.quarantine_vault()
        } else {
            None
        },
        ..GuardConfig::default()
    };
    let mut guard = Guard::start(gcfg, scanner, on_event).map_err(|e| e.to_string())?;
    let roots = guard.roots.clone();
    let canary_count = guard.canary_paths.len();
    let started = unix_now();
    let t0 = Instant::now();
    if print {
        println!(
            "wg-agent {} running. Watching {} folder(s): {}. Response: {}. Canaries: {}. Socket: {}",
            env!("CARGO_PKG_VERSION"),
            roots.len(),
            roots.join(", "),
            cfg.response,
            canary_count,
            opts.socket.display()
        );
    }

    let stop = opts.stop.clone();
    let stop_for_handler = stop.clone();
    let store3 = store.clone();
    let cfg2 = cfg.clone();
    let system = opts.system;
    let handler: ipc::Handler = Arc::new(move |req: &Value| -> Value {
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        if system && crate::service::system_denies(cmd) {
            return json!({
                "ok": false,
                "error": "permission denied: an administrator stops the service with `wg-agent service stop --system`"
            });
        }
        match cmd {
            "ping" => json!({"ok": true}),
            "status" => {
                let s = store3.lock().map_err(|_| ()).ok();
                let (total, alerts, last_seq, last_alert) = match &s {
                    Some(s) => (
                        s.total(),
                        s.alerts_total,
                        s.last_seq(),
                        serde_json::to_value(&s.last_alert).unwrap_or(Value::Null),
                    ),
                    None => (0, 0, 0, Value::Null),
                };
                json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "pid": std::process::id(),
                    "started": started,
                    "uptime_s": t0.elapsed().as_secs(),
                    "paths": roots,
                    "response": cfg2.response,
                    "canaries": canary_count,
                    "scan": cfg2.scan,
                    "quarantine": if cfg2.scan { cfg2.quarantine_vault() } else { None },
                    "threshold": cfg2.threshold,
                    "events_total": total,
                    "alerts_total": alerts,
                    "last_seq": last_seq,
                    "last_alert": last_alert,
                })
            }
            "alerts" => {
                let after = req.get("after").and_then(Value::as_u64).unwrap_or(0);
                let limit = req
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .min(1000) as usize;
                let all = req.get("all").and_then(Value::as_bool).unwrap_or(false);
                match store3.lock() {
                    Ok(s) => {
                        json!({"ok": true, "events": s.since(after, limit, !all), "last_seq": s.last_seq()})
                    }
                    Err(_) => json!({"ok": false, "error": "event store unavailable"}),
                }
            }
            "stop" => {
                stop_for_handler.store(true, Ordering::SeqCst);
                json!({"ok": true})
            }
            other => json!({"ok": false, "error": format!("unknown command '{other}'")}),
        }
    });
    let stop_srv = stop.clone();
    let server = std::thread::Builder::new()
        .name("wg-agent-ipc".into())
        .spawn(move || ipc::serve(listener, handler, stop_srv))
        .map_err(|e| e.to_string())?;

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
        if !guard.running() {
            stop.store(true, Ordering::SeqCst);
            let _ = std::fs::remove_file(&opts.socket);
            return Err("the guard stopped unexpectedly".into());
        }
    }
    guard.stop();
    let _ = server.join();
    let _ = std::fs::remove_file(&opts.socket);
    if print {
        println!("wg-agent stopped. Canary files removed.");
    }
    Ok(())
}
