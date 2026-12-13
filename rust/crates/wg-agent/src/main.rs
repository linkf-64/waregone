//! `wg-agent`: the Waregone background agent.
//!
//!   wg-agent run                   run the guard in the foreground (systemd uses this)
//!   wg-agent status | alerts | stop
//!   wg-agent config [--path DIR]... [--response MODE] [--quarantine|--no-quarantine]
//!   wg-agent service print | install | uninstall   (systemd user unit; Windows: Run key)

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use wg_agent::config::AgentConfig;

#[derive(Parser)]
#[command(
    name = "wg-agent",
    version,
    about = "Waregone background agent (ransomware guard as a user service)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent in the foreground until SIGTERM, Ctrl+C or `wg-agent stop`
    Run(Overrides),
    /// Show whether the agent runs, what it watches, and the last alert
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Show the alerts that the agent keeps (the last 1000 events)
    Alerts {
        /// Also show information events
        #[arg(long)]
        all: bool,
        /// Only events with a sequence number above N
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long)]
        json: bool,
    },
    /// Stop the running agent (it removes its canary files)
    Stop,
    /// Show the settings, or change them ($WAREGONE_HOME/agent.json)
    Config(Overrides),
    /// Start at login: the systemd user service (Linux) or the Run registry value (Windows)
    Service {
        #[arg(value_parser = ["print", "install", "uninstall"])]
        action: String,
    },
}

#[derive(Args, Default)]
struct Overrides {
    /// Folder to watch (can be given more than once)
    #[arg(long = "path", value_name = "DIR")]
    paths: Vec<PathBuf>,
    /// alert, suspend or kill
    #[arg(long, value_parser = ["alert", "suspend", "kill"])]
    response: Option<String>,
    /// Do not create canary files
    #[arg(long)]
    no_canaries: bool,
    /// Do not scan new files for malware
    #[arg(long)]
    no_scan: bool,
    #[arg(long)]
    threshold: Option<f64>,
    /// Move malicious files to the quarantine vault
    #[arg(long, conflicts_with = "no_quarantine")]
    quarantine: bool,
    /// Only alert on malicious files (do not quarantine them)
    #[arg(long)]
    no_quarantine: bool,
    /// Quarantine folder (default $WAREGONE_HOME/quarantine)
    #[arg(long, value_name = "DIR")]
    vault: Option<PathBuf>,
    /// run: do not print events (they still go to events.log)
    #[arg(long)]
    quiet: bool,
}

impl Overrides {
    fn apply(&self, mut c: AgentConfig) -> AgentConfig {
        if !self.paths.is_empty() {
            c.paths = self
                .paths
                .iter()
                .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()))
                .collect();
        }
        if let Some(r) = &self.response {
            c.response = r.clone();
        }
        if self.no_canaries {
            c.canaries = false;
        }
        if self.no_scan {
            c.scan = false;
        }
        if let Some(t) = self.threshold {
            c.threshold = t;
        }
        if self.quarantine {
            c.quarantine = true;
        }
        if self.no_quarantine {
            c.quarantine = false;
        }
        if let Some(v) = &self.vault {
            c.vault = Some(std::path::absolute(v).unwrap_or_else(|_| v.clone()));
        }
        c
    }

    fn changes_anything(&self) -> bool {
        !self.paths.is_empty()
            || self.response.is_some()
            || self.no_canaries
            || self.no_scan
            || self.threshold.is_some()
            || self.quarantine
            || self.no_quarantine
            || self.vault.is_some()
    }
}

fn load_config() -> Result<AgentConfig, String> {
    AgentConfig::load(&AgentConfig::file())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.cmd {
        Cmd::Run(o) => cmd_run(o),
        Cmd::Status { json } => cmd_status(json),
        Cmd::Alerts { all, after, json } => cmd_alerts(all, after, json),
        Cmd::Stop => cmd_stop(),
        Cmd::Config(o) => cmd_config(o),
        Cmd::Service { action } => cmd_service(&action),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("wg-agent: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_config(o: Overrides) -> Result<u8, String> {
    let path = AgentConfig::file();
    let mut c = load_config()?;
    if o.changes_anything() {
        c = o.apply(c);
        for p in &c.paths {
            if !p.is_dir() {
                return Err(format!("not a folder: {}", p.display()));
            }
        }
        c.save(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        println!(
            "Saved {}. Restart the agent to use it (systemctl --user restart wg-agent).",
            path.display()
        );
    }
    println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
    if c.paths.is_empty() {
        let d: Vec<String> = c
            .watch_paths()
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        println!(
            "No folders set: the agent watches the default folders: {}",
            d.join(", ")
        );
    }
    Ok(0)
}

#[cfg(windows)]
fn cmd_service(action: &str) -> Result<u8, String> {
    use wg_agent::service::{
        delete_run_value, run_command, run_value, set_run_value, RUN_KEY, RUN_VALUE, WINDOWLESS_EXE,
    };
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let w = exe.with_file_name(WINDOWLESS_EXE);
    let reg = |e: std::io::Error| format!("HKCU\\{RUN_KEY}: {e}");
    match action {
        "print" => {
            println!("HKCU\\{RUN_KEY}");
            println!("  {RUN_VALUE} = {}", run_command(&w));
            match run_value(RUN_VALUE).map_err(reg)? {
                Some(v) => println!("Installed: {v}"),
                None => println!("Not installed."),
            }
        }
        "install" => {
            if !w.is_file() {
                return Err(format!(
                    "{} not found: build it with `cargo build --release` (it is next to wg-agent.exe)",
                    w.display()
                ));
            }
            set_run_value(RUN_VALUE, &run_command(&w)).map_err(reg)?;
            println!("The agent now starts at each login ({}).", w.display());
            println!("To start it now: wg-agent run, or Start in the desktop app.");
        }
        _ => {
            if delete_run_value(RUN_VALUE).map_err(reg)? {
                println!("The agent no longer starts at login. To stop it now: wg-agent stop");
            } else {
                println!("Start at login was not installed.");
            }
        }
    }
    Ok(0)
}

#[cfg(not(windows))]
fn cmd_service(action: &str) -> Result<u8, String> {
    use wg_agent::service::{systemd_unit, unit_path};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    match action {
        "print" => print!("{}", systemd_unit(&exe)),
        "install" => {
            let p = unit_path().ok_or("cannot find the systemd user folder (HOME is not set)")?;
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            }
            std::fs::write(&p, systemd_unit(&exe)).map_err(|e| format!("{}: {e}", p.display()))?;
            println!("Wrote {}.", p.display());
            println!("To start the agent now and at each login:");
            println!("  systemctl --user daemon-reload");
            println!("  systemctl --user enable --now wg-agent");
            println!("To see its log: journalctl --user -u wg-agent -f");
        }
        _ => {
            let p = unit_path().ok_or("HOME is not set")?;
            println!(
                "First stop and disable the service:\n  systemctl --user disable --now wg-agent"
            );
            match std::fs::remove_file(&p) {
                Ok(()) => println!(
                    "Removed {}. Then run: systemctl --user daemon-reload",
                    p.display()
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("{} does not exist.", p.display())
                }
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
        }
    }
    Ok(0)
}

fn cmd_run(o: Overrides) -> Result<u8, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let config = o.apply(load_config()?);
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    ctrlc::set_handler(move || s2.store(true, Ordering::SeqCst))
        .map_err(|e| format!("cannot handle signals: {e}"))?;
    wg_agent::agent::run(wg_agent::agent::RunOptions {
        config,
        socket: wg_agent::ipc::socket_path(),
        print: !o.quiet,
        stop,
    })?;
    Ok(0)
}

fn ask(req: serde_json::Value) -> Result<serde_json::Value, String> {
    let v = wg_agent::ipc::request(&wg_agent::ipc::socket_path(), &req)?;
    if v.get("ok").and_then(|b| b.as_bool()) != Some(true) {
        return Err(v
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("request failed")
            .to_string());
    }
    Ok(v)
}

fn cmd_status(json: bool) -> Result<u8, String> {
    let v = match ask(serde_json::json!({"cmd": "status"})) {
        Ok(v) => v,
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "running": false, "error": e})
                );
            } else {
                println!("The agent is not running ({e}).");
            }
            return Ok(3); // like `systemctl status` for a stopped unit
        }
    };
    if json {
        println!("{v}");
        return Ok(0);
    }
    let paths: Vec<String> = v["paths"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| p.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    println!(
        "The agent is running (version {}, PID {}, up {} s).",
        v["version"].as_str().unwrap_or("?"),
        v["pid"],
        v["uptime_s"]
    );
    println!("Watching: {}", paths.join(", "));
    println!(
        "Response: {}. Canaries: {}. Malware scan: {}.",
        v["response"].as_str().unwrap_or("?"),
        v["canaries"],
        v["scan"]
    );
    println!(
        "Events: {}. Alerts: {}.",
        v["events_total"], v["alerts_total"]
    );
    if let Some(a) = v["last_alert"].as_object() {
        println!(
            "Last alert: [{}] {} - {}",
            a["kind"].as_str().unwrap_or("").to_uppercase(),
            a["path"].as_str().unwrap_or(""),
            a["detail"].as_str().unwrap_or("")
        );
    }
    Ok(0)
}

fn cmd_alerts(all: bool, after: u64, json: bool) -> Result<u8, String> {
    let v = ask(serde_json::json!({"cmd": "alerts", "after": after, "all": all, "limit": 1000}))?;
    if json {
        println!("{v}");
        return Ok(0);
    }
    let events = v["events"].as_array().cloned().unwrap_or_default();
    if events.is_empty() {
        println!("No alerts.");
    }
    for e in events {
        println!(
            "#{} [{}] {} ({})\n    {}",
            e["seq"],
            e["kind"].as_str().unwrap_or("").to_uppercase(),
            e["path"].as_str().unwrap_or(""),
            e["action"].as_str().unwrap_or(""),
            e["detail"].as_str().unwrap_or("")
        );
    }
    Ok(0)
}

fn cmd_stop() -> Result<u8, String> {
    ask(serde_json::json!({"cmd": "stop"}))?;
    println!("The agent is stopping.");
    Ok(0)
}
