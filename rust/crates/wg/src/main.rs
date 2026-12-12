//! `wg`: the Waregone command line in Rust.
//!
//!   wg hash FILE...          SHA-256, same output as `sha256sum`
//!   wg scan PATH [--json]    hashes, YARA rules and heuristics;
//!                            exit code 0 clean, 1 threats, 2 error
//!   wg guard DIR...          ransomware guard: mass encryption, canaries, malware drops

use clap::{Args, Parser, Subcommand};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use wg_core::{home, sha256_file, Finding, Options, Scanner, Verdict};

#[derive(Parser)]
#[command(name = "wg", version, about = "Waregone malware scanner (Rust core)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the SHA-256 hash of files, in the same format as sha256sum
    Hash {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Scan a file or folder. Exit code: 0 no threats, 1 threats found, 2 error
    Scan(ScanArgs),
    /// Watch folders for ransomware (mass encryption, canary files) and malware drops
    Guard(GuardArgs),
}

#[derive(Args)]
struct GuardArgs {
    /// Folders to watch (recursive)
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// What to do with the attacking process: alert, suspend or kill
    #[arg(long, default_value = "alert", value_parser = ["alert", "suspend", "kill"])]
    response: String,
    /// Do not create decoy canary files
    #[arg(long)]
    no_canaries: bool,
    /// Do not scan new and changed files for malware
    #[arg(long)]
    no_scan: bool,
    /// Mass-encryption score that gives an alert
    #[arg(long, default_value_t = 100.0)]
    threshold: f64,
    /// Print one JSON object for each event
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// File or folder to scan
    path: PathBuf,
    /// Print JSON (the same keys as `waregone scan --json`)
    #[arg(long)]
    json: bool,
    /// Also show clean files
    #[arg(long)]
    all: bool,
    /// Threads (0 = one for each CPU)
    #[arg(long, short = 'j', default_value_t = 0, value_name = "N")]
    jobs: usize,
    /// Score for "malicious" (half of it is "suspicious")
    #[arg(long, default_value_t = wg_core::scan::DEFAULT_THRESHOLD)]
    threshold: u32,
    /// Use this hash list instead of the bundled list
    #[arg(long, value_name = "FILE")]
    hashes: Option<PathBuf>,
    /// Use the *.yar files of this folder instead of the bundled rules
    #[arg(long, value_name = "DIR")]
    rules: Option<PathBuf>,
    /// Do not use YARA rules (only the built-in EICAR check)
    #[arg(long)]
    no_yara: bool,
    /// Do not load the lists and rules from `waregone update` ($WAREGONE_HOME/signatures)
    #[arg(long)]
    no_user_signatures: bool,
    /// Ignore $WAREGONE_HOME/allowlist.txt
    #[arg(long)]
    no_allowlist: bool,
    /// Do not enter this folder (can be given more than once)
    #[arg(long, value_name = "DIR")]
    exclude: Vec<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Hash { files } => cmd_hash(&files),
        Cmd::Scan(a) => cmd_scan(a),
        Cmd::Guard(a) => cmd_guard(a),
    };
    ExitCode::from(code)
}

fn cmd_hash(files: &[PathBuf]) -> u8 {
    let mut code = 0;
    let mut out = io::stdout().lock();
    for f in files {
        match sha256_file(f) {
            Ok(h) => {
                let _ = writeln!(out, "{h}  {}", f.display());
            }
            Err(e) => {
                eprintln!("wg: {}: {e}", f.display());
                code = 1;
            }
        }
    }
    code
}

fn cmd_scan(a: ScanArgs) -> u8 {
    let opts = Options {
        hash_db: a.hashes.clone(),
        rules_dir: a.rules.clone(),
        yara: !a.no_yara,
        user_signatures: !a.no_user_signatures,
        allowlist: !a.no_allowlist,
        threshold: a.threshold,
    };
    let scanner = match Scanner::load(&opts) {
        Ok(s) => s,
        Err(e) => {
            let p = a
                .hashes
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            eprintln!("error: cannot read the hash list {p}: {e}");
            return 2;
        }
    };
    for err in &scanner.rule_errors {
        eprintln!("note: YARA rule file left out: {err}");
    }
    if opts.yara && scanner.rule_count() == 0 {
        eprintln!("note: no YARA rules loaded; only the built-in EICAR check is used");
    }
    // Never scan our own signatures or the quarantine (same as the Python version).
    let mut exclude = vec![home::user_signature_dir(), home::default_vault()];
    exclude.extend(a.exclude);
    let results: Vec<Finding> = match scanner.scan(&a.path, &exclude, a.jobs) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!("error: no such file or folder: {}", a.path.display());
            return 2;
        }
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let flagged = results.iter().filter(|f| f.verdict.is_flagged()).count();
    let shown: Vec<&Finding> = results
        .iter()
        .filter(|f| a.all || f.verdict != Verdict::Clean)
        .collect();
    if a.json {
        match serde_json::to_string_pretty(&shown) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        }
    } else {
        print_text(&shown, flagged);
    }
    if flagged > 0 {
        1
    } else {
        0
    }
}

fn print_text(shown: &[&Finding], flagged: usize) {
    let color = io::stdout().is_terminal();
    let mut out = io::stdout().lock();
    for f in shown {
        let (c, reset) = if color {
            (color_of(f.verdict), "\x1b[0m")
        } else {
            ("", "")
        };
        let tag = format!("[{:10}]", f.verdict.as_str().to_uppercase());
        let _ = writeln!(out, "{c}{tag}{reset} {:3}  {}", f.score, f.path);
        for r in &f.reasons {
            let _ = writeln!(out, "               - {r}");
        }
    }
    if flagged == 0 {
        let _ = writeln!(out, "No threats found.");
    }
}

fn color_of(v: Verdict) -> &'static str {
    match v {
        Verdict::Malicious => "\x1b[91m",
        Verdict::Suspicious => "\x1b[93m",
        Verdict::Clean => "\x1b[92m",
        Verdict::Error => "\x1b[90m",
    }
}

fn cmd_guard(a: GuardArgs) -> u8 {
    use std::sync::{mpsc, Arc, Mutex};
    use wg_guard::{Guard, GuardConfig, GuardEvent, Mode};

    for p in &a.paths {
        if !p.is_dir() {
            eprintln!("error: not a folder: {}", p.display());
            return 2;
        }
    }
    let home_dir = home::waregone_home();
    if let Err(e) = std::fs::create_dir_all(&home_dir) {
        eprintln!("error: cannot create {}: {e}", home_dir.display());
        return 2;
    }
    let scanner = if a.no_scan {
        None
    } else {
        match Scanner::load(&Options::default()) {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        }
    };
    let log_path = home_dir.join("events.log");
    let json = a.json;
    let color = io::stdout().is_terminal();
    let log = log_path.clone();
    let lock = Arc::new(Mutex::new(()));
    let on_event = Arc::new(move |ev: GuardEvent| {
        let line = serde_json::to_string(&ev).unwrap_or_default();
        let _g = lock.lock();
        if json {
            println!("{line}");
        } else {
            let c = if color { guard_color(ev.kind) } else { "" };
            let reset = if color { "\x1b[0m" } else { "" };
            let who = match (ev.pid, &ev.process) {
                (Some(pid), Some(name)) => format!(" [{name} pid {pid}]"),
                _ => String::new(),
            };
            println!(
                "{c}[{}]{reset} {}{who} ({})\n    {}",
                ev.kind.to_uppercase(),
                ev.path,
                ev.action,
                ev.detail
            );
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
        {
            let _ = writeln!(f, "{line}");
        }
    });
    let response: Mode = a.response.parse().unwrap_or(Mode::Alert);
    let cfg = GuardConfig {
        paths: a.paths.clone(),
        canaries: !a.no_canaries,
        response,
        detector: wg_guard::DetectorConfig {
            threshold: a.threshold,
            ..Default::default()
        },
        ..GuardConfig::default()
    };
    let (tx, rx) = mpsc::channel();
    if let Err(e) = ctrlc::set_handler(move || {
        let _ = tx.send(());
    }) {
        eprintln!("warning: cannot handle Ctrl+C ({e}); canaries are removed at the next start");
    }
    let mut guard = match Guard::start(cfg, scanner, on_event) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    if !json {
        println!(
            "Watching {} folder(s). Response: {}. Canaries: {}. Events log: {}. Press Ctrl+C to stop.",
            guard.roots.len(),
            a.response,
            guard.canary_paths.len(),
            log_path.display()
        );
    }
    let _ = rx.recv();
    guard.stop();
    if !json {
        println!("Stopped. Canary files removed.");
    }
    0
}

fn guard_color(kind: &str) -> &'static str {
    match kind {
        "mass_encryption" | "canary_touched" | "malware" => "\x1b[91m",
        "error" => "\x1b[93m",
        _ => "\x1b[90m",
    }
}
