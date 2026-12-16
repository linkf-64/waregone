//! `wg`: the Waregone command line in Rust.
//!
//!   wg hash FILE...          SHA-256, same output as `sha256sum`
//!   wg scan PATH... [--json] hashes, YARA rules and heuristics (and ClamAV/VirusTotal);
//!                            exit code 0 clean, 1 threats, 2 error
//!   wg scan PATH... --jsonl  one JSON line for each file as soon as it is scanned
//!                            (used by the desktop app)
//!   wg guard DIR...          ransomware guard: mass encryption, canaries, malware drops
//!   wg quarantine list|restore|delete [ID]   the quarantine vault (same format as Python)

use clap::{Args, Parser, Subcommand};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use wg_core::quarantine::Quarantine;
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
    /// List, restore or delete quarantined files
    Quarantine(QuarantineArgs),
}

#[derive(Args)]
struct QuarantineArgs {
    #[arg(value_parser = ["list", "restore", "delete"])]
    action: String,
    /// Item ID (see `wg quarantine list`)
    id: Option<String>,
    /// Restore to this path instead of the original path
    #[arg(long, value_name = "PATH")]
    dest: Option<PathBuf>,
    /// Quarantine folder (default ~/.waregone/quarantine)
    #[arg(long, value_name = "DIR")]
    vault: Option<PathBuf>,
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
    /// Move malicious files to the quarantine vault
    #[arg(long)]
    quarantine: bool,
    /// Quarantine folder (default ~/.waregone/quarantine)
    #[arg(long, value_name = "DIR")]
    vault: Option<PathBuf>,
    /// Use the eBPF kernel sensor for the real process of each file change (Linux, root;
    /// needs a build with the "ebpf" feature). If it cannot start, the guard says why and
    /// keeps the normal file monitor.
    #[arg(long)]
    ebpf: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// Files or folders to scan
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Print JSON (the same keys as `waregone scan --json`)
    #[arg(long, conflicts_with = "jsonl")]
    json: bool,
    /// Stream one JSON object per line: {"type":"finding","data":{...}} for every file
    /// (also clean ones), {"type":"error",...} for a path that cannot be scanned and
    /// {"type":"done",...} at the end
    #[arg(long)]
    jsonl: bool,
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
    /// Move malicious files to the quarantine vault
    #[arg(long, conflicts_with = "jsonl")]
    quarantine: bool,
    /// Quarantine folder (default ~/.waregone/quarantine)
    #[arg(long, value_name = "DIR")]
    vault: Option<PathBuf>,
    /// Use ClamAV (also allows the slow clamscan). Without this option, a clamd daemon
    /// or clamdscan is used when one is found.
    #[arg(long, conflicts_with = "no_clamav")]
    clamav: bool,
    /// Do not use ClamAV even if a daemon exists
    #[arg(long)]
    no_clamav: bool,
    /// Look up the SHA-256 of suspicious files on VirusTotal (needs WAREGONE_VT_API_KEY;
    /// only the hash is sent, never the file)
    #[arg(long)]
    vt: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Hash { files } => cmd_hash(&files),
        Cmd::Scan(a) => cmd_scan(a),
        Cmd::Guard(a) => cmd_guard(a),
        Cmd::Quarantine(a) => cmd_quarantine(a),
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
    let mut scanner = match Scanner::load(&opts) {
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
    // The optional engines, as `waregone scan` (--clamav / --no-clamav / --vt).
    if !a.no_clamav {
        scanner.clamav = wg_core::engines::ClamAv::detect(a.clamav);
        if scanner.clamav.is_none() && a.clamav {
            eprintln!(
                "note: ClamAV requested but no clamd socket, clamdscan or clamscan was found"
            );
        }
    }
    if a.vt {
        match wg_core::engines::VirusTotal::from_env() {
            Ok(vt) => scanner.vt = Some(vt),
            Err(e) => eprintln!("note: VirusTotal lookup is off: {e}"),
        }
    }
    // Never scan our own signatures or the quarantine (same as the Python version).
    let vault = a.vault.clone().unwrap_or_else(home::default_vault);
    let mut exclude = vec![
        home::user_signature_dir(),
        home::default_vault(),
        vault.clone(),
    ];
    exclude.extend(a.exclude.iter().cloned());
    if a.jsonl {
        return scan_jsonl(&scanner, &a.paths, &exclude, a.jobs);
    }
    let mut results: Vec<Finding> = Vec::new();
    for path in &a.paths {
        match scanner.scan(path, &exclude, a.jobs) {
            Ok(r) => results.extend(r),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!("error: no such file or folder: {}", path.display());
                return 2;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        }
    }
    let flagged = results.iter().filter(|f| f.verdict.is_flagged()).count();
    let shown: Vec<&Finding> = results
        .iter()
        .filter(|f| a.all || f.verdict != Verdict::Clean)
        .collect();
    // Quarantine malicious files (as `waregone scan --quarantine`).
    let mut notes: Vec<Option<Result<String, String>>> = vec![None; shown.len()];
    if a.quarantine {
        match Quarantine::open(&vault) {
            Ok(q) => {
                for (i, f) in shown.iter().enumerate() {
                    if f.verdict == Verdict::Malicious {
                        notes[i] = Some(
                            q.add(Path::new(&f.path), &f.reasons, &f.sha256)
                                .map_err(|e| e.to_string()),
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("error: cannot open the vault {}: {e}", vault.display());
                return 2;
            }
        }
    }
    if a.json {
        let items: Vec<serde_json::Value> = shown
            .iter()
            .zip(&notes)
            .map(|(f, n)| {
                let mut v = serde_json::to_value(f).unwrap_or_default();
                match n {
                    Some(Ok(id)) => v["quarantine_id"] = id.clone().into(),
                    Some(Err(e)) => v["quarantine_error"] = e.clone().into(),
                    None => {}
                }
                v
            })
            .collect();
        match serde_json::to_string_pretty(&items) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        }
    } else {
        print_text(&shown, &notes, flagged);
    }
    if flagged > 0 {
        1
    } else {
        0
    }
}

fn cmd_quarantine(a: QuarantineArgs) -> u8 {
    let vault = a.vault.unwrap_or_else(home::default_vault);
    let q = match Quarantine::open(&vault) {
        Ok(q) => q,
        Err(e) => {
            eprintln!("error: cannot open the vault {}: {e}", vault.display());
            return 2;
        }
    };
    let id = a.id.unwrap_or_default();
    if a.action != "list" {
        if id.is_empty() {
            eprintln!(
                "error: 'quarantine {}' needs an ID (see 'quarantine list')",
                a.action
            );
            return 2;
        }
        if !q.exists(&id) {
            eprintln!("error: no quarantined item with ID {id}");
            return 2;
        }
    }
    let r = match a.action.as_str() {
        "list" => q.list().map(|items| {
            for m in items {
                println!("{}  {}  {}", m.id, m.quarantined_at, m.original_path);
            }
        }),
        "restore" => q
            .restore(&id, a.dest.as_deref())
            .map(|p| println!("Restored to {}", p.display())),
        _ => q.delete(&id).map(|_| println!("Deleted {id}")),
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

/// Stream results as JSON lines. A writer thread prints them and flushes at least every
/// 50 ms, so the reader sees progress while the scan runs.
fn scan_jsonl(scanner: &Scanner, paths: &[PathBuf], exclude: &[PathBuf], jobs: usize) -> u8 {
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let (tx, rx) = mpsc::channel::<String>();
    let flagged = AtomicUsize::new(0);
    let scanned = AtomicUsize::new(0);
    let closed = AtomicBool::new(false); // the reader went away (broken pipe)
    let writer = std::thread::spawn(move || {
        let mut out = io::BufWriter::new(io::stdout().lock());
        let mut last = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(line) => {
                    if writeln!(out, "{line}").is_err() {
                        return false;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return out.flush().is_ok(),
            }
            if last.elapsed() >= Duration::from_millis(50) {
                if out.flush().is_err() {
                    return false;
                }
                last = Instant::now();
            }
        }
    });
    let mut errors = 0usize;
    for path in paths {
        if closed.load(Ordering::Relaxed) {
            break;
        }
        let r = scanner.scan_each(path, exclude, jobs, |f| {
            scanned.fetch_add(1, Ordering::Relaxed);
            if f.verdict.is_flagged() {
                flagged.fetch_add(1, Ordering::Relaxed);
            }
            let line = json!({"type": "finding", "data": f}).to_string();
            if tx.send(line).is_err() {
                closed.store(true, Ordering::Relaxed);
            }
        });
        if let Err(e) = r {
            errors += 1;
            let line = json!({"type": "error", "path": path, "message": e.to_string()});
            let _ = tx.send(line.to_string());
        }
    }
    let flagged = flagged.into_inner();
    let done = json!({"type": "done", "scanned": scanned.into_inner(),
                      "threats": flagged, "errors": errors, "rule_errors": scanner.rule_errors});
    let _ = tx.send(done.to_string());
    drop(tx);
    if !writer.join().unwrap_or(false) {
        return 2;
    }
    if flagged > 0 {
        1
    } else if errors > 0 {
        2
    } else {
        0
    }
}

fn print_text(shown: &[&Finding], notes: &[Option<Result<String, String>>], flagged: usize) {
    let color = io::stdout().is_terminal();
    let mut out = io::stdout().lock();
    for (f, n) in shown.iter().zip(notes) {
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
        match n {
            Some(Ok(id)) => {
                let _ = writeln!(out, "               -> quarantined as {id}");
            }
            Some(Err(e)) => {
                let _ = writeln!(out, "               -> could not quarantine: {e}");
            }
            None => {}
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
        quarantine: a
            .quarantine
            .then(|| a.vault.clone().unwrap_or_else(home::default_vault)),
        ebpf: a.ebpf,
        ..GuardConfig::default()
    };
    if a.quarantine && a.no_scan {
        eprintln!("note: --quarantine has no effect with --no-scan");
    }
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
