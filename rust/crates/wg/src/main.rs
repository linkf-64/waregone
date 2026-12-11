//! `wg`: the Waregone command line in Rust.
//!
//!   wg hash FILE...          SHA-256, same output as `sha256sum`
//!   wg scan PATH [--json]    known-bad hashes; exit code 0 clean, 1 threats, 2 error

use clap::{Parser, Subcommand};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use wg_core::{home, sha256_file, Finding, Scanner, Verdict};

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
    Scan {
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
        /// Do not load the lists from `waregone update` ($WAREGONE_HOME/signatures)
        #[arg(long)]
        no_user_signatures: bool,
        /// Do not enter this folder (can be given more than once)
        #[arg(long, value_name = "DIR")]
        exclude: Vec<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Hash { files } => cmd_hash(&files),
        Cmd::Scan {
            path,
            json,
            all,
            jobs,
            threshold,
            hashes,
            no_user_signatures,
            exclude,
        } => cmd_scan(ScanArgs {
            path,
            json,
            all,
            jobs,
            threshold,
            hashes,
            no_user_signatures,
            exclude,
        }),
    };
    ExitCode::from(code)
}

fn cmd_hash(files: &[PathBuf]) -> u8 {
    let mut code = 0;
    let stdout = io::stdout();
    let mut out = stdout.lock();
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

struct ScanArgs {
    path: PathBuf,
    json: bool,
    all: bool,
    jobs: usize,
    threshold: u32,
    hashes: Option<PathBuf>,
    no_user_signatures: bool,
    exclude: Vec<PathBuf>,
}

fn cmd_scan(a: ScanArgs) -> u8 {
    let mut scanner = match Scanner::with_signatures(a.hashes.as_deref(), !a.no_user_signatures) {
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
    scanner.threshold = a.threshold;
    // Never scan our own signatures or the quarantine (same as the Python version).
    let mut exclude = vec![home::user_signature_dir(), home::default_vault()];
    exclude.extend(a.exclude);
    let results = match scanner.scan(&a.path, &exclude, a.jobs) {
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
    let stdout = io::stdout();
    let mut out = stdout.lock();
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
