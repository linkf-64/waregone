//! `fake-ransom`: a SAFE ransomware simulator for testing `wg guard`.
//!
//! It only works in a sandbox folder that it made itself: the folder must be inside the
//! system temp folder, and it must contain the marker file that `prepare` writes. It
//! refuses every other folder. It never sends data anywhere and keeps no key: the
//! "encryption" is random bytes, so use it only on the sample files that `prepare` makes.
//!
//!   fake-ransom prepare DIR [--files N]      make DIR (in the temp folder) with N sample files
//!   fake-ransom attack DIR [--delay-ms MS] [--linger S]
//!                                             overwrite every file in DIR with random bytes,
//!                                             rename it to .locked, write a ransom note

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const MARKER: &str = ".wg-fake-ransom-sandbox";
const MARKER_TEXT: &str =
    "This folder is a test sandbox made by fake-ransom (Waregone). It is safe to delete.\n";

fn usage() -> ExitCode {
    eprintln!("usage:\n  fake-ransom prepare DIR [--files N]\n  fake-ransom attack DIR [--delay-ms MS] [--linger SECONDS]");
    ExitCode::from(2)
}

/// DIR must be inside the temp folder (after resolving links), and not the temp folder itself.
fn check_in_temp(dir: &Path) -> Result<PathBuf, String> {
    let temp = fs::canonicalize(std::env::temp_dir())
        .map_err(|e| format!("cannot resolve the temp folder: {e}"))?;
    let parent = dir.parent().ok_or("the sandbox needs a parent folder")?;
    let parent = fs::canonicalize(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
    .map_err(|e| format!("cannot resolve {}: {e}", parent.display()))?;
    let name = dir.file_name().ok_or("the sandbox needs a folder name")?;
    let full = parent.join(name);
    if !full.starts_with(&temp) || full == temp {
        return Err(format!(
            "REFUSED: {} is not inside the temp folder {}. fake-ransom only works in its own sandbox.",
            full.display(),
            temp.display()
        ));
    }
    if fs::symlink_metadata(&full)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!("REFUSED: {} is a symbolic link", full.display()));
    }
    Ok(full)
}

fn prepare(dir: &Path, files: usize) -> Result<(), String> {
    let dir = check_in_temp(dir)?;
    if dir.exists() {
        return Err(format!(
            "REFUSED: {} exists already. prepare makes a new sandbox only.",
            dir.display()
        ));
    }
    fs::create_dir(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join(MARKER), MARKER_TEXT).map_err(|e| e.to_string())?;
    for i in 0..files {
        let body = format!("Quarterly report {i}\n").repeat(400); // ~8 KB of low-entropy text
        fs::write(dir.join(format!("report_{i:03}.txt")), body).map_err(|e| e.to_string())?;
    }
    println!("sandbox ready: {} ({files} sample files)", dir.display());
    Ok(())
}

fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn attack(dir: &Path, delay: Duration, linger: u64) -> Result<(), String> {
    let dir = check_in_temp(dir)?;
    match fs::read_to_string(dir.join(MARKER)) {
        Ok(t) if t == MARKER_TEXT => {}
        _ => {
            return Err(format!(
                "REFUSED: {} has no fake-ransom marker. Run `prepare` first.",
                dir.display()
            ))
        }
    }
    let mut names: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n != MARKER) && p.is_file())
        .filter(|p| {
            !fs::symlink_metadata(p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
        })
        .collect();
    names.sort(); // name order, like real ransomware: canaries named "!000..." come first
    let mut held: Option<File> = None;
    for (i, p) in names.iter().enumerate() {
        let len = fs::metadata(p)
            .map(|m| m.len() as usize)
            .unwrap_or(0)
            .max(4096);
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(p)
            .map_err(|e| e.to_string())?;
        f.write_all(&random_bytes(len, 0x9E37_79B9 ^ i as u64))
            .map_err(|e| e.to_string())?;
        drop(f);
        let mut locked = p.clone().into_os_string();
        locked.push(".locked");
        fs::rename(p, &locked).map_err(|e| e.to_string())?;
        // Keep the last file open for writing, as a real encryptor often does.
        held = OpenOptions::new().append(true).open(&locked).ok();
        std::thread::sleep(delay);
    }
    let note = dir.join("HOW_TO_DECRYPT_FILES.txt");
    fs::write(&note, "TEST ONLY (fake-ransom). Your files are encrypted. Send bitcoin to our wallet to decrypt.\n")
        .map_err(|e| e.to_string())?;
    println!(
        "simulated encryption of {} files in {}",
        names.len(),
        dir.display()
    );
    if linger > 0 {
        std::thread::sleep(Duration::from_secs(linger));
    }
    drop(held);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(cmd), Some(dir)) = (args.first(), args.get(1)) else {
        return usage();
    };
    let opt = |name: &str, default: u64| -> u64 {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let res = match cmd.as_str() {
        "prepare" => prepare(Path::new(dir), opt("--files", 30) as usize),
        "attack" => attack(
            Path::new(dir),
            Duration::from_millis(opt("--delay-ms", 10)),
            opt("--linger", 0),
        ),
        _ => return usage(),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fake-ransom: {e}");
            ExitCode::from(2)
        }
    }
}
