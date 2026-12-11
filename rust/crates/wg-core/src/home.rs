//! The Waregone data folder: `$WAREGONE_HOME`, or `~/.waregone`. Same as the Python version.

use std::path::PathBuf;

/// The hash list that ships with Waregone (`waregone/signatures/hashes.txt`).
pub const BUNDLED_HASHES: &str = include_str!("../../../../waregone/signatures/hashes.txt");

pub fn waregone_home() -> PathBuf {
    match std::env::var_os("WAREGONE_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => home_dir().join(".waregone"),
    }
}

/// Signatures from `waregone update`: `hashes.txt`, `vulnerable_drivers.txt`, `rules/`.
pub fn user_signature_dir() -> PathBuf {
    waregone_home().join("signatures")
}

/// The default quarantine folder. The scanner does not enter it.
pub fn default_vault() -> PathBuf {
    home_dir().join(".waregone").join("quarantine")
}

fn home_dir() -> PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}
