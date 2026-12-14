//! Agent settings: `$WAREGONE_HOME/agent.json`. Command-line options override them.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AgentConfig {
    /// Folders to watch. Empty: the default document folders.
    pub paths: Vec<PathBuf>,
    /// "alert", "suspend" or "kill".
    pub response: String,
    pub canaries: bool,
    /// Scan new and changed files for malware.
    pub scan: bool,
    pub threshold: f64,
    /// Move malicious files to the quarantine vault.
    pub quarantine: bool,
    /// Quarantine folder. Empty: `$WAREGONE_HOME/quarantine` (the desktop app default).
    pub vault: Option<PathBuf>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            paths: Vec::new(),
            response: "alert".into(),
            canaries: true,
            scan: true,
            threshold: 100.0,
            quarantine: false,
            vault: None,
        }
    }
}

impl AgentConfig {
    pub fn file() -> PathBuf {
        wg_core::home::waregone_home().join("agent.json")
    }

    /// Load the file. A missing file gives the defaults; a broken file is an error.
    pub fn load(path: &Path) -> Result<AgentConfig, String> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AgentConfig::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(
            path,
            serde_json::to_string_pretty(self).map_err(std::io::Error::other)? + "\n",
        )
    }

    /// The quarantine vault to use, or None if quarantine is off.
    pub fn quarantine_vault(&self) -> Option<PathBuf> {
        if !self.quarantine {
            return None;
        }
        Some(match &self.vault {
            Some(v) if !v.as_os_str().is_empty() => v.clone(),
            _ => wg_core::home::waregone_home().join("quarantine"),
        })
    }

    /// The folders to watch: the configured ones, or the document folders that exist,
    /// or the home folder if none of them exists.
    pub fn watch_paths(&self) -> Vec<PathBuf> {
        if !self.paths.is_empty() {
            return self.paths.clone();
        }
        default_paths()
    }
}

/// The folders in a profile that the agent watches by default.
pub const DOC_FOLDERS: [&str; 6] = [
    "Documents",
    "Desktop",
    "Pictures",
    "Music",
    "Videos",
    "Downloads",
];

/// The default folders of one profile that exist.
pub fn document_folders(home: &Path) -> Vec<PathBuf> {
    DOC_FOLDERS
        .iter()
        .map(|d| home.join(d))
        .filter(|p| p.is_dir())
        .collect()
}

pub fn default_paths() -> Vec<PathBuf> {
    let home =
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    let Some(home) = home else { return Vec::new() };
    let found = document_folders(&home);
    if found.is_empty() {
        vec![home]
    } else {
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_partial_and_broken() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("agent.json");
        assert_eq!(AgentConfig::load(&f).unwrap(), AgentConfig::default());
        std::fs::write(&f, r#"{"paths": ["/x"], "response": "suspend"}"#).unwrap();
        let c = AgentConfig::load(&f).unwrap();
        assert_eq!(c.paths, vec![PathBuf::from("/x")]);
        assert_eq!(c.response, "suspend");
        assert!(c.canaries && c.scan, "missing keys keep defaults");
        std::fs::write(&f, "{ not json").unwrap();
        assert!(AgentConfig::load(&f).is_err());
        c.save(&f).unwrap();
        assert_eq!(AgentConfig::load(&f).unwrap(), c);
    }
}
