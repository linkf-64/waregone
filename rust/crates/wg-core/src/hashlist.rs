//! Hash lists: one `sha256 name` per line, `#` starts a comment.
//! Same rules as `_read_hashes` in `waregone/scanner.py`.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

/// SHA-256 (lower-case hex) to a name, for example `EICAR-Test-File`.
#[derive(Debug, Default, Clone)]
pub struct HashList {
    map: HashMap<String, String>,
}

impl HashList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the entries in `text`. Returns the number of entries read.
    /// A later entry for the same hash replaces the earlier one.
    pub fn add_text(&mut self, text: &str) -> usize {
        let mut n = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (hash, name) = match line.split_once(' ') {
                Some((h, rest)) => (h, rest.trim()),
                None => (line, ""),
            };
            let name = if name.is_empty() {
                "known-malicious"
            } else {
                name
            };
            self.map.insert(hash.to_ascii_lowercase(), name.to_string());
            n += 1;
        }
        n
    }

    /// Add the entries of a file. Bytes that are not UTF-8 are replaced, as in Python.
    pub fn add_file(&mut self, path: &Path) -> io::Result<usize> {
        let bytes = fs::read(path)?;
        Ok(self.add_text(&String::from_utf8_lossy(&bytes)))
    }

    /// Like `add_file`, but a missing or unreadable file adds nothing (Python behaviour
    /// for the optional user lists).
    pub fn add_file_if_exists(&mut self, path: &Path) -> usize {
        self.add_file(path).unwrap_or(0)
    }

    /// The name for `sha256`, which must be lower-case hex.
    pub fn get(&self, sha256: &str) -> Option<&str> {
        self.map.get(sha256).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_like_python() {
        let mut l = HashList::new();
        let n =
            l.add_text("# comment\n\n  ABCDEF  Some Name  \n0123\n  # indented comment\nff00 x\n");
        assert_eq!(n, 3);
        assert_eq!(l.get("abcdef"), Some("Some Name"));
        assert_eq!(l.get("0123"), Some("known-malicious"));
        assert_eq!(l.get("ff00"), Some("x"));
        assert_eq!(l.get("ABCDEF"), None, "keys are lower case");
    }

    #[test]
    fn missing_file() {
        let mut l = HashList::new();
        assert!(l.add_file(Path::new("/no/such/file")).is_err());
        assert_eq!(l.add_file_if_exists(Path::new("/no/such/file")), 0);
        assert!(l.is_empty());
    }
}
