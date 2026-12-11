//! User allowlist: `$WAREGONE_HOME/allowlist.txt`. Same format as
//! `waregone/detect/allowlist.py`: a line that starts with 64 hex digits is a hash, any
//! other line is a path glob (`*` also matches `/`). A glob with no `/` also matches the
//! file name alone.

use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct Allowlist {
    hashes: HashSet<String>,
    globs: Vec<(String, Regex)>,
}

impl Allowlist {
    /// Load the file. A missing or unreadable file gives an empty allowlist.
    pub fn load(path: &Path) -> Allowlist {
        match fs::read(path) {
            Ok(b) => Allowlist::parse(&String::from_utf8_lossy(&b)),
            Err(_) => Allowlist::default(),
        }
    }

    pub fn parse(text: &str) -> Allowlist {
        let mut al = Allowlist::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let first = line.split_whitespace().next().unwrap_or("");
            if first.len() == 64 && first.bytes().all(|b| b.is_ascii_hexdigit()) {
                al.hashes.insert(first.to_ascii_lowercase());
            } else {
                let g = expand_user(line).replace('\\', "/");
                al.globs.push((g.clone(), glob_regex(&g)));
            }
        }
        al
    }

    pub fn path_allowed(&self, path: &Path) -> bool {
        let s = norm(&path.to_string_lossy().replace('\\', "/"));
        let name = s.rsplit('/').next().unwrap_or(&s).to_string();
        self.globs
            .iter()
            .any(|(g, rx)| rx.is_match(&s) || (!g.contains('/') && rx.is_match(&name)))
    }

    pub fn hash_allowed(&self, sha256: &str) -> bool {
        self.hashes.contains(&sha256.to_ascii_lowercase())
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.globs.is_empty()
    }
}

fn expand_user(s: &str) -> String {
    if s == "~" || s.starts_with("~/") {
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        if let Some(h) = std::env::var_os(var) {
            return format!("{}{}", h.to_string_lossy(), &s[1..]);
        }
    }
    s.to_string()
}

/// Windows compares names without case, as Python's `os.path.normcase`.
fn norm(s: &str) -> String {
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s.to_string()
    }
}

/// Python `fnmatch` pattern to a regex: `*` any text (also `/`), `?` one character,
/// `[seq]`, `[!seq]`. Everything else is literal.
fn glob_regex(glob: &str) -> Regex {
    let glob = norm(glob);
    let chars: Vec<char> = glob.chars().collect();
    let mut rx = String::from("(?s)^");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '*' => rx.push_str(".*"),
            '?' => rx.push('.'),
            '[' => {
                // Find the closing bracket; "]" just after "[" or "[!" is a literal.
                let mut j = i;
                if j < chars.len() && chars[j] == '!' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    j += 1;
                }
                if j >= chars.len() {
                    rx.push_str(r"\[");
                } else {
                    let mut body: String = chars[i..j].iter().collect();
                    let negate = body.starts_with('!');
                    if negate {
                        body.remove(0);
                    }
                    let body = body.replace('\\', r"\\").replace('[', r"\[");
                    rx.push('[');
                    if negate {
                        rx.push('^');
                    }
                    rx.push_str(&body);
                    rx.push(']');
                    i = j + 1;
                }
            }
            _ => rx.push_str(&regex::escape(&c.to_string())),
        }
    }
    rx.push('$');
    Regex::new(&rx).unwrap_or_else(|_| Regex::new(&format!("^{}$", regex::escape(&glob))).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_globs() {
        let h = "A".repeat(64);
        let al = Allowlist::parse(&format!(
            "# c\n{h}  my tool\n/opt/tools/*\n*.iso\nre?ort[0-9].txt\n"
        ));
        assert!(al.hash_allowed(&"a".repeat(64)));
        assert!(
            al.path_allowed(Path::new("/opt/tools/deep/x.exe")),
            "* matches /"
        );
        assert!(
            al.path_allowed(Path::new("/home/u/big.iso")),
            "name-only glob"
        );
        assert!(al.path_allowed(Path::new("/x/report7.txt")));
        assert!(!al.path_allowed(Path::new("/x/reportA.txt")));
        assert!(!al.path_allowed(Path::new("/opt/other/x")));
    }

    #[test]
    fn negated_set_and_unclosed_bracket() {
        let al = Allowlist::parse("file[!a].bin\nodd[name\n");
        assert!(al.path_allowed(Path::new("/d/fileb.bin")));
        assert!(!al.path_allowed(Path::new("/d/filea.bin")));
        assert!(al.path_allowed(Path::new("/d/odd[name")));
    }

    #[test]
    fn missing_file_is_empty() {
        assert!(Allowlist::load(Path::new("/no/such/allowlist.txt")).is_empty());
    }
}
