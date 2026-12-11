//! The file scanner. Today: known-bad hashes and LOLDrivers hashes, with the same points
//! and verdicts as `waregone/scanner.py`. YARA and the heuristics come later.

use crate::hash::sha256_file;
use crate::hashlist::HashList;
use crate::home::{user_signature_dir, BUNDLED_HASHES};
use crate::walk::{self, WalkError, WalkItem};
use rayon::prelude::*;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// Score at or above `threshold`: malicious. At or above `threshold / 2`: suspicious.
pub const DEFAULT_THRESHOLD: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Error,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
            Verdict::Error => "error",
        }
    }

    /// Malicious or suspicious.
    pub fn is_flagged(self) -> bool {
        matches!(self, Verdict::Malicious | Verdict::Suspicious)
    }
}

/// The result for one file. The JSON form has the same keys as Python's `Finding.to_dict()`.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: String,
    pub sha256: String,
    pub score: u32,
    pub verdict: Verdict,
    pub reasons: Vec<String>,
    pub engine_hits: BTreeMap<String, Vec<String>>,
    pub details: BTreeMap<String, serde_json::Value>,
}

impl Finding {
    fn new(path: &Path) -> Self {
        Finding {
            path: path.to_string_lossy().into_owned(),
            sha256: String::new(),
            score: 0,
            verdict: Verdict::Clean,
            reasons: Vec::new(),
            engine_hits: BTreeMap::new(),
            details: BTreeMap::new(),
        }
    }

    fn error(path: &Path, message: String) -> Self {
        let mut f = Finding::new(path);
        f.verdict = Verdict::Error;
        f.reasons.push(message);
        f
    }

    fn add(&mut self, points: u32, reason: String) {
        self.score += points;
        self.reasons.push(reason);
    }
}

#[derive(Debug, Clone)]
pub struct Scanner {
    pub bad_hashes: HashList,
    pub driver_hashes: HashList,
    pub threshold: u32,
}

impl Scanner {
    pub fn new(bad_hashes: HashList, driver_hashes: HashList) -> Self {
        Scanner {
            bad_hashes,
            driver_hashes,
            threshold: DEFAULT_THRESHOLD,
        }
    }

    /// The bundled hash list (or `hash_db` instead of it), plus the lists from
    /// `waregone update` in the user's signature folder if `user_signatures` is true.
    pub fn with_signatures(hash_db: Option<&Path>, user_signatures: bool) -> io::Result<Self> {
        let mut bad = HashList::new();
        match hash_db {
            Some(p) => {
                bad.add_file(p)?;
            }
            None => {
                bad.add_text(BUNDLED_HASHES);
            }
        }
        let mut drivers = HashList::new();
        if user_signatures {
            let dir = user_signature_dir();
            bad.add_file_if_exists(&dir.join("hashes.txt"));
            drivers.add_file_if_exists(&dir.join("vulnerable_drivers.txt"));
        }
        Ok(Scanner::new(bad, drivers))
    }

    /// Scan one file. Read errors give a finding with verdict `error`.
    pub fn scan_file(&self, path: &Path) -> Finding {
        let mut f = Finding::new(path);
        match sha256_file(path) {
            Ok(h) => f.sha256 = h,
            Err(e) => return Finding::error(path, e.to_string()),
        }
        if let Some(name) = self.bad_hashes.get(&f.sha256) {
            f.add(100, format!("Known-bad hash: {name}"));
        }
        if let Some(label) = self.driver_hashes.get(&f.sha256) {
            // A vulnerable (but genuine) driver is a risk, not proof of an attack.
            let points = if label.starts_with("malicious") {
                100
            } else {
                40
            };
            f.add(points, format!("LOLDrivers: {label}"));
        }
        f.verdict = self.verdict(f.score);
        f
    }

    fn verdict(&self, score: u32) -> Verdict {
        if score >= self.threshold {
            Verdict::Malicious
        } else if score >= self.threshold / 2 {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        }
    }

    fn scan_item(&self, item: WalkItem) -> Finding {
        match item {
            Ok(p) => self.scan_file(&p),
            Err(WalkError { path, message }) => Finding::error(&path, message),
        }
    }

    /// Scan `root` (a file or a folder) with `jobs` threads (0 = one for each CPU).
    /// The results are in walk order. Returns `Err(NotFound)` if `root` does not exist.
    pub fn scan(&self, root: &Path, exclude: &[PathBuf], jobs: usize) -> io::Result<Vec<Finding>> {
        let items: Vec<WalkItem> = walk::files(root, exclude)?.collect();
        if jobs == 1 {
            return Ok(items.into_iter().map(|i| self.scan_item(i)).collect());
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(pool.install(|| items.into_par_iter().map(|i| self.scan_item(i)).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_bytes;
    use std::fs;

    fn scanner_with(bad: &[u8], driver: Option<(&[u8], &str)>) -> Scanner {
        let mut b = HashList::new();
        b.add_text(&format!("{} Test-Bad\n", sha256_bytes(bad)));
        let mut d = HashList::new();
        if let Some((data, label)) = driver {
            d.add_text(&format!("{} {label}\n", sha256_bytes(data)));
        }
        Scanner::new(b, d)
    }

    #[test]
    fn verdicts_and_reasons() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::write(r.join("bad.bin"), b"bad bytes").unwrap();
        fs::write(r.join("ok.txt"), b"hello").unwrap();
        fs::write(r.join("vuln.sys"), b"driver").unwrap();
        let sc = scanner_with(b"bad bytes", Some((b"driver", "vulnerable: RTCore64.sys")));
        for jobs in [1, 0, 4] {
            let res = sc.scan(r, &[], jobs).unwrap();
            assert_eq!(res.len(), 3);
            let by_name = |n: &str| res.iter().find(|f| f.path.ends_with(n)).unwrap();
            assert_eq!(by_name("bad.bin").verdict, Verdict::Malicious);
            assert_eq!(
                by_name("bad.bin").reasons,
                vec!["Known-bad hash: Test-Bad".to_string()]
            );
            assert_eq!(by_name("ok.txt").verdict, Verdict::Clean);
            assert_eq!(by_name("ok.txt").sha256, sha256_bytes(b"hello"));
            assert_eq!(by_name("vuln.sys").score, 40);
            assert_eq!(by_name("vuln.sys").verdict, Verdict::Suspicious);
        }
    }

    #[test]
    fn malicious_driver_label_scores_100() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("evil.sys");
        fs::write(&p, b"evil").unwrap();
        let sc = scanner_with(b"x", Some((b"evil", "malicious: Evil driver")));
        assert_eq!(sc.scan_file(&p).score, 100);
    }

    #[test]
    fn bundled_list_has_eicar() {
        let sc = Scanner::with_signatures(None, false).unwrap();
        let eicar = sha256_bytes(eicar_bytes().as_slice());
        assert_eq!(sc.bad_hashes.get(&eicar), Some("EICAR-Test-File"));
    }

    #[test]
    fn json_keys_match_python() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a");
        fs::write(&p, b"a").unwrap();
        let v = serde_json::to_value(scanner_with(b"x", None).scan_file(&p)).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        let mut want = vec![
            "path",
            "sha256",
            "score",
            "verdict",
            "reasons",
            "engine_hits",
            "details",
        ];
        want.sort();
        let mut got = keys.clone();
        got.sort();
        assert_eq!(got, want);
        assert_eq!(v["verdict"], "clean");
    }

    /// The EICAR test string, built from two parts so this source file is not flagged.
    pub(crate) fn eicar_bytes() -> Vec<u8> {
        let mut s = String::from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
        s.push_str("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        s.into_bytes()
    }
}
