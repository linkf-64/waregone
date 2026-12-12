//! The file scanner. The checks and points follow `Scanner._analyze` in
//! `waregone/scanner.py`, in the same order:
//!
//! 1. Allowlist (path, then SHA-256)
//! 2. Known-bad hashes and LOLDrivers hashes
//! 3. YARA rules (or the built-in EICAR check), weighted by file kind
//! 4. Double extension, script and shell patterns, file-name tricks
//! 5. Reduced points in text/source/skip files are capped below "suspicious"
//!
//! 6. ELF deep analysis (`elf.rs`), file-name tricks, anti-monitoring (ELF and scripts)
//!
//! Not in Rust yet: PE/ZIP/OLE deep analysis, the PE masquerade and PE anti-monitoring
//! checks, ClamAV and VirusTotal. These files get `details.deep_analysis` = [`NOT_IN_RUST`].

use crate::allowlist::Allowlist;
use crate::filetype::{classify, suffix, Kind};
use crate::hash::hash_and_head;
use crate::hashlist::HashList;
use crate::heuristics::{self as h, py_round};
use crate::home::{user_signature_dir, waregone_home, BUNDLED_HASHES};
use crate::walk::{self, WalkError, WalkItem};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

/// Score at or above `threshold`: malicious. At or above `threshold / 2`: suspicious.
pub const DEFAULT_THRESHOLD: u32 = 50;
/// YARA and the patterns see the first 4 MiB of each file.
pub const HEAD_SIZE: usize = 4 << 20;
/// Larger PE/ELF/ZIP/OLE files get no deep analysis (`DEFAULT_MAX_DEEP` in Python).
pub const MAX_DEEP: u64 = 64 << 20;
/// `details.deep_analysis` for kinds that only Python analyses in depth today.
pub const NOT_IN_RUST: &str = "not in the Rust scanner yet (use waregone scan)";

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
    pub details: BTreeMap<String, Value>,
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

    fn add(&mut self, points: i64, reason: String) {
        self.score = self
            .score
            .saturating_add(points.clamp(0, u32::MAX as i64) as u32);
        self.reasons.push(reason);
    }

    fn detail(&mut self, key: &str, value: impl Into<Value>) {
        self.details.insert(key.to_string(), value.into());
    }
}

/// One matching YARA rule.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleHit {
    pub rule: String,
    pub namespace: String,
    pub score: Option<i64>,
    pub full_context: String,
}

/// What the scanner loads.
#[derive(Debug, Clone)]
pub struct Options {
    /// Use this hash list instead of the bundled list.
    pub hash_db: Option<PathBuf>,
    /// Use the `*.yar` files of this folder instead of the bundled rules.
    pub rules_dir: Option<PathBuf>,
    /// Use YARA rules (if the `yara` feature is built in).
    pub yara: bool,
    /// Also load `$WAREGONE_HOME/signatures` (from `waregone update`).
    pub user_signatures: bool,
    /// Load `$WAREGONE_HOME/allowlist.txt`.
    pub allowlist: bool,
    pub threshold: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            hash_db: None,
            rules_dir: None,
            yara: true,
            user_signatures: true,
            allowlist: true,
            threshold: DEFAULT_THRESHOLD,
        }
    }
}

pub struct Scanner {
    pub bad_hashes: HashList,
    pub driver_hashes: HashList,
    pub allowlist: Allowlist,
    pub threshold: u32,
    /// Rule files that did not compile (left out).
    pub rule_errors: Vec<String>,
    #[cfg(feature = "yara")]
    pub rules: Option<crate::rules::RuleSet>,
}

impl Scanner {
    /// A scanner with only these hash lists: no YARA rules, no allowlist.
    pub fn new(bad_hashes: HashList, driver_hashes: HashList) -> Self {
        Scanner {
            bad_hashes,
            driver_hashes,
            allowlist: Allowlist::default(),
            threshold: DEFAULT_THRESHOLD,
            rule_errors: Vec::new(),
            #[cfg(feature = "yara")]
            rules: None,
        }
    }

    /// Load the signatures. Fails only if `opts.hash_db` cannot be read.
    pub fn load(opts: &Options) -> io::Result<Self> {
        let mut bad = HashList::new();
        match &opts.hash_db {
            Some(p) => {
                bad.add_file(p)?;
            }
            None => {
                bad.add_text(BUNDLED_HASHES);
            }
        }
        let mut drivers = HashList::new();
        let user_dir = user_signature_dir();
        if opts.user_signatures {
            bad.add_file_if_exists(&user_dir.join("hashes.txt"));
            drivers.add_file_if_exists(&user_dir.join("vulnerable_drivers.txt"));
        }
        let mut sc = Scanner::new(bad, drivers);
        sc.threshold = opts.threshold;
        if opts.allowlist {
            sc.allowlist = Allowlist::load(&waregone_home().join("allowlist.txt"));
        }
        #[cfg(feature = "yara")]
        if opts.yara {
            use crate::rules::{bundled_sources, sources_in, RuleSet};
            let mut sources = match &opts.rules_dir {
                Some(d) => sources_in(d, "b_"),
                None => bundled_sources(),
            };
            if opts.user_signatures {
                sources.extend(sources_in(&user_dir.join("rules"), "u_"));
            }
            if let Some(rs) = RuleSet::compile(&sources) {
                sc.rule_errors = rs.errors.clone();
                sc.rules = Some(rs);
            }
        }
        Ok(sc)
    }

    /// Number of compiled YARA rules (0 = the built-in EICAR check is used).
    pub fn rule_count(&self) -> usize {
        #[cfg(feature = "yara")]
        if let Some(r) = &self.rules {
            return r.count;
        }
        0
    }

    /// A worker for one thread. It keeps a YARA scanner for many files.
    pub fn worker(&self) -> Worker<'_> {
        Worker {
            sc: self,
            #[cfg(feature = "yara")]
            yara: self.rules.as_ref().map(|r| r.scanner()),
        }
    }

    /// Scan one file. Read errors give a finding with verdict `error`.
    pub fn scan_file(&self, path: &Path) -> Finding {
        self.worker().scan_file(path)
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

    /// Scan `root` (a file or a folder) with `jobs` threads (0 = one for each CPU).
    /// The results are in walk order. Returns `Err(NotFound)` if `root` does not exist.
    /// Like [`Scanner::scan`], but gives each result to `each` as soon as it is ready
    /// (in no fixed order). `each` runs on the worker threads.
    pub fn scan_each<F>(
        &self,
        root: &Path,
        exclude: &[PathBuf],
        jobs: usize,
        each: F,
    ) -> io::Result<()>
    where
        F: Fn(Finding) + Sync,
    {
        let items: Vec<WalkItem> = walk::files(root, exclude)?.collect();
        if jobs == 1 {
            let mut w = self.worker();
            items.into_iter().for_each(|i| each(w.scan_item(i)));
            return Ok(());
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .map_err(|e| io::Error::other(e.to_string()))?;
        pool.install(|| {
            items
                .into_par_iter()
                .for_each_init(|| self.worker(), |w, i| each(w.scan_item(i)))
        });
        Ok(())
    }

    pub fn scan(&self, root: &Path, exclude: &[PathBuf], jobs: usize) -> io::Result<Vec<Finding>> {
        let items: Vec<WalkItem> = walk::files(root, exclude)?.collect();
        if jobs == 1 {
            let mut w = self.worker();
            return Ok(items.into_iter().map(|i| w.scan_item(i)).collect());
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(pool.install(|| {
            items
                .into_par_iter()
                .map_init(|| self.worker(), |w, i| w.scan_item(i))
                .collect()
        }))
    }
}

pub struct Worker<'s> {
    sc: &'s Scanner,
    #[cfg(feature = "yara")]
    yara: Option<yara_x::Scanner<'s>>,
}

impl Worker<'_> {
    fn scan_item(&mut self, item: WalkItem) -> Finding {
        match item {
            Ok(p) => self.scan_file(&p),
            Err(WalkError { path, message }) => Finding::error(&path, message),
        }
    }

    pub fn scan_file(&mut self, path: &Path) -> Finding {
        let sc = self.sc;
        if sc.allowlist.path_allowed(path) {
            let mut f = Finding::new(path);
            f.detail("allowlisted", "path");
            f.reasons.push("Allowlisted by path".into());
            return f;
        }
        let (sha, head, size) = match hash_and_head(path, HEAD_SIZE) {
            Ok(x) => x,
            Err(e) => return Finding::error(path, e.to_string()),
        };
        let mut f = Finding::new(path);
        f.sha256 = sha;
        if sc.allowlist.hash_allowed(&f.sha256) {
            f.detail("allowlisted", "sha256");
            f.reasons.push("Allowlisted by SHA-256".into());
            return f;
        }
        f.detail("size", size);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let full = f.path.clone();
        if let Err(e) = self.analyze(&mut f, &name, &full, &head, size) {
            return Finding::error(path, e.to_string());
        }
        f.verdict = sc.verdict(f.score);
        f
    }

    fn analyze(
        &mut self,
        f: &mut Finding,
        name: &str,
        full_path: &str,
        head: &[u8],
        size: u64,
    ) -> io::Result<()> {
        let sc = self.sc;
        let kind = classify(name, head);
        f.detail("kind", kind.as_str());
        let mut weak: i64 = 0;

        if let Some(n) = sc.bad_hashes.get(&f.sha256) {
            f.add(100, format!("Known-bad hash: {n}"));
        }
        if let Some(label) = sc.driver_hashes.get(&f.sha256) {
            // A vulnerable (but genuine) driver is a risk, not proof of an attack.
            let points = if label.starts_with("malicious") {
                100
            } else {
                40
            };
            f.add(points, format!("LOLDrivers: {label}"));
        }

        match self.yara_hits(name, full_path, kind, head) {
            Some(Ok(hits)) => {
                let base_w = h::yara_weight(kind);
                for hit in hits {
                    let default = if hit.namespace.starts_with("u_") {
                        40
                    } else {
                        60
                    };
                    let sev = hit.score.unwrap_or(default);
                    let ctx: HashSet<&str> = hit.full_context.split(',').map(str::trim).collect();
                    let w = if ctx.contains("any") || ctx.contains(kind.as_str()) {
                        1.0
                    } else {
                        base_w
                    };
                    let pts = py_round(sev as f64 * w);
                    f.engine_hits
                        .entry("yara".into())
                        .or_default()
                        .push(hit.rule.clone());
                    if pts <= 0 {
                        continue;
                    }
                    if w >= 1.0 {
                        f.add(pts, format!("YARA: {}", hit.rule));
                    } else {
                        weak += pts;
                        f.reasons.push(format!(
                            "YARA: {} (reduced: {} file)",
                            hit.rule,
                            kind.as_str()
                        ));
                    }
                }
            }
            Some(Err(e)) => f.reasons.push(format!("YARA scan failed: {e}")),
            None => {
                // No YARA rules: the built-in EICAR test signature.
                if head.starts_with(&eicar()) && head.len() <= 128 {
                    f.add(100, "Signature: EICAR test file".into());
                }
            }
        }

        if h::double_extension(name) {
            f.add(40, "Deceptive double extension".into());
        }

        let tables: [(&[h::Pattern], f64); 2] = [
            (&h::SCRIPT_PATTERNS, h::pattern_weight(kind)),
            (&h::SHELL_PATTERNS, h::shell_weight(kind)),
        ];
        for (table, w) in tables {
            if w == 0.0 {
                continue;
            }
            for p in table {
                if !p.rx.is_match(head) {
                    continue;
                }
                let pts = py_round(p.points as f64 * w);
                if pts <= 0 {
                    continue;
                }
                if w >= 1.0 {
                    f.add(pts, p.why.clone());
                } else {
                    weak += pts;
                    f.reasons
                        .push(format!("{} (reduced: {} file)", p.why, kind.as_str()));
                }
            }
        }

        let deep_kind = matches!(kind, Kind::Pe | Kind::Elf | Kind::Zip | Kind::Ole);
        if deep_kind && size > MAX_DEEP {
            f.detail(
                "deep_analysis",
                format!("skipped: file larger than {} MB", MAX_DEEP >> 20),
            );
        } else if kind == Kind::Elf {
            let whole;
            let data: &[u8] = if head.len() as u64 == size {
                head
            } else {
                whole = std::fs::read(full_path)?;
                &whole
            };
            let (hits, det) = crate::elf::analyze_elf(data, head);
            for (pts, why) in hits {
                f.add(pts, why);
            }
            f.details.extend(det);
        } else if deep_kind {
            f.detail("deep_analysis", NOT_IN_RUST);
        }

        for (pts, why) in h::name_hits(name) {
            f.add(pts as i64, why);
        }
        for (pts, why) in crate::antimonitor::static_hits(head, kind) {
            f.add(pts, why);
        }

        if h::capped(kind) {
            let limit = (sc.threshold / 2) as i64 - 1;
            weak = weak.min(limit.max(0));
        }
        f.add_points(weak);
        Ok(())
    }

    #[cfg(feature = "yara")]
    fn yara_hits(
        &mut self,
        name: &str,
        full_path: &str,
        kind: Kind,
        head: &[u8],
    ) -> Option<Result<Vec<RuleHit>, String>> {
        let y = self.yara.as_mut()?;
        let ext = suffix(name);
        let ex = crate::rules::Externals {
            filename: name,
            filepath: full_path,
            extension: &ext,
            filetype: kind.as_str(),
        };
        Some(crate::rules::scan(y, head, &ex))
    }

    #[cfg(not(feature = "yara"))]
    fn yara_hits(
        &mut self,
        _n: &str,
        _p: &str,
        _k: Kind,
        _h: &[u8],
    ) -> Option<Result<Vec<RuleHit>, String>> {
        let _ = suffix;
        None
    }
}

impl Finding {
    fn add_points(&mut self, points: i64) {
        self.score = self
            .score
            .saturating_add(points.clamp(0, u32::MAX as i64) as u32);
    }
}

/// The EICAR test string, built from two parts so this source file is not flagged.
pub(crate) fn eicar() -> Vec<u8> {
    let mut s = String::from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
    s.push_str("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    s.into_bytes()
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

    fn full() -> Scanner {
        let opts = Options {
            user_signatures: false,
            allowlist: false,
            ..Options::default()
        };
        Scanner::load(&opts).unwrap()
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
            assert_eq!(by_name("ok.txt").details["kind"], "text");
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
    fn eicar_with_and_without_rules() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("eicar.com");
        fs::write(&p, eicar()).unwrap();
        // No hash list, no rules: the built-in signature.
        let plain = Scanner::new(HashList::new(), HashList::new()).scan_file(&p);
        assert_eq!(
            plain.reasons,
            vec!["Signature: EICAR test file".to_string()]
        );
        assert_eq!(plain.verdict, Verdict::Malicious);
        let f = full().scan_file(&p);
        assert_eq!(f.score, 200);
        assert!(f
            .reasons
            .contains(&"Known-bad hash: EICAR-Test-File".to_string()));
        #[cfg(feature = "yara")]
        {
            assert!(f.reasons.contains(&"YARA: EICAR_Test_File".to_string()));
            assert_eq!(f.engine_hits["yara"], vec!["EICAR_Test_File".to_string()]);
        }
    }

    #[test]
    fn script_patterns_full_and_reduced() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("wipe.bat");
        fs::write(&script, b"vssadmin delete shadows /all /quiet\r\n").unwrap();
        let f = full().scan_file(&script);
        assert_eq!(f.details["kind"], "script");
        assert!(f
            .reasons
            .contains(&"Deletes shadow copies (ransomware behaviour)".to_string()));
        assert_eq!(f.verdict, Verdict::Malicious);

        // The same text in a Markdown file only describes it: reduced, and capped below suspicious.
        let doc = dir.path().join("notes.md");
        fs::write(
            &doc,
            b"Ransomware runs vssadmin delete shadows and wbadmin delete catalog.",
        )
        .unwrap();
        let f = full().scan_file(&doc);
        assert_eq!(f.details["kind"], "source");
        assert!(f.score <= 24, "score {}", f.score);
        assert_eq!(f.verdict, Verdict::Clean);
        assert!(f
            .reasons
            .iter()
            .all(|r| r.ends_with("(reduced: source file)") || r.starts_with("YARA")));
    }

    #[test]
    fn allowlist_path_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("eicar.com");
        fs::write(&p, eicar()).unwrap();
        let mut sc = full();
        sc.allowlist = Allowlist::parse("*/eicar.com\n");
        let f = sc.scan_file(&p);
        assert_eq!((f.verdict, f.sha256.as_str()), (Verdict::Clean, ""));
        assert_eq!(f.details["allowlisted"], "path");
        sc.allowlist = Allowlist::parse(&sha256_bytes(&eicar()));
        let f = sc.scan_file(&p);
        assert_eq!(f.verdict, Verdict::Clean);
        assert_eq!(f.details["allowlisted"], "sha256");
    }

    #[test]
    fn double_extension_scores() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("invoice.pdf.exe");
        fs::write(&p, b"not really a program").unwrap();
        let f = full().scan_file(&p);
        assert_eq!(f.score, 40);
        assert_eq!(f.verdict, Verdict::Suspicious);
    }

    #[test]
    fn bundled_list_has_eicar() {
        let sc = full();
        assert_eq!(
            sc.bad_hashes.get(&sha256_bytes(&eicar())),
            Some("EICAR-Test-File")
        );
        #[cfg(feature = "yara")]
        assert_eq!(sc.rule_count(), 3);
    }

    #[test]
    fn json_keys_match_python() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a");
        fs::write(&p, b"a").unwrap();
        let v = serde_json::to_value(scanner_with(b"x", None).scan_file(&p)).unwrap();
        let mut got: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        got.sort();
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
        assert_eq!(got, want);
        assert_eq!(v["verdict"], "clean");
    }
}
