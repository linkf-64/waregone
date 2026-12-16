//! The file scanner. The checks and points follow `Scanner._analyze` in
//! `waregone/scanner.py`, in the same order:
//!
//! 1. Allowlist (path, then SHA-256)
//! 2. Known-bad hashes and LOLDrivers hashes
//! 3. YARA rules (or the built-in EICAR check), weighted by file kind
//! 4. Double extension, script and shell patterns, file-name tricks
//! 5. Reduced points in text/source/skip files are capped below "suspicious"
//!
//! 6. Deep analysis: PE (`pe.rs`), ELF (`elf.rs`), ZIP/OOXML with the members
//!    (`zip.rs`, `Worker::scan_zip`) and OLE files (`ole.rs`, `olevba.rs`), then
//!    file-name tricks, masquerade (`masquerade.rs`) and anti-monitoring
//!    (`antimonitor.rs`)
//!
//! Not in Rust yet: unusual PE files (see `pe.rs`), some OLE files (see `olevba.rs`),
//! bzip2/LZMA ZIP members, and the macro check of OOXML files with a VBA project.
//! ClamAV and VirusTotal (`engines.rs`) run after the analysis, before the verdict. These files get `details.deep_analysis` =
//! [`NOT_IN_RUST`], and the desktop app scans them with Python.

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

/// Limits for ZIP scanning (`ArchiveLimits` in `waregone/detect/archives.py`).
const ZIP_MAX_DEPTH: u32 = 3;
const ZIP_MAX_MEMBERS: usize = 1000;
const ZIP_MAX_TOTAL: i128 = 256 << 20;
const ZIP_MAX_MEMBER: i128 = 64 << 20;
const ZIP_MAX_RATIO: f64 = 200.0;
const OOXML_MACRO_FREE: [&str; 6] = [".docx", ".xlsx", ".pptx", ".dotx", ".xltx", ".potx"];

static TEMPLATE_RX: std::sync::LazyLock<[regex::bytes::Regex; 2]> =
    std::sync::LazyLock::new(|| {
        [
            regex::bytes::Regex::new(
                r#"(?i-u)Type="[^"]*attachedTemplate"[^>]*Target="(https?://[^"]+)""#,
            )
            .unwrap(),
            regex::bytes::Regex::new(
                r#"(?i-u)Target="(https?://[^"]+)"[^>]*Type="[^"]*attachedTemplate""#,
            )
            .unwrap(),
        ]
    });

/// The first `n` characters (Python `s[:n]`).
fn chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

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

    /// Record a check that did not run, in `details.partial` (a list of texts).
    fn not_checked(&mut self, why: String) {
        let list = self
            .details
            .entry("partial".into())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(a) = list {
            let v = Value::String(why);
            if !a.contains(&v) {
                a.push(v);
            }
        }
    }

    /// The checks that did not run (empty: the file was checked in full).
    pub fn partial(&self) -> Vec<&str> {
        self.details
            .get("partial")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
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
    /// Optional engines (`Scanner._external_engines` in Python). Off by default.
    pub clamav: Option<crate::engines::ClamAv>,
    pub vt: Option<crate::engines::VirusTotal>,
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
            clamav: None,
            vt: None,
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
            fallback: false,
            #[cfg(feature = "yara")]
            yara: self.rules.as_ref().map(|r| r.scanner()),
        }
    }

    /// Scan one file. Read errors give a finding with verdict `error`.
    pub fn scan_file(&self, path: &Path) -> Finding {
        self.worker().scan_file(path)
    }

    /// `Scanner._external_engines`: ClamAV, then the VirusTotal hash lookup for files
    /// that are already at least "suspicious".
    fn external_engines(&self, f: &mut Finding, path: &Path) {
        if let Some(clam) = &self.clamav {
            let names = match clam.scan(path) {
                Ok(n) => n,
                Err(e) => {
                    f.detail("clamav_error", e);
                    f.not_checked("ClamAV failed".into());
                    Vec::new()
                }
            };
            if !names.is_empty() {
                f.add(
                    80,
                    format!("ClamAV: {}", names[..names.len().min(3)].join(", ")),
                );
                f.engine_hits.insert("clamav".into(), names);
            }
        }
        if let Some(vt) = &self.vt {
            if !f.sha256.is_empty() && f.score >= self.threshold / 2 {
                match vt.lookup(&f.sha256) {
                    Some(r) => {
                        let ratio = format!("{}/{}", r.malicious, r.total);
                        f.engine_hits
                            .insert("virustotal".into(), vec![ratio.clone()]);
                        f.detail(
                            "virustotal",
                            serde_json::json!({"malicious": r.malicious, "suspicious": r.suspicious, "total": r.total}),
                        );
                        if r.malicious >= 3 {
                            f.add(80, format!("VirusTotal: {ratio} engines flag this hash"));
                        } else if r.malicious >= 1 {
                            f.add(25, format!("VirusTotal: {ratio} engines flag this hash"));
                        }
                    }
                    None => {
                        if let Some(reason) = vt.disabled_reason() {
                            f.detail("virustotal_error", reason);
                        }
                    }
                }
            }
        }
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
        let items = walk::files(root, exclude)?;
        if jobs == 1 {
            let mut w = self.worker();
            items.for_each(|i| each(w.scan_item(i)));
            return Ok(());
        }
        let items: Vec<WalkItem> = items.collect();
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
        let items = walk::files(root, exclude)?;
        if jobs == 1 {
            let mut w = self.worker();
            return Ok(items.map(|i| w.scan_item(i)).collect());
        }
        let items: Vec<WalkItem> = items.collect();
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
    /// Set when a part of the current file needs the Python scanner (see [`NOT_IN_RUST`]).
    fallback: bool,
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
        let (sha, body, size) = match hash_and_head(path, MAX_DEEP as usize) {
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
        self.fallback = false;
        let data = (body.len() as u64 == size).then_some(body.as_slice());
        if data.is_none() {
            f.not_checked(format!(
                "rules and patterns read only the first {} MB",
                body.len() >> 20
            ));
        }
        let mut budget = ZIP_MAX_TOTAL;
        let src = Source {
            data,
            path: Some(path),
        };
        if let Err(e) = self.analyze(&mut f, &name, &full, &body, size, src, 0, &mut budget) {
            return Finding::error(path, e.to_string());
        }
        if self.fallback {
            f.detail("deep_analysis", NOT_IN_RUST);
        }
        sc.external_engines(&mut f, path);
        f.verdict = sc.verdict(f.score);
        if f.score > 0 {
            if let Some(ih) = f.details.get("imphash").and_then(Value::as_str) {
                if !ih.is_empty() {
                    f.reasons.push(format!("PE imphash: {ih}"));
                }
            }
        }
        f
    }

    /// `Scanner._scan_member`: one ZIP member, scanned from memory.
    fn scan_member(
        &mut self,
        display: String,
        data: &[u8],
        depth: u32,
        budget: &mut i128,
    ) -> Finding {
        let mut m = Finding::new(Path::new(""));
        m.path = display;
        m.sha256 = crate::hash::sha256_bytes(data);
        if self.sc.allowlist.hash_allowed(&m.sha256) {
            m.detail("allowlisted", "sha256");
            return m;
        }
        let name = m.path.rsplit('!').next().unwrap_or("").to_string();
        let src = Source {
            data: Some(data),
            path: None,
        };
        // No file is read for a member, so analyze cannot fail.
        let _ = self.analyze(
            &mut m,
            &name,
            &name,
            data,
            data.len() as u64,
            src,
            depth,
            budget,
        );
        m.verdict = self.sc.verdict(m.score);
        m
    }

    #[allow(clippy::too_many_arguments)]
    fn analyze(
        &mut self,
        f: &mut Finding,
        name: &str,
        full_path: &str,
        body: &[u8],
        size: u64,
        src: Source<'_>,
        depth: u32,
        budget: &mut i128,
    ) -> io::Result<()> {
        let sc = self.sc;
        // `body` is the content up to the size limit, for YARA rules and text patterns.
        let head = &body[..body.len().min(HEAD_SIZE)];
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

        match self.yara_hits(name, full_path, kind, body) {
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
            Some(Err(e)) => {
                f.reasons.push(format!("YARA scan failed: {e}"));
                f.not_checked("YARA scan failed".into());
            }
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
        // In a large program, short patterns such as "IEX" match random bytes, so
        // programs use only the first 4 MB.
        let text = if kind == Kind::Pe { head } else { body };
        for (table, w) in tables {
            if w == 0.0 {
                continue;
            }
            for p in table {
                if !p.rx.is_match(text) {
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
            f.not_checked(format!(
                "no deep analysis: file larger than {} MB",
                MAX_DEEP >> 20
            ));
        } else if deep_kind {
            let whole;
            let data: &[u8] = match (src.data, src.path) {
                (Some(d), _) => d,
                (None, Some(p)) => {
                    whole = std::fs::read(p)?;
                    &whole
                }
                (None, None) => &[],
            };
            if kind == Kind::Pe {
                match crate::pe::analyze_pe(data, head) {
                    Some((hits, det)) => {
                        for (pts, why) in hits {
                            f.add(pts, why);
                        }
                        f.details.extend(det);
                    }
                    None => {
                        f.detail("deep_analysis", NOT_IN_RUST);
                        self.fallback = true;
                    }
                }
            } else if kind == Kind::Elf {
                let (hits, det) = crate::elf::analyze_elf(data, head);
                for (pts, why) in hits {
                    f.add(pts, why);
                }
                f.details.extend(det);
            } else if kind == Kind::Ole {
                // Python: archives.ole_macro_hits. See ole.rs: no hits unless macros are possible.
                if crate::ole::may_have_macros(data) {
                    match crate::olevba::macro_hits(data) {
                        Some(hits) => {
                            for (pts, why) in hits {
                                f.add(pts, why);
                            }
                        }
                        None => {
                            f.detail("deep_analysis", NOT_IN_RUST);
                            self.fallback = true;
                        }
                    }
                }
            } else {
                self.scan_zip(f, data, depth, budget);
            }
        }

        for (pts, why) in h::name_hits(name) {
            f.add(pts as i64, why);
        }
        if kind == Kind::Pe {
            let signed = f
                .details
                .get("authenticode")
                .and_then(Value::as_str)
                .is_some_and(|a| a.starts_with("present"));
            let vi: BTreeMap<String, String> = f
                .details
                .get("version_info")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                        .collect()
                })
                .unwrap_or_default();
            for (pts, why) in crate::masquerade::pe_hits(name, full_path, &vi, signed) {
                f.add(pts, why);
            }
        }
        let monitor_data = if kind == Kind::Script { body } else { head };
        for (pts, why) in crate::antimonitor::static_hits(monitor_data, kind) {
            f.add(pts, why);
        }

        if h::capped(kind) {
            let limit = (sc.threshold / 2) as i64 - 1;
            weak = weak.min(limit.max(0));
        }
        f.add_points(weak);
        Ok(())
    }

    /// `Scanner._scan_zip` and `archives.scan_zip`: the container checks, then each
    /// member as its own finding. The most dangerous member adds its score.
    fn scan_zip(&mut self, f: &mut Finding, data: &[u8], depth: u32, budget: &mut i128) {
        use crate::zip::{open, OpenError, ReadError};
        let display = f.path.clone();
        let mut hits: Vec<(i64, String)> = Vec::new();
        let mut members: Vec<Finding> = Vec::new();
        match open(data) {
            Err(OpenError::Bad) => f.detail("zip_error", "bad zip"),
            Err(OpenError::Other(e)) => f.detail("zip_error", chars(&e, 100)),
            Ok(zf) => {
                f.detail("members", zf.infos.len());
                let ext = suffix(display.rsplit('!').next().unwrap_or(""));
                self.ooxml_hits(f, &zf, &ext, &mut hits);
                let n_infos = zf.infos.len();
                if n_infos > ZIP_MAX_MEMBERS {
                    hits.push((
                        10,
                        format!(
                            "Archive has {n_infos} members (limit {ZIP_MAX_MEMBERS}); not all scanned"
                        ),
                    ));
                }
                let (mut encrypted, mut traversal, mut skipped_large) = (0, 0, 0u64);
                for i in 0..n_infos.min(ZIP_MAX_MEMBERS) {
                    let info = &zf.infos[i];
                    if info.is_dir() {
                        continue;
                    }
                    let n = info.filename.clone();
                    if n.starts_with('/') || n.replace('\\', "/").split('/').any(|p| p == "..") {
                        traversal += 1;
                    }
                    if info.flag_bits & 1 != 0 {
                        encrypted += 1;
                        continue;
                    }
                    let ratio = info.file_size as f64 / info.compress_size.max(1) as f64;
                    if info.file_size > (1 << 20) && ratio > ZIP_MAX_RATIO {
                        hits.push((
                            30,
                            format!("Possible zip bomb: member {n} ratio {ratio:.0}:1; skipped"),
                        ));
                        continue;
                    }
                    if info.file_size > ZIP_MAX_MEMBER || info.file_size > *budget {
                        skipped_large += 1;
                        continue;
                    }
                    let member = match zf.read(i, info.file_size + 1) {
                        Ok(d) => d,
                        Err(ReadError::Failed) => Vec::new(),
                        Err(ReadError::NotInRust) => {
                            self.fallback = true;
                            continue;
                        }
                    };
                    *budget -= member.len() as i128;
                    let inner = format!("{display}!{n}");
                    let nested =
                        member.starts_with(b"PK\x03\x04") || member.starts_with(b"PK\x05\x06");
                    if nested && depth + 1 > ZIP_MAX_DEPTH {
                        hits.push((10, format!("Nested archive too deep: {inner}")));
                        continue;
                    }
                    members.push(self.scan_member(inner, &member, depth + 1, budget));
                }
                if skipped_large > 0 {
                    f.detail("skipped_large", skipped_large);
                    f.not_checked(format!("{skipped_large} archive member(s) too large"));
                }
                if encrypted > 0 {
                    f.detail("encrypted", encrypted);
                    f.not_checked(format!("{encrypted} encrypted archive member(s)"));
                    hits.push((
                        10,
                        format!("{encrypted} encrypted member(s) cannot be inspected"),
                    ));
                }
                if traversal > 0 {
                    hits.push((
                        15,
                        format!("{traversal} member(s) with path traversal names"),
                    ));
                }
            }
        }
        for (pts, why) in hits {
            f.add(pts, why);
        }
        if f.details.get("vba_macros") == Some(&Value::Bool(true)) {
            // Python adds the oletools macro analysis of the document.
            self.fallback = true;
        }
        for m in &members {
            for why in m.partial() {
                f.not_checked(format!("archive member: {why}"));
            }
        }
        let flagged: Vec<&Finding> = members.iter().filter(|m| m.score > 0).collect();
        let Some(&top) = flagged
            .iter()
            .fold(None::<&&Finding>, |best, m| match best {
                Some(b) if b.score >= m.score => Some(b),
                _ => Some(m),
            })
        else {
            return;
        };
        let why: Vec<&str> = top.reasons.iter().take(4).map(String::as_str).collect();
        f.add(
            top.score as i64,
            format!("Member {}: {}", top.path, why.join("; ")),
        );
        let list: Vec<Value> = flagged
            .iter()
            .map(|m| serde_json::to_value(m).unwrap_or(Value::Null))
            .collect();
        f.detail("members_flagged", list);
        for m in &flagged {
            if !std::ptr::eq(*m, top) {
                f.reasons.push(format!(
                    "Member {} ({}, score {})",
                    m.path,
                    m.verdict.as_str(),
                    m.score
                ));
            }
        }
    }

    /// `archives._ooxml_hits`: macros, Excel 4.0 sheets and remote templates.
    fn ooxml_hits(
        &mut self,
        f: &mut Finding,
        zf: &crate::zip::Archive<'_>,
        ext: &str,
        hits: &mut Vec<(i64, String)>,
    ) {
        use crate::zip::ReadError;
        let names: Vec<&str> = zf.infos.iter().map(|i| i.filename.as_str()).collect();
        if !names.contains(&"[Content_Types].xml") {
            return;
        }
        f.detail("ooxml", true);
        if let Some(v) = names
            .iter()
            .find(|n| n.to_lowercase().ends_with("vbaproject.bin"))
        {
            hits.push((
                40,
                format!("Office document contains a VBA macro project ({v})"),
            ));
            if OOXML_MACRO_FREE.contains(&ext) {
                hits.push((
                    20,
                    format!("Macro project inside a macro-free extension ({ext})"),
                ));
            }
            f.detail("vba_macros", true);
        }
        if names.iter().any(|n| {
            let l = n.to_lowercase();
            l.starts_with("xl/macrosheets/") || l.starts_with("xl/externallinks/")
        }) {
            hits.push((10, "Excel 4.0 macro sheet or external links".into()));
        }
        for n in &names {
            if !n.ends_with(".rels") {
                continue;
            }
            let Some(i) = zf.index_of(n) else { continue };
            let raw = if zf.infos[i].file_size < (1 << 20) {
                match zf.read_all(i) {
                    Ok(d) => d,
                    Err(ReadError::Failed) => continue,
                    Err(ReadError::NotInRust) => {
                        self.fallback = true;
                        continue;
                    }
                }
            } else {
                Vec::new()
            };
            let m = TEMPLATE_RX[0]
                .captures(&raw)
                .or_else(|| TEMPLATE_RX[1].captures(&raw));
            if let Some(c) = m {
                let url = String::from_utf8_lossy(&c[1]);
                hits.push((
                    30,
                    format!("Remote template injection: {}", chars(&url, 100)),
                ));
                break;
            }
        }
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

/// Where `analyze` gets the whole content for deep analysis.
#[derive(Clone, Copy)]
struct Source<'a> {
    /// The whole file or member, when it is in memory.
    data: Option<&'a [u8]>,
    /// The file on disk (None for ZIP members).
    path: Option<&'a Path>,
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
    fn patterns_after_the_first_4_mb_count() {
        let dir = tempfile::tempdir().unwrap();
        let sc = full();
        let tail: &[u8] = b"\nvssadmin delete shadows /all /quiet\n";
        let (near, far) = (dir.path().join("near.ps1"), dir.path().join("far.ps1"));
        fs::write(&near, tail).unwrap();
        fs::write(&far, [vec![b'#'; 5 << 20], tail.to_vec()].concat()).unwrap();
        let (n, f) = (sc.scan_file(&near), sc.scan_file(&far));
        assert_eq!(n.verdict, Verdict::Malicious);
        assert_eq!((f.score, f.verdict), (n.score, n.verdict));
        assert!(f.partial().is_empty());
    }

    #[test]
    fn larger_than_the_limit_is_partly_checked() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.bin");
        fs::File::create(&p).unwrap().set_len(MAX_DEEP + 1).unwrap();
        let f = full().scan_file(&p);
        assert_eq!(f.verdict, Verdict::Clean);
        assert_eq!(
            f.partial(),
            ["rules and patterns read only the first 64 MB"]
        );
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
