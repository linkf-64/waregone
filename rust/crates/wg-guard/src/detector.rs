//! Mass-encryption detector: scores file events inside a sliding time window.
//! Same signals, points and texts as `waregone/realtime/detector.py`:
//!
//! * modification: 0.5 each, capped at 30 in total (plain edits never trigger alone);
//! * high-entropy content (> 7.5 bits/byte) in a file whose extension implies a
//!   low-entropy or known-magic format, and whose magic bytes do not match: 10 each;
//! * rename to a new extension that is unknown and shared by at least `min_shared_ext`
//!   files: 5 each;
//! * ransom-note-like file: 15 for a strong name, 40 when the content also has ransom
//!   words (notes count at most 80 in total).
//!
//! A trigger happens when the total reaches `threshold` (default 100). Then the window
//! is cleared and the detector is quiet for `cooldown` seconds.
//! Time is given by the caller in seconds (any monotonic clock), so tests are exact.

use crate::magic::{
    is_known_extension, is_text_ext, magic_matches, shannon_entropy, MIN_SAMPLE, SAMPLE_SIZE,
};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;
use wg_core::filetype::suffix;

const NOTE_EXTS: &[&str] = &[".txt", ".html", ".htm", ".hta"];
static STRONG_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(decrypt|restore|recover|how[_ .-]?to|ransom|unlock|your[_ .-]?files|files[_ .-]?(are|were)[_ .-]?encrypted|instructions?)",
    )
    .unwrap()
});
static WEAK_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(readme|read[_ -]?me|help|info|attention)").unwrap());
const NOTE_WORDS: &[&str] = &[
    "bitcoin",
    "btc",
    "decrypt",
    "ransom",
    "wallet",
    "tor browser",
    "your files",
    "encrypted",
    "private key",
    ".onion",
];

const MODIFY_POINTS: f64 = 0.5;
const MODIFY_CAP: f64 = 30.0;
const SUSPICIOUS_POINTS: f64 = 10.0;
const RENAME_POINTS: f64 = 5.0;
const NOTE_STRONG_POINTS: f64 = 15.0;
const NOTE_CONTENT_POINTS: f64 = 40.0;
const NOTE_CAP: f64 = 80.0;
const MAX_TRACKED: usize = 50_000;

/// A positive evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct Trigger {
    pub score: f64,
    pub detail: String,
    pub path: String,
}

/// Key to (time, value), oldest first, with cheap pruning from the front.
#[derive(Debug)]
struct Window<V> {
    map: HashMap<String, (f64, V, u64)>,
    order: VecDeque<(u64, String)>,
    seq: u64,
}

impl<V> Default for Window<V> {
    fn default() -> Self {
        Window {
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }
}

impl<V> Window<V> {
    fn put(&mut self, key: &str, t: f64, value: V) {
        self.seq += 1;
        self.map.insert(key.to_string(), (t, value, self.seq));
        self.order.push_back((self.seq, key.to_string()));
        while self.map.len() > MAX_TRACKED {
            self.pop_front();
        }
        if self.order.len() > 4 * self.map.len() + 1024 {
            self.compact();
        }
    }

    fn live(&self, seq: u64, key: &str) -> bool {
        self.map.get(key).is_some_and(|e| e.2 == seq)
    }

    fn pop_front(&mut self) {
        while let Some((seq, key)) = self.order.pop_front() {
            if self.live(seq, &key) {
                self.map.remove(&key);
                return;
            }
        }
    }

    fn prune(&mut self, cutoff: f64) {
        while let Some((seq, key)) = self.order.front() {
            match self.map.get(key) {
                Some(e) if e.2 == *seq => {
                    if e.0 >= cutoff {
                        break;
                    }
                    let key = key.clone();
                    self.map.remove(&key);
                }
                _ => {}
            }
            self.order.pop_front();
        }
    }

    fn compact(&mut self) {
        let map = &self.map;
        self.order
            .retain(|(seq, key)| map.get(key).is_some_and(|e| e.2 == *seq));
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        self.map.values().map(|e| &e.1)
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.map.keys()
    }
}

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub threshold: f64,
    pub window: f64,
    pub entropy_limit: f64,
    pub min_shared_ext: usize,
    pub cooldown: f64,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        DetectorConfig {
            threshold: 100.0,
            window: 10.0,
            entropy_limit: 7.5,
            min_shared_ext: 5,
            cooldown: 30.0,
        }
    }
}

#[derive(Debug, Default)]
pub struct Detector {
    pub cfg: DetectorConfig,
    mods: Window<()>,
    susp: Window<()>,
    renames: Window<String>,
    notes: Window<f64>,
    muted_until: f64,
    last_path: String,
}

fn name_parts(path: &str) -> (String, String, String) {
    let name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = suffix(&name);
    let stem = name[..name.len() - ext.len()].to_string();
    (name, stem, ext)
}

fn read_sample(path: &str) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(SAMPLE_SIZE);
    f.by_ref()
        .take(SAMPLE_SIZE as u64)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

impl Detector {
    pub fn new(cfg: DetectorConfig) -> Self {
        Detector {
            cfg,
            ..Default::default()
        }
    }

    /// `path` was modified.
    pub fn note_modified(&mut self, path: &str, now: f64) {
        self.mods.put(path, now, ());
        self.last_path = path.to_string();
    }

    /// A rename. Only a change to a new, unknown extension counts as a rename signal.
    pub fn note_rename(&mut self, src: &str, dst: &str, now: f64) {
        self.last_path = dst.to_string();
        self.mods.put(dst, now, ());
        let (_, _, old) = name_parts(src);
        let (_, _, new) = name_parts(dst);
        if !new.is_empty() && new != old && !is_known_extension(&new) {
            self.renames.put(dst, now, new);
        }
    }

    /// A created file. Its name is checked for ransom-note patterns.
    pub fn note_created(&mut self, path: &str, now: f64) {
        self.mods.put(path, now, ());
        self.last_path = path.to_string();
        let (_, stem, ext) = name_parts(path);
        if NOTE_EXTS.contains(&ext.as_str()) && STRONG_NAME.is_match(&stem) {
            self.notes.put(path, now, NOTE_STRONG_POINTS);
        }
    }

    /// Read a sample of `path` and record it if the content looks encrypted.
    /// Returns true if the file counted as suspicious.
    pub fn inspect_content(&mut self, path: &str, now: f64) -> bool {
        match read_sample(path) {
            Some(s) => self.inspect_sample(path, &s, now),
            None => false,
        }
    }

    /// Like `inspect_content`, with the first bytes already read.
    pub fn inspect_sample(&mut self, path: &str, sample: &[u8], now: f64) -> bool {
        let (_, stem, ext) = name_parts(path);
        if NOTE_EXTS.contains(&ext.as_str())
            && (STRONG_NAME.is_match(&stem) || WEAK_NAME.is_match(&stem))
        {
            let low = sample[..sample.len().min(8192)].to_ascii_lowercase();
            let words = NOTE_WORDS
                .iter()
                .filter(|w| contains(&low, w.as_bytes()))
                .count();
            if words >= 2 {
                self.notes.put(path, now, NOTE_CONTENT_POINTS);
                self.last_path = path.to_string();
            }
            return false;
        }
        if sample.len() < MIN_SAMPLE || shannon_entropy(sample) <= self.cfg.entropy_limit {
            return false;
        }
        match magic_matches(&ext, sample) {
            Some(true) => return false, // valid compressed/binary format with the correct header
            None if !is_text_ext(&ext) && !self.renames.contains(path) => return false, // unknown format
            _ => {}
        }
        self.susp.put(path, now, ());
        self.last_path = path.to_string();
        true
    }

    /// The current window score (after pruning old events).
    pub fn score(&mut self, now: f64) -> f64 {
        self.prune(now);
        self.parts().0
    }

    fn prune(&mut self, now: f64) {
        let cutoff = now - self.cfg.window;
        self.mods.prune(cutoff);
        self.susp.prune(cutoff);
        self.renames.prune(cutoff);
        self.notes.prune(cutoff);
    }

    fn parts(&self) -> (f64, BTreeMap<String, usize>) {
        let mod_pts = (self.mods.len() as f64 * MODIFY_POINTS).min(MODIFY_CAP);
        let susp_pts = self.susp.len() as f64 * SUSPICIOUS_POINTS;
        let mut ext_counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in self.renames.values() {
            *ext_counts.entry(e.clone()).or_default() += 1;
        }
        let shared: BTreeMap<String, usize> = ext_counts
            .into_iter()
            .filter(|(_, n)| *n >= self.cfg.min_shared_ext)
            .collect();
        let ren_pts = shared.values().sum::<usize>() as f64 * RENAME_POINTS;
        let note_pts = self.notes.values().sum::<f64>().min(NOTE_CAP);
        (mod_pts + susp_pts + ren_pts + note_pts, shared)
    }

    /// A Trigger if the window score reached the threshold.
    pub fn evaluate(&mut self, now: f64) -> Option<Trigger> {
        if now < self.muted_until {
            return None;
        }
        self.prune(now);
        let (score, shared) = self.parts();
        if score < self.cfg.threshold {
            return None;
        }
        let mut parts = vec![format!("{} files created or changed", self.mods.len())];
        if self.susp.len() > 0 {
            parts.push(format!(
                "{} files with high-entropy content that does not match their extension",
                self.susp.len()
            ));
        }
        for (e, n) in &shared {
            parts.push(format!("{n} files renamed to the unknown extension '{e}'"));
        }
        if self.notes.len() > 0 {
            let mut names: Vec<String> = self
                .notes
                .keys()
                .map(|k| {
                    Path::new(k)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                })
                .collect();
            names.sort();
            names.dedup();
            names.truncate(3);
            parts.push(format!("ransom-note-like file(s): {}", names.join(", ")));
        }
        let detail = format!(
            "Possible mass encryption: score {:.0} (threshold {:.0}) in {:.0} s. {}.",
            score,
            self.cfg.threshold,
            self.cfg.window,
            parts.join("; ")
        );
        let trig = Trigger {
            score,
            detail,
            path: self.last_path.clone(),
        };
        self.mods.clear();
        self.susp.clear();
        self.renames.clear();
        self.notes.clear();
        self.muted_until = now + self.cfg.cooldown;
        Some(trig)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(n: usize, seed: u64) -> Vec<u8> {
        // xorshift: high-entropy bytes without a dependency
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

    #[test]
    fn plain_edits_never_trigger() {
        let mut d = Detector::default();
        for i in 0..1000 {
            d.note_modified(&format!("/w/f{i}.txt"), 1.0);
        }
        assert_eq!(d.score(1.0), 30.0);
        assert!(d.evaluate(1.0).is_none());
    }

    #[test]
    fn encrypted_content_and_renames_trigger() {
        let mut d = Detector::default();
        let blob = random(4096, 42);
        for i in 0..8 {
            let src = format!("/w/doc{i}.docx");
            let dst = format!("{src}.locked");
            d.note_rename(&src, &dst, 2.0);
            assert!(
                d.inspect_sample(&dst, &blob, 2.0),
                "renamed + high entropy counts"
            );
        }
        // 8 mods (4) + 8 suspicious (80) + 8 renames (40) = 124
        assert_eq!(d.score(2.0), 124.0);
        let t = d.evaluate(2.0).expect("trigger");
        assert!(
            t.detail
                .contains("8 files renamed to the unknown extension '.locked'"),
            "{}",
            t.detail
        );
        assert!(t
            .detail
            .starts_with("Possible mass encryption: score 124 (threshold 100) in 10 s."));
        assert_eq!(t.path, "/w/doc7.docx.locked");
        assert!(d.evaluate(3.0).is_none(), "cooldown and cleared window");
    }

    #[test]
    fn valid_zip_and_unknown_formats_do_not_count() {
        let mut d = Detector::default();
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend(random(4096, 7));
        assert!(!d.inspect_sample("/w/a.zip", &zip, 1.0));
        assert!(
            !d.inspect_sample("/w/movie.mkv", &random(4096, 9), 1.0),
            "unknown format: normal"
        );
        assert!(
            d.inspect_sample("/w/notes.txt", &random(4096, 11), 1.0),
            "text file with random bytes"
        );
        assert!(
            d.inspect_sample("/w/report.pdf", &random(4096, 13), 1.0),
            "wrong magic"
        );
        assert!(
            !d.inspect_sample("/w/small.txt", &random(100, 15), 1.0),
            "too small"
        );
    }

    #[test]
    fn ransom_notes() {
        let mut d = Detector::default();
        d.note_created("/w/HOW_TO_DECRYPT.txt", 1.0);
        d.note_created("/w/readme.txt", 1.0); // weak name: no points without words
        assert_eq!(d.score(1.0), 1.0 + 15.0);
        d.inspect_sample(
            "/w/README.txt",
            b"Your files are encrypted. Pay bitcoin to our wallet.",
            1.0,
        );
        assert_eq!(d.score(1.0), 1.0 + 15.0 + 40.0);
        d.inspect_sample(
            "/w/readme2.txt",
            b"Build instructions for the project.",
            1.0,
        );
        assert_eq!(d.score(1.0), 56.0);
    }

    #[test]
    fn window_expires() {
        let mut d = Detector::default();
        for i in 0..10 {
            d.inspect_sample(&format!("/w/{i}.txt"), &random(2048, i + 1), 0.0);
        }
        assert_eq!(d.score(0.0), 100.0);
        assert_eq!(
            d.score(10.5),
            0.0,
            "events older than the window are dropped"
        );
    }

    #[test]
    fn known_extension_renames_do_not_count() {
        let mut d = Detector::default();
        for i in 0..20 {
            d.note_rename(&format!("/w/f{i}.txt"), &format!("/w/f{i}.txt.bak"), 1.0);
        }
        assert_eq!(d.score(1.0), 10.0);
    }
}
