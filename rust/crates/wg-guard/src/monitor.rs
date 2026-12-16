//! The guard: file events -> malware scan, mass-encryption score, canaries, response.
//! Same flow as `waregone/realtime/monitor.py`.
//!
//! A process is acted on only for `mass_encryption` and `canary_touched` events, only
//! when it is attributed through an open file (not the weak "top writer" guess), at most
//! 3 processes, and never a protected process (see `safety.rs`).

use crate::attribution::{attribute, Confidence, Suspect};
use crate::canary::CanaryManager;
use crate::detector::{Detector, DetectorConfig};
use crate::safety::{respond, Action, Mode};
use crate::sensor::{self, SensorHandle, SensorTable};
use notify::event::{ModifyKind, RenameMode};
use notify::{EventKind as NK, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wg_core::{home, Scanner, Verdict};

pub const MAX_RESPONSE_TARGETS: usize = 3;
const MAX_DEBOUNCE: Duration = Duration::from_secs(5);
/// How long an alert waits for the kernel event of its file.
const SENSOR_WAIT: Duration = Duration::from_millis(50);

/// One thing the guard reports. JSON keys are the same as the Python `Event`.
#[derive(Debug, Clone, Serialize)]
pub struct GuardEvent {
    /// "malware" | "mass_encryption" | "canary_touched" | "error" | "info"
    pub kind: &'static str,
    pub path: String,
    pub detail: String,
    pub time: f64,
    pub pid: Option<u32>,
    pub process: Option<String>,
    /// "alerted" | "quarantined" | "process_suspended" | "process_killed"
    pub action: &'static str,
}

impl GuardEvent {
    fn new(kind: &'static str, path: &str, detail: impl Into<String>) -> Self {
        GuardEvent {
            kind,
            path: path.to_string(),
            detail: detail.into(),
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
            pid: None,
            process: None,
            action: Action::Alerted.as_str(),
        }
    }
}

pub type OnEvent = Arc<dyn Fn(GuardEvent) + Send + Sync>;

#[derive(Clone)]
pub struct GuardConfig {
    pub paths: Vec<PathBuf>,
    pub canaries: bool,
    pub response: Mode,
    pub detector: DetectorConfig,
    /// A file must be quiet this long before it is inspected (at most 5 s after the first event).
    pub debounce: Duration,
    /// Larger files are not scanned for malware (the entropy check still runs).
    pub max_scan_size: u64,
    /// Where the canary manifest goes (default `$WAREGONE_HOME/canaries.json`).
    pub manifest: Option<PathBuf>,
    /// Use polling instead of the native watcher (for tests and network folders).
    pub poll: Option<Duration>,
    /// Move malicious files to this quarantine vault (None: alert only).
    pub quarantine: Option<PathBuf>,
    /// Try the eBPF kernel sensor (real pid and name of the process that changes files).
    /// If it cannot start (feature not built, no root, old kernel), the guard says why
    /// and keeps using the user-space monitor.
    pub ebpf: bool,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            paths: Vec::new(),
            canaries: true,
            response: Mode::Alert,
            detector: DetectorConfig::default(),
            debounce: Duration::from_millis(500),
            max_scan_size: 50 << 20,
            manifest: None,
            poll: None,
            quarantine: None,
            ebpf: false,
        }
    }
}

enum Raw {
    Created(String),
    Modified(String),
    Deleted(String),
    Moved(String, String),
}

/// A running guard. `stop()` (or drop) stops the threads and removes the canaries.
pub struct Guard {
    watcher: Option<Box<dyn Watcher + Send>>,
    worker: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    pub roots: Vec<String>,
    pub canary_paths: Vec<PathBuf>,
}

impl Guard {
    /// Start watching. Returns an error if no path is an existing folder or the
    /// watcher cannot start.
    pub fn start(
        cfg: GuardConfig,
        scanner: Option<Arc<Scanner>>,
        on_event: OnEvent,
    ) -> std::io::Result<Guard> {
        let mut roots = Vec::new();
        for p in &cfg.paths {
            if p.is_dir() {
                roots.push(std::path::absolute(p).unwrap_or_else(|_| p.clone()));
            } else {
                on_event(GuardEvent::new(
                    "error",
                    &p.to_string_lossy(),
                    "watch path is not a folder: skipped",
                ));
            }
        }
        if roots.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "none of the watch paths is an existing folder",
            ));
        }
        let mut canaries = CanaryManager::new(
            cfg.manifest
                .clone()
                .unwrap_or_else(|| home::waregone_home().join("canaries.json")),
        );
        let mut canary_paths = Vec::new();
        if cfg.canaries {
            for stale in canaries.cleanup_stale() {
                on_event(GuardEvent::new(
                    "info",
                    &stale,
                    "removed stale canary from an earlier run",
                ));
            }
            canary_paths = canaries.create(&roots);
        }

        let sensor = if cfg.ebpf {
            let root_text = roots[0].to_string_lossy();
            match sensor::start_ebpf() {
                Ok(h) => {
                    on_event(GuardEvent::new(
                        "info",
                        &root_text,
                        format!("eBPF sensor active ({})", h.summary),
                    ));
                    Some(h)
                }
                Err(why) => {
                    on_event(GuardEvent::new(
                        "info",
                        &root_text,
                        format!("eBPF sensor not used: {why}. Using the user-space file monitor."),
                    ));
                    None
                }
            }
        } else {
            None
        };

        let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
        let watcher = start_watcher(&roots, tx, cfg.poll, &on_event)?;
        let stop = Arc::new(AtomicBool::new(false));
        let root_strings: Vec<String> = roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect();
        let worker = Worker {
            cfg: cfg.clone(),
            roots: root_strings.clone(),
            ignore: {
                let mut v = vec![
                    crate::canary::key(&home::waregone_home()),
                    crate::canary::key(&home::default_vault()),
                ];
                if let Some(q) = &cfg.quarantine {
                    v.push(crate::canary::key(q));
                }
                v
            },
            scanner,
            on_event,
            detector: Detector::new(cfg.detector.clone()),
            canaries,
            pending: HashMap::new(),
            first_seen: HashMap::new(),
            scanned: HashMap::new(),
            canary_seen: HashMap::new(),
            last_from: None,
            canon_roots: roots
                .iter()
                .map(|r| {
                    std::fs::canonicalize(r)
                        .unwrap_or_else(|_| r.clone())
                        .to_string_lossy()
                        .into_owned()
                })
                .collect(),
            sensor,
            table: SensorTable::new(10.0),
            dropped_reported: 0,
            last_drop_check: Instant::now(),
            t0: Instant::now(),
        };
        let stop2 = stop.clone();
        let handle = std::thread::Builder::new()
            .name("wg-guard".into())
            .spawn(move || worker.run(rx, stop2))?;
        Ok(Guard {
            watcher: Some(watcher),
            worker: Some(handle),
            stop,
            roots: root_strings,
            canary_paths,
        })
    }

    pub fn running(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }

    /// Stop all threads and remove the canaries. Safe to call more than once.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.watcher = None; // closes the event channel
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_watcher(
    roots: &[PathBuf],
    tx: mpsc::Sender<notify::Result<notify::Event>>,
    poll: Option<Duration>,
    on_event: &OnEvent,
) -> std::io::Result<Box<dyn Watcher + Send>> {
    let to_io = |e: notify::Error| std::io::Error::other(e.to_string());
    let polling = |interval: Duration,
                   tx: mpsc::Sender<_>|
     -> std::io::Result<Box<dyn Watcher + Send>> {
        let mut w =
            notify::PollWatcher::new(tx, notify::Config::default().with_poll_interval(interval))
                .map_err(to_io)?;
        for r in roots {
            w.watch(r, RecursiveMode::Recursive).map_err(to_io)?;
        }
        Ok(Box::new(w))
    };
    if let Some(iv) = poll {
        return polling(iv, tx);
    }
    let native = (|| -> notify::Result<Box<dyn Watcher + Send>> {
        let mut w = notify::recommended_watcher(tx.clone())?;
        for r in roots {
            w.watch(r, RecursiveMode::Recursive)?;
        }
        Ok(Box::new(w))
    })();
    match native {
        Ok(w) => Ok(w),
        Err(e) => {
            // For example the inotify watch limit.
            on_event(GuardEvent::new(
                "info",
                &roots[0].to_string_lossy(),
                format!("native file watching failed ({e}); using slower polling"),
            ));
            polling(Duration::from_secs(2), tx)
        }
    }
}

fn under(path: &str, root: &str) -> bool {
    let sep = std::path::MAIN_SEPARATOR;
    path == root || path.starts_with(&format!("{}{sep}", root.trim_end_matches(sep)))
}

struct Worker {
    cfg: GuardConfig,
    roots: Vec<String>,
    ignore: Vec<String>,
    scanner: Option<Arc<Scanner>>,
    on_event: OnEvent,
    detector: Detector,
    canaries: CanaryManager,
    pending: HashMap<String, Instant>,
    first_seen: HashMap<String, Instant>,
    scanned: HashMap<String, (SystemTime, u64)>,
    canary_seen: HashMap<String, Instant>,
    last_from: Option<(String, Instant)>,
    t0: Instant,
    /// The watched folders without symbolic links (the kernel reports real paths).
    canon_roots: Vec<String>,
    sensor: Option<SensorHandle>,
    table: SensorTable,
    dropped_reported: u64,
    last_drop_check: Instant,
}

/// Only the process that touched the file last (the table gives the newest first). An
/// earlier one, for example the editor that saved the file, must not be stopped.
/// Empty if the kernel saw no process on exactly this file.
fn best_kernel_suspect(suspects: Vec<Suspect>) -> Vec<Suspect> {
    suspects
        .into_iter()
        .take(1)
        .filter(|s| s.confidence == Confidence::KernelEvent)
        .collect()
}

impl Worker {
    /// Monotonic seconds for the detector.
    fn now(&self) -> f64 {
        1000.0 + self.t0.elapsed().as_secs_f64()
    }

    fn emit(&self, ev: GuardEvent) {
        let cb = self.on_event.clone();
        // A panic in the callback must not stop the guard.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(ev)));
    }

    fn run(mut self, rx: Receiver<notify::Result<notify::Event>>, stop: Arc<AtomicBool>) {
        while !stop.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(first) => {
                    self.on_notify(first);
                    for _ in 0..200 {
                        match rx.try_recv() {
                            Ok(ev) => self.on_notify(ev),
                            Err(_) => break,
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.drain_sensor();
            self.flush_pending();
            self.evaluate();
        }
        self.canaries.remove_all();
    }

    /// Take the events of the eBPF sensor: remember which process did what, and give the
    /// events to the detector (it counts a path only once, so an event that the file
    /// watcher also sees is not counted twice).
    fn drain_sensor(&mut self) {
        let Some(h) = &self.sensor else { return };
        let mut batch = Vec::new();
        while batch.len() < 5000 {
            match h.rx.try_recv() {
                Ok(ev) => batch.push(ev),
                Err(_) => break,
            }
        }
        let lost = h.dropped.load(Ordering::Relaxed);
        if lost > self.dropped_reported && self.last_drop_check.elapsed() >= Duration::from_secs(5)
        {
            let msg = format!(
                "eBPF sensor lost {} events (system too busy); attribution can be incomplete",
                lost - self.dropped_reported
            );
            self.dropped_reported = lost;
            self.last_drop_check = Instant::now();
            self.emit(GuardEvent::new("info", "", msg));
        }
        for ev in batch {
            self.on_sensor_event(ev);
        }
    }

    fn on_sensor_event(&mut self, mut ev: sensor::SensorEvent) {
        if ev.is_relative() {
            let Some(base) = sensor::base_dir(ev.pid, ev.dirfd) else {
                return; // the process is gone: the path is unknown
            };
            if !ev.resolve(Some(&base)) {
                return;
            }
        }
        // Report paths with the names that the user gave (not the resolved links).
        ev.path = sensor::rebase(&ev.path, &self.canon_roots, &self.roots).unwrap_or(ev.path);
        ev.path2 = ev
            .path2
            .map(|p| sensor::rebase(&p, &self.canon_roots, &self.roots).unwrap_or(p));
        let watched = ev.paths().any(|p| self.roots.iter().any(|r| under(p, r)));
        if !watched {
            return;
        }
        let now = self.now();
        self.table.record(&ev, now);
        let skip = ev.paths().any(|p| {
            self.ignored(p) || (self.cfg.canaries && self.canaries.is_canary(Path::new(p)))
        });
        if !skip {
            sensor::feed_detector(&mut self.detector, &ev, now, |p| Path::new(p).exists());
        }
    }

    fn on_notify(&mut self, ev: notify::Result<notify::Event>) {
        let ev = match ev {
            Ok(e) => e,
            Err(e) => {
                self.emit(GuardEvent::new(
                    "error",
                    "",
                    format!("file watcher error: {e}"),
                ));
                return;
            }
        };
        let p = |i: usize| ev.paths.get(i).map(|p| p.to_string_lossy().into_owned());
        let Some(first) = p(0) else { return };
        let raw = match ev.kind {
            NK::Create(notify::event::CreateKind::Folder) => return,
            NK::Create(_) => Raw::Created(first),
            NK::Modify(ModifyKind::Metadata(_)) | NK::Access(_) => return,
            NK::Modify(ModifyKind::Name(RenameMode::Both)) => match p(1) {
                Some(second) => Raw::Moved(first, second),
                None => Raw::Created(first),
            },
            NK::Modify(ModifyKind::Name(RenameMode::From)) => {
                self.last_from = Some((first.clone(), Instant::now()));
                Raw::Deleted(first)
            }
            NK::Modify(ModifyKind::Name(RenameMode::To)) => match self.last_from.take() {
                // Windows and some backends report a rename as From + To.
                Some((from, t)) if t.elapsed() < Duration::from_secs(1) => Raw::Moved(from, first),
                _ => Raw::Created(first),
            },
            NK::Modify(ModifyKind::Name(_)) => {
                if Path::new(&first).exists() {
                    Raw::Created(first)
                } else {
                    Raw::Deleted(first)
                }
            }
            NK::Modify(_) | NK::Any | NK::Other => Raw::Modified(first),
            NK::Remove(_) => Raw::Deleted(first),
        };
        if let Raw::Created(ref f) | Raw::Modified(ref f) = raw {
            if Path::new(f).is_dir() {
                return;
            }
        }
        self.handle(raw);
    }

    fn ignored(&self, path: &str) -> bool {
        let k = crate::canary::key(Path::new(path));
        self.ignore.iter().any(|r| under(&k, r))
    }

    fn handle(&mut self, raw: Raw) {
        let now = self.now();
        let (src, dest) = match &raw {
            Raw::Created(s) | Raw::Modified(s) | Raw::Deleted(s) => (s.clone(), None),
            Raw::Moved(s, d) => (s.clone(), Some(d.clone())),
        };
        if self.cfg.canaries {
            for p in [Some(&src), dest.as_ref()].into_iter().flatten() {
                if self.canaries.is_canary(Path::new(p)) {
                    self.canary_event(&raw);
                    return;
                }
            }
        }
        if self.ignored(&src) || dest.as_deref().is_some_and(|d| self.ignored(d)) {
            return;
        }
        match raw {
            Raw::Created(p) => {
                self.detector.note_created(&p, now);
                self.schedule(p);
            }
            Raw::Modified(p) => {
                self.detector.note_modified(&p, now);
                self.schedule(p);
            }
            Raw::Moved(s, d) => {
                self.pending.remove(&s);
                self.first_seen.remove(&s);
                self.detector.note_rename(&s, &d, now);
                self.schedule(d);
            }
            Raw::Deleted(p) => {
                self.pending.remove(&p);
                self.first_seen.remove(&p);
            }
        }
    }

    /// Inspect after `debounce` of quiet, but at most 5 s after the first event.
    fn schedule(&mut self, path: String) {
        let now = Instant::now();
        let first = *self.first_seen.entry(path.clone()).or_insert(now);
        self.pending
            .insert(path, (now + self.cfg.debounce).min(first + MAX_DEBOUNCE));
    }

    fn canary_event(&mut self, raw: &Raw) {
        let (src, what) = match raw {
            Raw::Created(_) => return,
            Raw::Modified(s) => {
                if self.canaries.is_intact(Path::new(s)) {
                    return; // our own write or an attribute change: content is unchanged
                }
                (s.clone(), "was modified".to_string())
            }
            Raw::Deleted(s) => (s.clone(), "was deleted".to_string()),
            Raw::Moved(s, d) => (s.clone(), format!("was renamed to {d}")),
        };
        // A rename seen as From + To: report the decoy path, not the new name.
        let src = if self.canaries.is_canary(Path::new(&src)) {
            src
        } else if let Raw::Moved(_, d) = raw {
            d.clone()
        } else {
            src
        };
        if self
            .canary_seen
            .get(&src)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            return;
        }
        self.canary_seen.insert(src.clone(), Instant::now());
        self.alert(
            "canary_touched",
            &src,
            format!(
                "Canary (decoy) file {what}. No normal program changes this file: treat it as ransomware activity."
            ),
        );
    }

    fn flush_pending(&mut self) {
        let now = Instant::now();
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(p, _)| p.clone())
            .collect();
        for (i, path) in due.into_iter().enumerate() {
            self.pending.remove(&path);
            self.first_seen.remove(&path);
            self.process_file(&path);
            if i % 10 == 9 {
                self.evaluate();
            }
        }
    }

    fn process_file(&mut self, path: &str) {
        let Ok(md) = std::fs::metadata(path) else {
            return;
        };
        if !md.is_file() {
            return;
        }
        let now = self.now();
        self.detector.inspect_content(path, now);
        let Some(scanner) = self.scanner.clone() else {
            return;
        };
        let sig = (md.modified().unwrap_or(UNIX_EPOCH), md.len());
        if self.scanned.get(path) == Some(&sig) || md.len() > self.cfg.max_scan_size {
            return;
        }
        if self.scanned.len() > 20_000 {
            self.scanned.clear();
        }
        self.scanned.insert(path.to_string(), sig);
        let f = scanner.scan_file(Path::new(path));
        if f.verdict != Verdict::Malicious {
            return;
        }
        let mut detail = format!(
            "Malicious file (score {}): {}",
            f.score,
            f.reasons.join("; ")
        );
        let mut action = Action::Alerted;
        if let Some(vault) = &self.cfg.quarantine {
            match wg_core::quarantine::Quarantine::open(vault)
                .and_then(|q| q.add(Path::new(path), &f.reasons, &f.sha256))
            {
                Ok(id) => {
                    action = Action::Quarantined;
                    detail.push_str(&format!(" -> quarantined as {id}"));
                }
                Err(e) => detail.push_str(&format!(" (could not quarantine: {e})")),
            }
        }
        let mut ev = GuardEvent::new("malware", path, detail);
        ev.action = action.as_str();
        self.emit(ev);
    }

    fn evaluate(&mut self) {
        let now = self.now();
        if let Some(t) = self.detector.evaluate(now) {
            self.alert("mass_encryption", &t.path, t.detail);
        }
    }

    /// The processes to blame for a change of `path`, best evidence first: the kernel
    /// sensor, then open files, then the weak guesses.
    fn find_suspects(&mut self, path: &str) -> Vec<Suspect> {
        if self.sensor.is_some() {
            // The file watcher can be faster than the sensor thread: take the waiting
            // kernel events first, and give the sensor a short time to deliver this one.
            let end = Instant::now() + SENSOR_WAIT;
            loop {
                self.drain_sensor();
                let now = self.now();
                let kernel = best_kernel_suspect(self.table.suspects(path, now));
                if !kernel.is_empty() {
                    return kernel;
                }
                if Instant::now() >= end {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let found = attribute(Path::new(path), &self.roots);
        if found.iter().any(|s| !s.confidence.is_weak()) {
            return found;
        }
        let now = self.now();
        let busiest = self.table.suspects(path, now);
        if busiest.is_empty() {
            found
        } else {
            busiest
        }
    }

    /// Attribute the event to a process, apply the response, emit the event.
    fn alert(&mut self, kind: &'static str, path: &str, mut detail: String) {
        let suspects = self.find_suspects(path);
        let mut ev = GuardEvent::new(kind, path, "");
        if let Some(s) = suspects.first() {
            ev.pid = Some(s.pid);
            ev.process = Some(s.name.clone());
            let low = if s.confidence.is_weak() {
                ", low confidence"
            } else {
                ""
            };
            detail += &format!(
                " Likely process: {} (PID {}, {}{low}).",
                s.name,
                s.pid,
                s.confidence.as_str()
            );
        } else {
            detail += " No process could be attributed.";
        }
        let mut action = Action::Alerted;
        if self.cfg.response != Mode::Alert {
            let strong: Vec<&Suspect> = suspects
                .iter()
                .filter(|s| !s.confidence.is_weak())
                .collect();
            if strong.len() > MAX_RESPONSE_TARGETS {
                detail += &format!(
                    " {} processes match: no action taken (too ambiguous).",
                    strong.len()
                );
            } else {
                for s in strong {
                    let (act, note) = respond(s.pid, self.cfg.response, Some(&s.name));
                    if !note.is_empty() {
                        detail += &format!(" {note}.");
                    }
                    if act != Action::Alerted {
                        if action == Action::Alerted {
                            action = act;
                        }
                        if Some(s.pid) != ev.pid {
                            detail += &format!(
                                " Also {}: {} (PID {}).",
                                act.as_str().replace('_', " "),
                                s.name,
                                s.pid
                            );
                        } else {
                            ev.process = Some(s.name.clone());
                        }
                    }
                }
            }
        }
        ev.detail = detail;
        ev.action = action.as_str();
        self.emit(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_last_kernel_writer_is_blamed() {
        let s = |pid, confidence| Suspect {
            pid,
            name: format!("p{pid}"),
            confidence,
        };
        let got = best_kernel_suspect(vec![
            s(7, Confidence::KernelEvent),
            s(3, Confidence::KernelEvent),
        ]);
        assert_eq!(got.iter().map(|s| s.pid).collect::<Vec<_>>(), [7]);
        // A weak guess must not hide stronger evidence from /proc.
        assert!(best_kernel_suspect(vec![s(7, Confidence::KernelBusiest)]).is_empty());
        assert!(best_kernel_suspect(Vec::new()).is_empty());
    }
}
