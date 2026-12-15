//! Kernel file events with the real process id (optional eBPF sensor).
//!
//! The eBPF program in `rust/ebpf/wg-sensor-ebpf` reports each open-for-write, rename and
//! delete with the pid and process name that the kernel knows. This module holds the
//! parts that need no kernel and no root:
//!
//! * [`SensorEvent`]: decoding of the ring buffer bytes and path handling;
//! * [`SensorTable`]: which process touched which file in the last seconds;
//! * [`feed_detector`]: mapping an event into the mass-encryption [`Detector`].
//!
//! The loader that needs root is in `sensor_ebpf.rs` (cargo feature `ebpf`, Linux only).
//! When the loader is not built or cannot start, [`start_ebpf`] returns the reason and the
//! guard keeps its user-space monitor.

use crate::attribution::{Confidence, Suspect};
use crate::detector::Detector;
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use wg_sensor_common::{
    FileEvent, AT_FDCWD, KIND_OPEN_WRITE, KIND_RENAME, KIND_UNLINK, O_CREAT, O_TRUNC,
};

/// What the process did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOp {
    /// `flags` are the `open` flags.
    OpenWrite {
        flags: u32,
    },
    /// `path` is the old name and `path2` the new name.
    Rename,
    Unlink,
}

/// One file action with the process that did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorEvent {
    pub op: FileOp,
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    /// The path as the process gave it. Relative until [`SensorEvent::resolve`] runs.
    pub path: String,
    pub path2: Option<String>,
    /// Directory fd for a relative path (`-100` is the current folder).
    pub dirfd: i32,
}

impl SensorEvent {
    /// Decode ring buffer bytes. `None` for a short or unknown record or an empty path.
    pub fn from_raw(bytes: &[u8]) -> Option<SensorEvent> {
        let e = FileEvent::decode(bytes)?;
        Some(Self::from_event(&e))
    }

    pub fn from_event(e: &FileEvent) -> SensorEvent {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let op = match e.kind {
            KIND_OPEN_WRITE => FileOp::OpenWrite { flags: e.flags },
            KIND_RENAME => FileOp::Rename,
            KIND_UNLINK => FileOp::Unlink,
            _ => FileOp::Unlink, // not reachable: `decode` rejects other kinds
        };
        SensorEvent {
            op,
            pid: e.pid,
            uid: e.uid,
            comm: text(e.comm_bytes()),
            path: text(e.path_bytes()),
            path2: (e.path2_len > 0).then(|| text(e.path2_bytes())),
            dirfd: e.dirfd as i32,
        }
    }

    /// Make the paths absolute and clean. `base` is the folder that a relative path
    /// belongs to (the current folder of the process, or the folder of `dirfd`).
    /// Returns false if a path is relative and `base` is not known.
    pub fn resolve(&mut self, base: Option<&str>) -> bool {
        let Some(p) = join_normalize(base, &self.path) else {
            return false;
        };
        self.path = p;
        if let Some(p2) = &self.path2 {
            match join_normalize(base, p2) {
                Some(p) => self.path2 = Some(p),
                None => return false,
            }
        }
        true
    }

    pub fn is_relative(&self) -> bool {
        !self.path.starts_with('/') || self.path2.as_deref().is_some_and(|p| !p.starts_with('/'))
    }

    pub fn dirfd_is_cwd(&self) -> bool {
        self.dirfd == AT_FDCWD
    }

    /// All paths of the event.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.path.as_str()).chain(self.path2.as_deref())
    }
}

/// Join `path` to `base` and remove `.`, `..` and double slashes (text only, no disk access).
/// Returns `None` if `path` is relative and there is no `base`.
pub fn join_normalize(base: Option<&str>, path: &str) -> Option<String> {
    let full = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{}/{}", base?.trim_end_matches('/'), path)
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in full.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

fn under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    path == root || path.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}

/// If `path` is under one of `from`, give the same path under the matching entry of `to`.
/// Used to map real (symlink-free) folder names to the names the user gave.
pub fn rebase(path: &str, from: &[String], to: &[String]) -> Option<String> {
    from.iter().zip(to).find_map(|(f, t)| {
        if under(path, f) {
            Some(format!(
                "{}{}",
                t.trim_end_matches('/'),
                &path[f.trim_end_matches('/').len()..]
            ))
        } else {
            None
        }
    })
}

/// Make the detector see an event. Returns true if the event counted.
///
/// * open for write: a new file (`O_CREAT` and the file does not exist) counts as created,
///   else as modified;
/// * rename: counts as a rename (an unknown new extension adds points);
/// * delete: does not count.
///
/// The detector keys its windows by path, so an event that the file watcher also reports
/// is not counted twice.
pub fn feed_detector(
    det: &mut Detector,
    ev: &SensorEvent,
    now: f64,
    exists: impl Fn(&str) -> bool,
) -> bool {
    match ev.op {
        FileOp::OpenWrite { flags } => {
            if flags & O_CREAT != 0 && flags & O_TRUNC == 0 && !exists(&ev.path) {
                det.note_created(&ev.path, now);
            } else {
                det.note_modified(&ev.path, now);
            }
            true
        }
        FileOp::Rename => match &ev.path2 {
            Some(dst) => {
                det.note_rename(&ev.path, dst, now);
                true
            }
            None => false,
        },
        FileOp::Unlink => false,
    }
}

#[derive(Debug, Clone)]
struct Writer {
    pid: u32,
    name: String,
    t: f64,
}

#[derive(Debug, Default)]
struct PidStats {
    name: String,
    events: Vec<f64>,
}

/// Which process touched which file recently. Times are in seconds from the caller's clock.
#[derive(Debug)]
pub struct SensorTable {
    window: f64,
    by_path: HashMap<String, Vec<Writer>>,
    by_pid: HashMap<u32, PidStats>,
    since_prune: usize,
}

/// A process needs at least this many events in the window to be named without a path match.
const MIN_BUSY_EVENTS: usize = 5;
const MAX_WRITERS_PER_PATH: usize = 4;
const MAX_PATHS: usize = 50_000;

impl SensorTable {
    pub fn new(window: f64) -> Self {
        SensorTable {
            window,
            by_path: HashMap::new(),
            by_pid: HashMap::new(),
            since_prune: 0,
        }
    }

    /// Remember an event (call it only for paths that the guard watches).
    pub fn record(&mut self, ev: &SensorEvent, now: f64) {
        if matches!(ev.op, FileOp::Rename) {
            // The new name is the file that matters now; the old name is kept too.
            for p in ev.paths() {
                self.put(p, ev, now);
            }
        } else {
            self.put(&ev.path, ev, now);
        }
        let st = self.by_pid.entry(ev.pid).or_default();
        st.name.clone_from(&ev.comm);
        st.events.push(now);
        self.since_prune += 1;
        if self.since_prune >= 1024 {
            self.since_prune = 0;
            self.prune(now);
        }
    }

    fn put(&mut self, path: &str, ev: &SensorEvent, now: f64) {
        if self.by_path.len() >= MAX_PATHS && !self.by_path.contains_key(path) {
            self.prune(now);
            if self.by_path.len() >= MAX_PATHS {
                self.by_path.clear();
            }
        }
        let w = self.by_path.entry(path.to_string()).or_default();
        w.retain(|x| x.pid != ev.pid);
        w.push(Writer {
            pid: ev.pid,
            name: ev.comm.clone(),
            t: now,
        });
        if w.len() > MAX_WRITERS_PER_PATH {
            w.remove(0);
        }
    }

    fn prune(&mut self, now: f64) {
        let cutoff = now - 4.0 * self.window;
        self.by_path.retain(|_, w| {
            w.retain(|x| x.t >= cutoff);
            !w.is_empty()
        });
        self.by_pid.retain(|_, s| {
            s.events.retain(|t| *t >= cutoff);
            !s.events.is_empty()
        });
    }

    /// The processes that touched `path` in the window, newest first. If none did, the one
    /// process that made most of the recent events (at least 5 events and 60 percent),
    /// marked as weak (see `Confidence::KernelBusiest`).
    pub fn suspects(&self, path: &str, now: f64) -> Vec<Suspect> {
        let cutoff = now - self.window;
        let mut hits: Vec<&Writer> = self
            .by_path
            .get(path)
            .map(|w| w.iter().filter(|x| x.t >= cutoff).collect())
            .unwrap_or_default();
        hits.sort_by(|a, b| b.t.total_cmp(&a.t));
        if !hits.is_empty() {
            return hits
                .into_iter()
                .map(|w| Suspect {
                    pid: w.pid,
                    name: w.name.clone(),
                    confidence: Confidence::KernelEvent,
                })
                .collect();
        }
        let counts: Vec<(u32, &str, usize)> = self
            .by_pid
            .iter()
            .map(|(pid, s)| {
                (
                    *pid,
                    s.name.as_str(),
                    s.events.iter().filter(|t| **t >= cutoff).count(),
                )
            })
            .collect();
        let total: usize = counts.iter().map(|c| c.2).sum();
        match counts.iter().max_by_key(|c| (c.2, c.0)) {
            Some((pid, name, n)) if *n >= MIN_BUSY_EVENTS && *n * 10 >= total * 6 => {
                vec![Suspect {
                    pid: *pid,
                    name: (*name).to_string(),
                    confidence: Confidence::KernelBusiest,
                }]
            }
            _ => Vec::new(),
        }
    }
}

/// A running kernel sensor. Dropping it stops the reader and removes the eBPF programs.
pub struct SensorHandle {
    /// Events from the kernel, paths not resolved yet (the guard resolves them).
    pub rx: Receiver<SensorEvent>,
    /// Events that the kernel (ring buffer full) or the reader (channel full) lost.
    pub dropped: Arc<AtomicU64>,
    /// Human text about the hooks that are active.
    pub summary: String,
    _keep: Box<dyn std::any::Any + Send>,
}

impl SensorHandle {
    pub fn new(
        rx: Receiver<SensorEvent>,
        dropped: Arc<AtomicU64>,
        summary: String,
        keep: Box<dyn std::any::Any + Send>,
    ) -> Self {
        SensorHandle {
            rx,
            dropped,
            summary,
            _keep: keep,
        }
    }
}

/// Start the eBPF sensor. `Err` has the reason in plain words; the caller then keeps the
/// user-space monitor.
#[cfg(all(feature = "ebpf", target_os = "linux"))]
pub fn start_ebpf() -> Result<SensorHandle, String> {
    crate::sensor_ebpf::start()
}

/// Start the eBPF sensor. This build has no eBPF loader.
#[cfg(not(all(feature = "ebpf", target_os = "linux")))]
pub fn start_ebpf() -> Result<SensorHandle, String> {
    if cfg!(target_os = "linux") {
        Err(
            "this build has no eBPF support (build wg-guard with the cargo feature \"ebpf\")"
                .into(),
        )
    } else {
        Err("the eBPF sensor works on Linux only".into())
    }
}

/// Current folder of a process, or the folder behind a directory fd (best effort).
#[cfg(target_os = "linux")]
pub fn base_dir(pid: u32, dirfd: i32) -> Option<String> {
    let link = if dirfd == AT_FDCWD {
        format!("/proc/{pid}/cwd")
    } else if dirfd >= 0 {
        format!("/proc/{pid}/fd/{dirfd}")
    } else {
        return None;
    };
    std::fs::read_link(link)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "linux"))]
pub fn base_dir(_pid: u32, _dirfd: i32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::DetectorConfig;
    use wg_sensor_common::{EVENT_SIZE, O_WRONLY};

    fn raw(kind: u32, flags: u32, pid: u32, comm: &str, p: &str, p2: &str) -> Vec<u8> {
        let mut e = FileEvent::zeroed();
        e.kind = kind;
        e.flags = flags;
        e.pid = pid;
        e.uid = 1000;
        e.dirfd = AT_FDCWD as u32;
        e.comm[..comm.len()].copy_from_slice(comm.as_bytes());
        e.path[..p.len()].copy_from_slice(p.as_bytes());
        e.path_len = p.len() as u32;
        e.path2[..p2.len()].copy_from_slice(p2.as_bytes());
        e.path2_len = p2.len() as u32;
        let mut buf = vec![0u8; EVENT_SIZE];
        assert!(e.encode(&mut buf));
        buf
    }

    fn ev(op: FileOp, pid: u32, comm: &str, p: &str, p2: Option<&str>) -> SensorEvent {
        SensorEvent {
            op,
            pid,
            uid: 1000,
            comm: comm.into(),
            path: p.into(),
            path2: p2.map(String::from),
            dirfd: AT_FDCWD,
        }
    }

    #[test]
    fn decodes_open_write() {
        let b = raw(
            KIND_OPEN_WRITE,
            O_WRONLY | O_TRUNC,
            77,
            "enc",
            "/h/a.doc",
            "",
        );
        let e = SensorEvent::from_raw(&b).unwrap();
        assert_eq!(
            e.op,
            FileOp::OpenWrite {
                flags: O_WRONLY | O_TRUNC
            }
        );
        assert_eq!((e.pid, e.uid), (77, 1000));
        assert_eq!(e.comm, "enc");
        assert_eq!(e.path, "/h/a.doc");
        assert_eq!(e.path2, None);
        assert!(e.dirfd_is_cwd());
    }

    #[test]
    fn decodes_rename_with_both_names() {
        let b = raw(KIND_RENAME, 0, 5, "x", "/h/a.doc", "/h/a.doc.locked");
        let e = SensorEvent::from_raw(&b).unwrap();
        assert_eq!(e.op, FileOp::Rename);
        assert_eq!(e.path2.as_deref(), Some("/h/a.doc.locked"));
        assert_eq!(e.paths().count(), 2);
    }

    #[test]
    fn bad_input_is_rejected() {
        assert!(SensorEvent::from_raw(&[1, 2, 3]).is_none());
        assert!(SensorEvent::from_raw(&vec![0u8; EVENT_SIZE]).is_none());
    }

    #[test]
    fn invalid_utf8_does_not_panic() {
        let mut b = raw(KIND_UNLINK, 0, 1, "x", "/h/ab", "");
        b[48 + 2] = 0xff; // inside the path
        let e = SensorEvent::from_raw(&b).unwrap();
        assert!(e.path.contains('\u{fffd}'));
    }

    #[test]
    fn paths_are_joined_and_cleaned() {
        assert_eq!(
            join_normalize(Some("/home/u"), "a/../b/./c").as_deref(),
            Some("/home/u/b/c")
        );
        assert_eq!(join_normalize(None, "/x//y/").as_deref(), Some("/x/y"));
        assert_eq!(join_normalize(Some("/"), "..").as_deref(), Some("/"));
        assert_eq!(join_normalize(None, "rel"), None);
    }

    #[test]
    fn resolve_uses_base_for_relative_paths() {
        let mut e = ev(FileOp::Rename, 1, "x", "a.doc", Some("a.doc.enc"));
        assert!(e.is_relative());
        assert!(!e.clone().resolve(None));
        assert!(e.resolve(Some("/data")));
        assert_eq!(e.path, "/data/a.doc");
        assert_eq!(e.path2.as_deref(), Some("/data/a.doc.enc"));
        assert!(!e.is_relative());
    }

    #[test]
    fn rebase_maps_real_folder_to_given_folder() {
        let from = vec!["/var/home/u/docs".to_string()];
        let to = vec!["/home/u/docs".to_string()];
        assert_eq!(
            rebase("/var/home/u/docs/a/b.txt", &from, &to).as_deref(),
            Some("/home/u/docs/a/b.txt")
        );
        assert_eq!(
            rebase("/var/home/u/docs", &from, &to).as_deref(),
            Some("/home/u/docs")
        );
        assert_eq!(rebase("/var/home/u/docs2/a", &from, &to), None);
    }

    #[test]
    fn open_write_feeds_detector_as_modified_or_created() {
        let mut d = Detector::new(DetectorConfig::default());
        let open = |flags| ev(FileOp::OpenWrite { flags }, 1, "x", "/w/a.txt", None);
        assert!(feed_detector(&mut d, &open(O_WRONLY), 1000.0, |_| true));
        assert!((d.score(1000.0) - 0.5).abs() < 1e-9);
        // A new ransom-note-like file counts as created and adds note points.
        let note = ev(
            FileOp::OpenWrite {
                flags: O_WRONLY | O_CREAT,
            },
            1,
            "x",
            "/w/HOW_TO_DECRYPT.txt",
            None,
        );
        assert!(feed_detector(&mut d, &note, 1000.0, |_| false));
        assert!(d.score(1000.0) >= 15.0);
    }

    #[test]
    fn many_renames_to_unknown_extension_trigger() {
        let mut d = Detector::new(DetectorConfig::default());
        for i in 0..40 {
            let e = ev(
                FileOp::Rename,
                9,
                "evil",
                &format!("/w/f{i}.docx"),
                Some(&format!("/w/f{i}.docx.zzlock")),
            );
            assert!(feed_detector(&mut d, &e, 1000.0 + i as f64 * 0.01, |_| {
                true
            }));
        }
        let t = d.evaluate(1001.0).expect("trigger");
        assert!(t.detail.contains("zzlock"), "{}", t.detail);
    }

    #[test]
    fn delete_and_rename_without_target_do_not_count() {
        let mut d = Detector::new(DetectorConfig::default());
        assert!(!feed_detector(
            &mut d,
            &ev(FileOp::Unlink, 1, "x", "/w/a", None),
            1.0,
            |_| true
        ));
        assert!(!feed_detector(
            &mut d,
            &ev(FileOp::Rename, 1, "x", "/w/a", None),
            1.0,
            |_| true
        ));
        assert_eq!(d.score(1.0), 0.0);
    }

    #[test]
    fn table_names_the_process_for_a_path() {
        let mut t = SensorTable::new(10.0);
        t.record(
            &ev(
                FileOp::OpenWrite { flags: O_WRONLY },
                10,
                "editor",
                "/w/a.txt",
                None,
            ),
            100.0,
        );
        t.record(
            &ev(FileOp::Rename, 20, "evil", "/w/b.doc", Some("/w/b.doc.enc")),
            101.0,
        );
        let s = t.suspects("/w/b.doc.enc", 102.0);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].pid, s[0].name.as_str()), (20, "evil"));
        assert_eq!(s[0].confidence, Confidence::KernelEvent);
        assert_eq!(t.suspects("/w/a.txt", 102.0)[0].pid, 10);
        // Too old.
        assert!(t.suspects("/w/a.txt", 200.0).is_empty());
    }

    #[test]
    fn table_falls_back_to_the_busiest_process() {
        let mut t = SensorTable::new(10.0);
        for i in 0..20 {
            t.record(
                &ev(
                    FileOp::OpenWrite { flags: O_WRONLY },
                    30,
                    "evil",
                    &format!("/w/{i}"),
                    None,
                ),
                100.0 + i as f64 * 0.1,
            );
        }
        t.record(
            &ev(
                FileOp::OpenWrite { flags: O_WRONLY },
                31,
                "other",
                "/w/z",
                None,
            ),
            101.0,
        );
        let s = t.suspects("/not/seen", 102.0);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].pid, 30);
        assert!(s[0].confidence.is_weak());
    }

    #[test]
    fn table_does_not_guess_when_two_processes_are_equal() {
        let mut t = SensorTable::new(10.0);
        for i in 0..10 {
            t.record(
                &ev(
                    FileOp::OpenWrite { flags: O_WRONLY },
                    1,
                    "a",
                    &format!("/w/a{i}"),
                    None,
                ),
                100.0,
            );
            t.record(
                &ev(
                    FileOp::OpenWrite { flags: O_WRONLY },
                    2,
                    "b",
                    &format!("/w/b{i}"),
                    None,
                ),
                100.0,
            );
        }
        assert!(t.suspects("/not/seen", 101.0).is_empty());
    }

    #[test]
    fn without_the_feature_start_gives_a_reason() {
        if !cfg!(feature = "ebpf") {
            let e = start_ebpf().err().unwrap();
            assert!(e.contains("eBPF"), "{e}");
        }
    }
}
