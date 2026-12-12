//! Best-effort process attribution, no root needed. Same methods as
//! `waregone/realtime/attribution.py`:
//!
//! 1. (strong) processes that hold the affected file, or a writable file in a watched
//!    folder, open. Linux reads `/proc/<pid>/fd`. Not available on Windows yet.
//! 2. (weak, information only) the process that wrote the most bytes in a short sample.
//!
//! Limits: a short-lived handle (open, write, close) is often gone before we look.
//! Without root, other users' processes cannot be read.

use crate::canary::key;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confidence {
    OpenFile,
    OpenFileInFolder,
    TopWriter,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::OpenFile => "open_file",
            Confidence::OpenFileInFolder => "open_file_in_folder",
            Confidence::TopWriter => "top_writer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suspect {
    pub pid: u32,
    pub name: String,
    pub confidence: Confidence,
}

fn under(path: &str, root: &str) -> bool {
    let sep = std::path::MAIN_SEPARATOR;
    path == root || path.starts_with(&format!("{}{sep}", root.trim_end_matches(sep)))
}

/// Processes with `path` open (exact), else processes with a writable file under a root open.
#[cfg(target_os = "linux")]
pub fn find_open_file_holders(path: &Path, roots: &[String]) -> Vec<Suspect> {
    use std::fs;
    let target = key(path);
    let roots: Vec<String> = roots.iter().map(|r| key(Path::new(r))).collect();
    let me = std::process::id();
    let (mut exact, mut folder) = (Vec::new(), Vec::new());
    let Ok(procs) = fs::read_dir("/proc") else {
        return exact;
    };
    for e in procs.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == me {
            continue;
        }
        let base = e.path();
        let Ok(fds) = fs::read_dir(base.join("fd")) else {
            continue;
        }; // other users: no permission
        let (mut hit_exact, mut hit_folder) = (false, false);
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let lp = link.to_string_lossy();
            if !lp.starts_with('/') {
                continue; // socket:[..], pipe:[..], anon_inode:..
            }
            let lp = lp.trim_end_matches(" (deleted)").to_string();
            if lp == target {
                hit_exact = true;
                break;
            }
            if roots.iter().any(|r| under(&lp, r))
                && fd_writable(&base, &fd.file_name().to_string_lossy())
            {
                hit_folder = true;
            }
        }
        if hit_exact || hit_folder {
            let name = fs::read_to_string(base.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "?".into());
            if hit_exact {
                exact.push(Suspect {
                    pid,
                    name,
                    confidence: Confidence::OpenFile,
                });
            } else {
                folder.push(Suspect {
                    pid,
                    name,
                    confidence: Confidence::OpenFileInFolder,
                });
            }
        }
    }
    if exact.is_empty() {
        folder
    } else {
        exact
    }
}

#[cfg(target_os = "linux")]
fn fd_writable(proc_dir: &Path, fd: &str) -> bool {
    // fdinfo "flags:" is octal; O_ACCMODE (3) != O_RDONLY (0) means writable.
    std::fs::read_to_string(proc_dir.join("fdinfo").join(fd))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("flags:"))
                .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
        })
        .map(|f| f & 3 != 0)
        .unwrap_or(true)
}

#[cfg(not(target_os = "linux"))]
pub fn find_open_file_holders(_path: &Path, _roots: &[String]) -> Vec<Suspect> {
    let _ = (key, under);
    Vec::new()
}

/// Bytes written so far by each process (pid -> (name, bytes)).
#[cfg(target_os = "linux")]
fn write_counters() -> std::collections::HashMap<u32, (String, u64)> {
    use std::fs;
    let me = std::process::id();
    let mut out = std::collections::HashMap::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return out;
    };
    for e in procs.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == me {
            continue;
        }
        // wchar counts write() calls at once; write_bytes waits for the disk cache.
        let Ok(io) = fs::read_to_string(e.path().join("io")) else {
            continue;
        };
        let Some(w) = io
            .lines()
            .find_map(|l| l.strip_prefix("wchar:"))
            .and_then(|v| v.trim().parse().ok())
        else {
            continue;
        };
        let name = fs::read_to_string(e.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        out.insert(pid, (name, w));
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn write_counters() -> std::collections::HashMap<u32, (String, u64)> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate};
    let me = std::process::id();
    let Some(mut sys) = crate::safety::system() else {
        return Default::default();
    };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_disk_usage(),
    );
    sys.processes()
        .iter()
        .filter(|(p, _)| p.as_u32() != me)
        .map(|(p, pr)| {
            (
                p.as_u32(),
                (
                    pr.name().to_string_lossy().into_owned(),
                    pr.disk_usage().total_written_bytes,
                ),
            )
        })
        .collect()
}

/// The process with the largest write delta over `sample`, or None.
pub fn top_writer(sample: Duration) -> Option<Suspect> {
    let a = write_counters();
    std::thread::sleep(sample);
    let b = write_counters();
    b.into_iter()
        .filter_map(|(pid, (name, v))| {
            a.get(&pid)
                .map(|(_, old)| (pid, name, v.saturating_sub(*old)))
        })
        .filter(|(_, _, d)| *d > 0)
        .max_by_key(|(_, _, d)| *d)
        .map(|(pid, name, _)| Suspect {
            pid,
            name,
            confidence: Confidence::TopWriter,
        })
}

/// Suspects for an event on `path`: open-file holders, else the top writer.
pub fn attribute(path: &Path, roots: &[String]) -> Vec<Suspect> {
    let found = find_open_file_holders(path, roots);
    if !found.is_empty() {
        return found;
    }
    top_writer(Duration::from_millis(250)).into_iter().collect()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn finds_child_holding_file_open() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("held.txt");
        std::fs::write(&f, b"x").unwrap();
        // `sleep` with the file open for writing on fd 3.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(format!("exec 3>>'{}'; exec sleep 30", f.display()))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut got = Vec::new();
        for _ in 0..50 {
            got = find_open_file_holders(&f, &[d.path().to_string_lossy().into_owned()]);
            if got.iter().any(|s| s.pid == pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        let s = got.iter().find(|s| s.pid == pid).expect("child found");
        assert_eq!(s.confidence, Confidence::OpenFile);
        assert_eq!(s.name, "sleep");
        // Another file in the folder: the child counts as a writer in the folder.
    }

    #[test]
    fn under_is_component_wise() {
        assert!(under("/a/b/c", "/a/b"));
        assert!(under("/a/b", "/a/b"));
        assert!(!under("/a/bc", "/a/b"));
    }
}
