//! Best-effort process attribution, no root needed. Same methods as
//! `waregone/realtime/attribution.py`:
//!
//! 1. (strong) processes that hold the affected file, or a writable file in a watched
//!    folder, open. Linux reads `/proc/<pid>/fd`. Windows asks the Restart Manager
//!    (the API that installers use to find programs that have a file open) about the
//!    file, then about the most recently changed files in the same folder.
//! 2. (weak, information only) the process that wrote the most bytes in a short sample.
//!
//! Limits: a short-lived handle (open, write, close) is often gone before we look.
//! Without root, other users' processes cannot be read.

use crate::canary::key;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confidence {
    /// The kernel (eBPF sensor) saw this process touch the file.
    KernelEvent,
    /// The kernel sensor saw this process make most of the recent file events in the
    /// watched folders, but not on this exact file. Information only, like `TopWriter`.
    KernelBusiest,
    OpenFile,
    OpenFileInFolder,
    TopWriter,
}

impl Confidence {
    /// A guess that is shown but never used to stop a process.
    pub fn is_weak(&self) -> bool {
        matches!(self, Confidence::TopWriter | Confidence::KernelBusiest)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::KernelEvent => "kernel_event",
            Confidence::KernelBusiest => "kernel_busiest",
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

#[cfg(not(any(target_os = "linux", windows)))]
pub fn find_open_file_holders(_path: &Path, _roots: &[String]) -> Vec<Suspect> {
    let _ = (key, under);
    Vec::new()
}

/// Windows Search opens new files to index them: never a suspect.
#[cfg(windows)]
const BENIGN_HOLDERS: &[&str] = &[
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
];

/// At most this many recently changed files of the folder are asked about.
#[cfg(windows)]
const MAX_SIBLINGS: usize = 64;

#[cfg(windows)]
pub fn find_open_file_holders(path: &Path, roots: &[String]) -> Vec<Suspect> {
    let me = std::process::id();
    let to_suspects = |pids: Vec<u32>, c: Confidence| -> Vec<Suspect> {
        let names = process_names(&pids);
        pids.into_iter()
            .filter(|&p| p != me)
            .map(|pid| Suspect {
                pid,
                name: names.get(&pid).cloned().unwrap_or_default(),
                confidence: c.clone(),
            })
            .filter(|s| !BENIGN_HOLDERS.contains(&s.name.to_lowercase().as_str()))
            .collect()
    };
    let exact = to_suspects(rm_holders(&[path.to_path_buf()]), Confidence::OpenFile);
    if !exact.is_empty() {
        return exact;
    }
    // The folder: only inside a watched root.
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let dkey = key(dir);
    if !roots.iter().any(|r| under(&dkey, &key(Path::new(r)))) {
        return Vec::new();
    }
    let mut files: Vec<(std::time::SystemTime, std::path::PathBuf)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let md = e.metadata().ok()?;
                    if !md.is_file() {
                        return None;
                    }
                    Some((md.modified().ok()?, e.path()))
                })
                .filter(|(_, p)| p != path)
                .collect()
        })
        .unwrap_or_default();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    let recent: Vec<std::path::PathBuf> =
        files.into_iter().take(MAX_SIBLINGS).map(|f| f.1).collect();
    if recent.is_empty() {
        return Vec::new();
    }
    to_suspects(rm_holders(&recent), Confidence::OpenFileInFolder)
}

#[cfg(windows)]
fn process_names(pids: &[u32]) -> std::collections::HashMap<u32, String> {
    use sysinfo::{Pid, ProcessesToUpdate};
    let Some(mut sys) = crate::safety::system() else {
        return Default::default();
    };
    let list: Vec<Pid> = pids.iter().map(|&p| Pid::from_u32(p)).collect();
    sys.refresh_processes(ProcessesToUpdate::Some(&list), true);
    pids.iter()
        .filter_map(|&p| {
            sys.process(Pid::from_u32(p))
                .map(|pr| (p, pr.name().to_string_lossy().into_owned()))
        })
        .collect()
}

/// Process IDs that have one of `files` open (Restart Manager). Empty on any error.
#[cfg(windows)]
fn rm_holders(files: &[std::path::PathBuf]) -> Vec<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };
    let wide: Vec<Vec<u16>> = files
        .iter()
        .map(|f| {
            f.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        })
        .collect();
    let ptrs: Vec<*const u16> = wide.iter().map(|w| w.as_ptr()).collect();
    let mut out = Vec::new();
    // SAFETY: the buffers outlive the calls; the session is always ended.
    unsafe {
        let mut session = 0u32;
        let mut session_key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        if RmStartSession(&mut session, 0, session_key.as_mut_ptr()) != 0 {
            return out;
        }
        if RmRegisterResources(
            session,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        ) == 0
        {
            let mut cap: u32 = 16;
            for _ in 0..4 {
                let mut buf: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); cap as usize];
                let (mut needed, mut count, mut reasons) = (0u32, cap, 0u32);
                let r = RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    buf.as_mut_ptr(),
                    &mut reasons,
                );
                if r == ERROR_MORE_DATA {
                    cap = needed + 8;
                    continue;
                }
                if r == 0 {
                    out = buf[..count as usize]
                        .iter()
                        .map(|p| p.Process.dwProcessId)
                        .collect();
                }
                break;
            }
        }
        RmEndSession(session);
    }
    out.sort_unstable();
    out.dedup();
    out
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

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn open_file_is_found_with_restart_manager() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("held.txt");
        let mut child = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "$f=[IO.File]::Open('{}','OpenOrCreate','ReadWrite','ReadWrite'); Start-Sleep 30",
                    f.display()
                ),
            ])
            .spawn()
            .unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(20);
        let mut found = Vec::new();
        while std::time::Instant::now() < end {
            if f.exists() {
                found = find_open_file_holders(&f, &[dir.path().to_string_lossy().into_owned()]);
                if !found.is_empty() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = child.kill();
        let _ = child.wait();
        let s = found
            .iter()
            .find(|s| s.pid == child.id())
            .unwrap_or_else(|| panic!("{found:?}"));
        assert_eq!(s.confidence, Confidence::OpenFile);
    }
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
            // The fd opens while the process is still `sh`; wait for the `exec sleep`.
            if got.iter().any(|s| s.pid == pid && s.name == "sleep") {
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
