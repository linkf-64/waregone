//! Safety rules for the process response. Never act on critical or own processes.
//! Same lists and rules as `waregone/realtime/safety.py`.

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

const PROTECTED_NAMES: &[&str] = &[
    // Windows
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "lsaiso.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "memory compression",
    "secure system",
    "wudfhost.exe",
    "dllhost.exe",
    // Linux
    "init",
    "systemd",
    "kthreadd",
    "sshd",
    "xorg",
    "xwayland",
    "gnome-shell",
    "kwin",
    "kwin_x11",
    "kwin_wayland",
    "plasmashell",
    "dbus-daemon",
    "dbus-broker",
];
const PROTECTED_PREFIXES: &[&str] = &["systemd", "kwin", "xorg", "kworker", "ksoftirqd"];

/// What `respond` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Alerted,
    Quarantined,
    ProcessSuspended,
    ProcessKilled,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Alerted => "alerted",
            Action::Quarantined => "quarantined",
            Action::ProcessSuspended => "process_suspended",
            Action::ProcessKilled => "process_killed",
        }
    }
}

/// The response mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Alert,
    Suspend,
    Kill,
}

impl std::str::FromStr for Mode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "alert" => Ok(Mode::Alert),
            "suspend" => Ok(Mode::Suspend),
            "kill" => Ok(Mode::Kill),
            _ => Err(format!(
                "unknown response '{s}' (use alert, suspend or kill)"
            )),
        }
    }
}

/// A process table, or None if this system does not allow reading it.
pub(crate) fn system() -> Option<System> {
    System::new().ok()
}

/// Own PID, the parent and all further ancestors.
fn own_chain() -> Vec<u32> {
    let mut chain = vec![std::process::id()];
    #[cfg(unix)]
    chain.push(unsafe { libc::getppid() } as u32);
    let Some(mut sys) = system() else {
        return chain;
    };
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let mut cur = Pid::from_u32(std::process::id());
    for _ in 0..64 {
        let Some(parent) = sys.process(cur).and_then(|p| p.parent()) else {
            break;
        };
        if parent == cur {
            break;
        }
        if !chain.contains(&parent.as_u32()) {
            chain.push(parent.as_u32());
        }
        cur = parent;
    }
    chain
}

pub fn is_protected_name(name: &str) -> bool {
    let n = name.to_lowercase();
    PROTECTED_NAMES.contains(&n.as_str()) || PROTECTED_PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Why `pid` must not be touched, or None if it may be acted on.
pub fn protected_reason(pid: u32, name: Option<&str>) -> Option<String> {
    if pid <= 1 {
        return Some(format!("PID {pid} is reserved"));
    }
    if cfg!(windows) && pid == 4 {
        return Some("PID 4 is the Windows System process".into());
    }
    if own_chain().contains(&pid) {
        return Some("Waregone's own process or one of its parent processes".into());
    }
    let looked_up;
    let name = match name {
        Some(n) => Some(n),
        None => {
            let p = Pid::from_u32(pid);
            looked_up = system().and_then(|mut sys| {
                sys.refresh_processes(ProcessesToUpdate::Some(&[p]), true);
                sys.process(p)
                    .map(|p| p.name().to_string_lossy().into_owned())
            });
            looked_up.as_deref()
        }
    };
    match name {
        Some(n) if is_protected_name(n) => Some(format!("'{n}' is a protected system process")),
        _ => None,
    }
}

/// Apply `mode` to `pid` if it is safe. Returns the action and a note.
/// In kill mode the process is suspended first (this stops the writes at once).
pub fn respond(pid: u32, mode: Mode, name: Option<&str>) -> (Action, String) {
    if mode == Mode::Alert {
        return (Action::Alerted, String::new());
    }
    if let Some(reason) = protected_reason(pid, name) {
        return (
            Action::Alerted,
            format!("not acting on PID {pid}: {reason}"),
        );
    }
    let verb = if mode == Mode::Suspend {
        "suspend"
    } else {
        "kill"
    };
    match platform::act(pid, mode) {
        Ok(a) => (a, String::new()),
        Err(e) => (Action::Alerted, format!("could not {verb} PID {pid}: {e}")),
    }
}

#[cfg(unix)]
mod platform {
    use super::{Action, Mode};

    fn signal(pid: u32, sig: libc::c_int) -> std::io::Result<()> {
        if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn act(pid: u32, mode: Mode) -> std::io::Result<Action> {
        match mode {
            Mode::Suspend => signal(pid, libc::SIGSTOP).map(|_| Action::ProcessSuspended),
            Mode::Kill => {
                let _ = signal(pid, libc::SIGSTOP);
                signal(pid, libc::SIGKILL).map(|_| Action::ProcessKilled)
            }
            Mode::Alert => Ok(Action::Alerted),
        }
    }
}

/// Windows: suspend = suspend every thread of the process (Toolhelp snapshot +
/// SuspendThread, as psutil does); kill = suspend, then TerminateProcess.
#[cfg(windows)]
mod platform {
    use super::{Action, Mode};
    use std::io;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenThread, ResumeThread, SuspendThread, TerminateProcess, PROCESS_TERMINATE,
        THREAD_SUSPEND_RESUME,
    };

    /// Run `f` on each thread handle of `pid`. Returns the results of `f`.
    fn each_thread(pid: u32, f: impl Fn(*mut core::ffi::c_void) -> u32) -> io::Result<Vec<u32>> {
        // SAFETY: plain Win32 calls; every handle that is opened is closed.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut out = Vec::new();
            let mut denied = None;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    if te.th32OwnerProcessID == pid {
                        let h = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                        if h.is_null() {
                            denied = Some(io::Error::last_os_error());
                        } else {
                            out.push(f(h));
                            CloseHandle(h);
                        }
                    }
                    if Thread32Next(snap, &mut te) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            if out.is_empty() {
                return Err(denied.unwrap_or_else(|| io::Error::other("no such process")));
            }
            Ok(out)
        }
    }

    /// Suspend all threads. Returns the number of threads.
    pub fn suspend(pid: u32) -> io::Result<usize> {
        let r = each_thread(pid, |h| unsafe { SuspendThread(h) })?;
        if r.iter().all(|&c| c == u32::MAX) {
            return Err(io::Error::other("SuspendThread failed"));
        }
        Ok(r.len())
    }

    /// Resume all threads. Returns the suspend count of each thread before the call.
    pub fn resume(pid: u32) -> io::Result<Vec<u32>> {
        each_thread(pid, |h| unsafe { ResumeThread(h) })
    }

    fn terminate(pid: u32) -> io::Result<()> {
        // SAFETY: the handle is closed after use.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            let ok = TerminateProcess(h, 1);
            let err = io::Error::last_os_error();
            CloseHandle(h);
            if ok == 0 {
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn act(pid: u32, mode: Mode) -> io::Result<Action> {
        match mode {
            Mode::Suspend => suspend(pid).map(|_| Action::ProcessSuspended),
            Mode::Kill => {
                let _ = suspend(pid); // stop the writes at once
                terminate(pid).map(|_| Action::ProcessKilled)
            }
            Mode::Alert => Ok(Action::Alerted),
        }
    }
}

#[cfg(windows)]
pub use platform::resume;

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::{Action, Mode};
    use sysinfo::{Pid, ProcessesToUpdate};

    pub fn act(pid: u32, mode: Mode) -> std::io::Result<Action> {
        let mut sys =
            super::system().ok_or_else(|| std::io::Error::other("cannot read the process list"))?;
        let p = Pid::from_u32(pid);
        sys.refresh_processes(ProcessesToUpdate::Some(&[p]), true);
        let proc_ = sys
            .process(p)
            .ok_or_else(|| std::io::Error::other("no such process"))?;
        match mode {
            Mode::Suspend => Err(std::io::Error::other(
                "suspend is not available on this system",
            )),
            Mode::Kill => {
                if proc_.kill() {
                    Ok(Action::ProcessKilled)
                } else {
                    Err(std::io::Error::other("access denied"))
                }
            }
            Mode::Alert => Ok(Action::Alerted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected() {
        assert!(protected_reason(1, None).is_some());
        assert!(protected_reason(std::process::id(), None)
            .unwrap()
            .contains("own process"));
        assert!(protected_reason(99999, Some("systemd-journald")).is_some());
        assert!(protected_reason(99999, Some("LSASS.EXE")).is_some());
        assert!(protected_reason(99999, Some("evil")).is_none());
        assert_eq!(
            respond(99999, Mode::Alert, Some("evil")),
            (Action::Alerted, String::new())
        );
    }

    #[cfg(windows)]
    #[test]
    fn suspend_and_kill_a_child_windows() {
        use std::process::{Command, Stdio};
        let mut child = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (a, note) = respond(pid, Mode::Suspend, Some("ping.exe"));
        assert_eq!(a, Action::ProcessSuspended, "{note}");
        // Each thread had suspend count 1 (suspended once by us).
        let counts = resume(pid).unwrap();
        assert!(
            !counts.is_empty() && counts.iter().all(|&c| c >= 1),
            "{counts:?}"
        );
        let (a, note) = respond(pid, Mode::Kill, Some("ping.exe"));
        assert_eq!(a, Action::ProcessKilled, "{note}");
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    #[cfg(unix)]
    #[test]
    fn suspend_and_kill_a_child() {
        use std::process::Command;
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let (a, note) = respond(pid, Mode::Suspend, Some("sleep"));
        assert_eq!(a, Action::ProcessSuspended, "{note}");
        // SIGSTOP is delivered asynchronously: wait up to 2 s for state "T" (stopped).
        let state_of = |pid: u32| -> String {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| {
                    s.rsplit(')')
                        .next()
                        .and_then(|r| r.split_whitespace().next())
                        .map(str::to_string)
                })
                .unwrap_or_default()
        };
        if std::path::Path::new("/proc/self/stat").exists() {
            let mut st = state_of(pid);
            for _ in 0..40 {
                if st == "T" {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                st = state_of(pid);
            }
            assert_eq!(st, "T", "stopped");
        }
        let (a, _) = respond(pid, Mode::Kill, Some("sleep"));
        assert_eq!(a, Action::ProcessKilled);
        let status = child.wait().unwrap();
        assert!(!status.success());
    }
}
