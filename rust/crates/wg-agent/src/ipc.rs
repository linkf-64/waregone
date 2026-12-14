//! Local connection between the agent and its clients (the `wg-agent` commands and the
//! desktop app). One JSON object per line, request then response.
//!
//! Requests:
//!   {"cmd": "ping"}
//!   {"cmd": "status"}
//!   {"cmd": "alerts", "after": 0, "limit": 100, "all": false}
//!   {"cmd": "stop"}
//! Responses always have "ok" (true/false); errors have "error".
//!
//! Linux: a Unix socket in a folder that only the user can open (0700); the socket is
//! 0600, and each connection is checked: the peer must be the same user (or root).
//!
//! Windows: a named pipe `\\.\pipe\waregone-agent-<user>`. The default pipe security
//! gives write access only to the user who made it, SYSTEM and administrators (other
//! users can only read, so they cannot send a request). Remote clients are refused, and
//! the first instance is made with FILE_FLAG_FIRST_PIPE_INSTANCE, so another program
//! cannot take the name first while the agent runs.
//!
//! The Windows service (all users) uses the pipe `\\.\pipe\waregone-service`. Its security
//! descriptor lets SYSTEM and administrators do everything. Authenticated users can read
//! and write the pipe, but they cannot make a new instance of it (no fake server). The
//! service refuses `stop` (see `service::system_denies`): only the service manager stops
//! it. All other requests are read-only.
//!
//! Requests larger than 64 KiB are refused.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

const MAX_REQUEST: u64 = 64 * 1024;

pub type Handler = Arc<dyn Fn(&Value) -> Value + Send + Sync>;

/// Read request lines from `input`, answer each on `out`, until the client closes.
fn answer_lines(input: impl Read, mut out: impl Write, handler: &Handler) {
    let mut reader = BufReader::new(input.take(MAX_REQUEST));
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if !line.ends_with('\n') {
            let _ = writeln!(
                out,
                "{}",
                json!({"ok": false, "error": "request too large or not terminated"})
            );
            return;
        }
        let resp = match serde_json::from_str::<Value>(line.trim()) {
            Ok(req) => handler(&req),
            Err(e) => json!({"ok": false, "error": format!("bad JSON: {e}")}),
        };
        if writeln!(out, "{resp}").is_err() {
            return;
        }
    }
}

fn read_response(input: impl Read) -> Result<Value, String> {
    let mut line = String::new();
    BufReader::new(input.take(16 << 20))
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("bad response from the agent: {e}"))
}

/// Linux: `$WG_AGENT_SOCKET`, else `$XDG_RUNTIME_DIR/waregone/agent.sock`, else
/// `$WAREGONE_HOME/run/agent.sock`. Windows: `$WG_AGENT_SOCKET` (a pipe name), else
/// `\\.\pipe\waregone-agent-<user>`.
#[cfg(windows)]
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("WG_AGENT_SOCKET") {
        return PathBuf::from(p);
    }
    let user: String = std::env::var("USERNAME")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    PathBuf::from(format!(r"\\.\pipe\waregone-agent-{user}"))
}

/// The pipe of the Windows service (all users). Same name on every system, so tests and
/// documents can use it; only the Windows agent can serve it.
pub fn system_socket_path() -> PathBuf {
    PathBuf::from(crate::service::SYSTEM_PIPE)
}

/// The endpoints a client tries, in this order. `$WG_AGENT_SOCKET` alone, if set. Else the
/// agent of the user, then (Windows only) the service for all users.
pub fn default_endpoints() -> Vec<PathBuf> {
    if std::env::var_os("WG_AGENT_SOCKET").is_some() {
        return vec![socket_path()];
    }
    let mut v = vec![socket_path()];
    if cfg!(windows) {
        v.push(system_socket_path());
    }
    v
}

/// Send one request to the first endpoint that answers. The error is the one of the first
/// endpoint (the user agent), the most useful message when no agent runs.
pub fn request_any(endpoints: &[PathBuf], req: &Value) -> Result<Value, String> {
    let mut first_err = None;
    for p in endpoints {
        match request(p, req) {
            Ok(v) => return Ok(v),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or_else(|| "no agent endpoint".to_string()))
}

#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("WG_AGENT_SOCKET") {
        return PathBuf::from(p);
    }
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("waregone").join("agent.sock"),
        _ => wg_core::home::waregone_home()
            .join("run")
            .join("agent.sock"),
    }
}

#[cfg(unix)]
mod unix {
    use super::{answer_lines, read_response, Handler};
    use serde_json::{json, Value};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    pub type Listener = UnixListener;

    /// The user ID of the process at the other end of the socket.
    #[cfg(target_os = "linux")]
    pub fn peer_uid(s: &UnixStream) -> Option<u32> {
        use std::os::unix::io::AsRawFd;
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        (r == 0).then_some(cred.uid)
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    pub fn peer_uid(s: &UnixStream) -> Option<u32> {
        use std::os::unix::io::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        let r = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
        (r == 0).then_some(uid)
    }

    fn my_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    /// Bind the socket. Refuses if another agent answers on it; removes a stale socket.
    pub fn bind(path: &Path) -> Result<UnixListener, String> {
        let dir = path.parent().ok_or("socket path has no folder")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        if path.exists() {
            if request(path, &json!({"cmd": "ping"})).is_ok() {
                return Err(format!(
                    "another wg-agent is already running ({})",
                    path.display()
                ));
            }
            std::fs::remove_file(path)
                .map_err(|e| format!("cannot remove the stale socket {}: {e}", path.display()))?;
        }
        let l = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        Ok(l)
    }

    /// Same as [`bind`]. The service for all users exists on Windows only.
    pub fn bind_for(path: &Path, _system: bool) -> Result<UnixListener, String> {
        bind(path)
    }

    /// Accept connections until `stop` is set. Each connection gets its own thread.
    pub fn serve(listener: UnixListener, handler: Handler, stop: Arc<AtomicBool>) {
        listener.set_nonblocking(true).ok();
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((s, _)) => {
                    let h = handler.clone();
                    std::thread::spawn(move || handle_conn(s, h));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
    }

    fn handle_conn(s: UnixStream, handler: Handler) {
        let _ = s.set_nonblocking(false);
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
        let mut out = match s.try_clone() {
            Ok(o) => o,
            Err(_) => return,
        };
        let me = my_uid();
        match peer_uid(&s) {
            Some(uid) if uid == me || uid == 0 => {}
            _ => {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({"ok": false, "error": "permission denied"})
                );
                return;
            }
        }
        answer_lines(s, out, &handler);
    }

    /// Send one request and read one response.
    pub fn request(path: &Path, req: &Value) -> Result<Value, String> {
        let mut s = UnixStream::connect(path)
            .map_err(|e| format!("cannot connect to the agent at {}: {e}", path.display()))?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        s.set_write_timeout(Some(Duration::from_secs(5))).ok();
        writeln!(s, "{req}").map_err(|e| e.to_string())?;
        read_response(s)
    }
}

#[cfg(windows)]
mod windows {
    use super::{answer_lines, read_response, Handler};
    use serde_json::{json, Value};
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    const ERROR_PIPE_BUSY: i32 = 231;

    pub struct Listener {
        path: PathBuf,
        name: Vec<u16>,
        first: Option<HANDLE>,
        sd: Option<SecurityDescriptor>,
    }

    /// A security descriptor made from an SDDL string. Freed when dropped.
    struct SecurityDescriptor(*mut std::ffi::c_void);

    impl SecurityDescriptor {
        fn from_sddl(sddl: &str) -> std::io::Result<Self> {
            let w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd = std::ptr::null_mut();
            // SAFETY: `w` is NUL-terminated; revision 1 is SDDL_REVISION_1.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(SecurityDescriptor(sd))
        }
    }

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by the call above, freed once.
            unsafe { LocalFree(self.0) };
        }
    }

    // SAFETY: the pipe handle is owned by the listener and used by one thread at a time.
    unsafe impl Send for Listener {}

    /// Open a pipe as a client with exactly the rights that the service pipe gives to
    /// users (no `FILE_CREATE_PIPE_INSTANCE`, which generic write rights include).
    fn open_pipe(path: &Path) -> std::io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .access_mode(crate::service::PIPE_CLIENT_ACCESS)
            .open(path)
    }

    fn create_instance(
        name: &[u16],
        first: bool,
        sd: Option<&SecurityDescriptor>,
    ) -> std::io::Result<HANDLE> {
        let flags = PIPE_ACCESS_DUPLEX
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let sa = sd.map(|sd| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        });
        let sa_ptr = sa
            .as_ref()
            .map_or(std::ptr::null(), |a| a as *const SECURITY_ATTRIBUTES);
        // SAFETY: `name` is NUL-terminated; `sa_ptr` is null (default security) or points
        // to `sa`, which lives until the call returns.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                sa_ptr,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(h)
    }

    /// Make the pipe. Refuses if another agent answers on it, or if another program
    /// already owns the name.
    pub fn bind(path: &Path) -> Result<Listener, String> {
        bind_for(path, false)
    }

    /// Like [`bind`]. With `system` the pipe has the security descriptor of the service
    /// for all users (`service::pipe_sddl`); else the default one (the user only).
    pub fn bind_for(path: &Path, system: bool) -> Result<Listener, String> {
        if request(path, &json!({"cmd": "ping"})).is_ok() {
            return Err(format!(
                "another wg-agent is already running ({})",
                path.display()
            ));
        }
        let name: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let sd = if system {
            Some(
                SecurityDescriptor::from_sddl(&crate::service::pipe_sddl())
                    .map_err(|e| format!("cannot make the pipe security: {e}"))?,
            )
        } else {
            None
        };
        let first = create_instance(&name, true, sd.as_ref())
            .map_err(|e| format!("cannot create the pipe {}: {e}", path.display()))?;
        Ok(Listener {
            path: path.to_path_buf(),
            name,
            first: Some(first),
            sd,
        })
    }

    /// Accept connections until `stop` is set. Each connection gets its own thread.
    pub fn serve(mut listener: Listener, handler: Handler, stop: Arc<AtomicBool>) {
        // ConnectNamedPipe blocks: when `stop` is set, connect once to wake it up.
        let (stop2, path) = (stop.clone(), listener.path.clone());
        std::thread::spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = open_pipe(&path);
        });
        while !stop.load(Ordering::SeqCst) {
            let h = match listener.first.take() {
                Some(h) => h,
                None => match create_instance(&listener.name, false, listener.sd.as_ref()) {
                    Ok(h) => h,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                },
            };
            // SAFETY: valid pipe handle; synchronous (no OVERLAPPED).
            let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !ok || stop.load(Ordering::SeqCst) {
                unsafe {
                    DisconnectNamedPipe(h);
                    CloseHandle(h);
                }
                continue;
            }
            // SAFETY: we own the handle; File closes it.
            let file = unsafe { File::from_raw_handle(h as RawHandle) };
            let h = handler.clone();
            std::thread::spawn(move || handle_conn(file, h));
        }
    }

    fn handle_conn(file: File, handler: Handler) {
        let out = match file.try_clone() {
            Ok(o) => o,
            Err(_) => return,
        };
        answer_lines(&file, &out, &handler);
        // Let the client read the last answer before the pipe closes.
        unsafe {
            FlushFileBuffers(file.as_raw_handle() as HANDLE);
            DisconnectNamedPipe(file.as_raw_handle() as HANDLE);
        }
    }

    /// Send one request and read one response. Retries for up to 2 s if the pipe is busy.
    pub fn request(path: &Path, req: &Value) -> Result<Value, String> {
        let end = Instant::now() + Duration::from_secs(2);
        let mut f = loop {
            match open_pipe(path) {
                Ok(f) => break f,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(format!(
                        "cannot connect to the agent at {}: {e}",
                        path.display()
                    ))
                }
            }
        };
        writeln!(f, "{req}").map_err(|e| e.to_string())?;
        read_response(&f)
    }
}
