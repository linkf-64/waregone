//! Local socket between the agent and its clients (the `wg-agent` commands and the
//! desktop app). One JSON object per line, request then response.
//!
//! Requests:
//!   {"cmd": "ping"}
//!   {"cmd": "status"}
//!   {"cmd": "alerts", "after": 0, "limit": 100, "all": false}
//!   {"cmd": "stop"}
//! Responses always have "ok" (true/false); errors have "error".
//!
//! Security: the socket is in a folder that only the user can open (0700), the socket
//! itself is 0600, and each connection is checked: the peer must be the same user (or
//! root). Requests larger than 64 KiB are refused.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_REQUEST: u64 = 64 * 1024;

/// `$XDG_RUNTIME_DIR/waregone/agent.sock`, else `$WAREGONE_HOME/run/agent.sock`.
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

pub type Handler = Arc<dyn Fn(&Value) -> Value + Send + Sync>;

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
    let mut reader = BufReader::new(s.take(MAX_REQUEST));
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

/// Send one request and read one response.
pub fn request(path: &Path, req: &Value) -> Result<Value, String> {
    let mut s = UnixStream::connect(path)
        .map_err(|e| format!("cannot connect to the agent at {}: {e}", path.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    writeln!(s, "{req}").map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s.take(16 << 20))
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("bad response from the agent: {e}"))
}
