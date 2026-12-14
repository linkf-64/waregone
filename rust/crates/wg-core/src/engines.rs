//! The optional engines: ClamAV and the VirusTotal hash lookup, the same as
//! `waregone/detect/clamav.py` and `waregone/detect/virustotal.py`.
//!
//! * ClamAV: a clamd unix socket, clamd over TCP, `clamdscan`, or (only when asked)
//!   `clamscan`. Waregone does not bundle ClamAV.
//! * VirusTotal: opt-in with `WAREGONE_VT_API_KEY`. Only the SHA-256 goes to VirusTotal;
//!   the file never leaves the machine. The request uses the system `curl` program (in
//!   Windows 10 and later, and in all common Linux systems), so `wg` needs no TLS code.
//!   The API key goes to curl on stdin, not on the command line. Results are cached in
//!   `$WAREGONE_HOME/vt_cache.json`, the same file and format as Python.

use crate::home::waregone_home;
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------- ClamAV

#[cfg(unix)]
const SOCKET_CANDIDATES: [&str; 5] = [
    "/var/run/clamav/clamd.ctl",
    "/run/clamav/clamd.ctl",
    "/var/run/clamd.scan/clamd.sock",
    "/run/clamd.scan/clamd.sock",
    "/tmp/clamd.socket",
];
#[cfg(unix)]
const ENV_SOCKET: &str = "CLAMD_SOCKET";
const ENV_TCP: &str = "CLAMD_TCP";
const DEFAULT_TCP: &str = "127.0.0.1:3310";
const WINDOWS_DIRS: [&str; 3] = [
    r"C:\Program Files\ClamAV",
    r"C:\Program Files (x86)\ClamAV",
    r"C:\ClamAV",
];

#[derive(Debug, Clone, PartialEq)]
pub enum ClamMethod {
    Socket(PathBuf),
    Tcp(String),
    Clamdscan(PathBuf),
    Clamscan(PathBuf),
}

#[derive(Debug, Clone)]
pub struct ClamAv {
    pub method: ClamMethod,
    pub timeout: Duration,
}

/// `shutil.which`, plus the usual ClamAV folders on Windows (not on PATH by default).
pub fn find_exe(name: &str) -> Option<PathBuf> {
    let file = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(&file);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    if cfg!(windows) {
        for d in WINDOWS_DIRS {
            let cand = Path::new(d).join(&file);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

fn split_tcp(target: &str) -> Option<(String, u16)> {
    let (host, port) = target.rsplit_once(':').unwrap_or(("", target));
    let host = if host.is_empty() { "127.0.0.1" } else { host };
    Some((host.to_string(), port.parse().ok()?))
}

/// Parse clamscan/clamdscan/clamd output: (signature names, error lines).
pub fn parse_output(text: &str) -> (Vec<String>, Vec<String>) {
    let mut found = Vec::new();
    let mut errors = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_end_matches('\0');
        if let Some(head) = line.strip_suffix(" FOUND") {
            let rest = head.split_once(": ").map_or("", |(_, r)| r);
            found.push(rest.trim().to_string());
        } else if line.ends_with(" ERROR") {
            errors.push(line.to_string());
        }
    }
    (found, errors)
}

fn first_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

impl ClamAv {
    pub fn new(method: ClamMethod) -> Self {
        ClamAv {
            method,
            timeout: Duration::from_secs(120),
        }
    }

    /// Find an engine. Auto mode uses only the fast daemon methods; `clamscan` loads the
    /// whole database for each file, so it needs `allow_clamscan`.
    pub fn detect(allow_clamscan: bool) -> Option<Self> {
        #[cfg(unix)]
        {
            let env = std::env::var(ENV_SOCKET).ok().filter(|s| !s.is_empty());
            for cand in env.iter().map(String::as_str).chain(SOCKET_CANDIDATES) {
                if Path::new(cand).exists() && ping_unix(cand) {
                    return Some(Self::new(ClamMethod::Socket(cand.into())));
                }
            }
        }
        let tcp = std::env::var(ENV_TCP)
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| cfg!(windows).then(|| DEFAULT_TCP.to_string()));
        if let Some(t) = tcp {
            if ping_tcp(&t) {
                return Some(Self::new(ClamMethod::Tcp(t)));
            }
        }
        if let Some(exe) = find_exe("clamdscan") {
            return Some(Self::new(ClamMethod::Clamdscan(exe)));
        }
        if allow_clamscan {
            if let Some(exe) = find_exe("clamscan") {
                return Some(Self::new(ClamMethod::Clamscan(exe)));
            }
        }
        None
    }

    /// Signature names found in `path`. `Err` is an engine error.
    pub fn scan(&self, path: &Path) -> Result<Vec<String>, String> {
        match &self.method {
            ClamMethod::Socket(_) | ClamMethod::Tcp(_) => self.scan_socket(path),
            ClamMethod::Clamdscan(exe) => self.scan_exe("clamdscan", exe, path),
            ClamMethod::Clamscan(exe) => self.scan_exe("clamscan", exe, path),
        }
    }

    fn connect(&self) -> std::io::Result<Box<dyn Stream>> {
        match &self.method {
            ClamMethod::Tcp(t) => {
                let (host, port) =
                    split_tcp(t).ok_or_else(|| std::io::Error::other("bad host:port"))?;
                let s = std::net::TcpStream::connect((host.as_str(), port))?;
                s.set_read_timeout(Some(self.timeout))?;
                s.set_write_timeout(Some(self.timeout))?;
                Ok(Box::new(s))
            }
            #[cfg(unix)]
            ClamMethod::Socket(p) => {
                let s = std::os::unix::net::UnixStream::connect(p)?;
                s.set_read_timeout(Some(self.timeout))?;
                s.set_write_timeout(Some(self.timeout))?;
                Ok(Box::new(s))
            }
            _ => Err(std::io::Error::other("not a socket method")),
        }
    }

    fn scan_socket(&self, path: &Path) -> Result<Vec<String>, String> {
        let io = || -> std::io::Result<Vec<u8>> {
            let mut s = self.connect()?;
            let mut fh = std::fs::File::open(path)?;
            s.write_all(b"zINSTREAM\0")?;
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let n = fh.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                s.write_all(&(n as u32).to_be_bytes())?;
                s.write_all(&buf[..n])?;
            }
            s.write_all(&0u32.to_be_bytes())?;
            let mut reply = Vec::new();
            let mut part = [0u8; 4096];
            while !reply.ends_with(b"\0") {
                let n = s.read(&mut part)?;
                if n == 0 {
                    break;
                }
                reply.extend_from_slice(&part[..n]);
            }
            Ok(reply)
        };
        let reply = io().map_err(|e| format!("clamd socket error: {e}"))?;
        let text = String::from_utf8_lossy(&reply);
        let text = text.trim_matches(['\0', '\n', ' ']);
        let (found, errors) = parse_output(text);
        if !errors.is_empty() || text.ends_with("ERROR") {
            return Err(first_chars(text, 200));
        }
        Ok(found)
    }

    fn scan_exe(&self, method: &str, exe: &Path, path: &Path) -> Result<Vec<String>, String> {
        let mut cmd = Command::new(exe);
        cmd.arg("--no-summary");
        if method == "clamdscan" && !cfg!(windows) {
            cmd.arg("--fdpass"); // fd passing needs a unix socket
        }
        cmd.arg(path);
        let out = run_with_timeout(cmd, None, self.timeout)
            .map_err(|e| format!("{method} failed: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (found, errors) = parse_output(&stdout);
        let code = out.status.code();
        if code == Some(1) || !found.is_empty() {
            return Ok(if found.is_empty() {
                vec!["unknown".into()]
            } else {
                found
            });
        }
        if !matches!(code, Some(0) | Some(1)) || !errors.is_empty() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let msg = errors.first().cloned().unwrap_or_else(|| {
                let s = stderr.trim();
                if s.is_empty() {
                    format!(
                        "exit code {}",
                        code.map_or("signal".into(), |c| c.to_string())
                    )
                } else {
                    s.to_string()
                }
            });
            return Err(first_chars(&msg, 200));
        }
        Ok(Vec::new())
    }

    /// A short text for logs: "socket /run/clamav/clamd.ctl".
    pub fn describe(&self) -> String {
        match &self.method {
            ClamMethod::Socket(p) => format!("clamd socket {}", p.display()),
            ClamMethod::Tcp(t) => format!("clamd {t}"),
            ClamMethod::Clamdscan(p) => format!("clamdscan {}", p.display()),
            ClamMethod::Clamscan(p) => format!("clamscan {}", p.display()),
        }
    }
}

const PING_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(unix)]
fn ping_unix(p: &str) -> bool {
    let Ok(s) = std::os::unix::net::UnixStream::connect(p) else {
        return false;
    };
    s.set_read_timeout(Some(PING_TIMEOUT)).is_ok()
        && s.set_write_timeout(Some(PING_TIMEOUT)).is_ok()
        && ping(s)
}

fn ping_tcp(target: &str) -> bool {
    use std::net::ToSocketAddrs;
    let Some((host, port)) = split_tcp(target) else {
        return false;
    };
    let Some(addr) = (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
    else {
        return false;
    };
    match std::net::TcpStream::connect_timeout(&addr, PING_TIMEOUT) {
        Ok(s) => {
            s.set_read_timeout(Some(PING_TIMEOUT)).is_ok()
                && s.set_write_timeout(Some(PING_TIMEOUT)).is_ok()
                && ping(s)
        }
        Err(_) => false,
    }
}

/// Send `zPING` and expect `PONG`.
fn ping<S: Read + Write>(mut s: S) -> bool {
    let mut b = [0u8; 16];
    s.write_all(b"zPING\0").is_ok()
        && matches!(s.read(&mut b), Ok(n) if b[..n].starts_with(b"PONG"))
}

/// Run a program with a time limit. The child is killed when the time is over.
fn run_with_timeout(
    mut cmd: Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn()?;
    if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
        si.write_all(data)?;
    }
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("timed out after {} seconds", timeout.as_secs()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Ok(std::process::Output {
        status,
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
    })
}

// --------------------------------------------------------------- VirusTotal

pub const ENV_VT_KEY: &str = "WAREGONE_VT_API_KEY";
const ENV_VT_RATE: &str = "WAREGONE_VT_RATE";
/// Only for tests: another base URL (for example a local http server).
const ENV_VT_URL: &str = "WAREGONE_VT_URL";
const API_URL: &str = "https://www.virustotal.com/api/v3/files/";
const TTL_FOUND: f64 = 7.0 * 86400.0;
const TTL_UNKNOWN: f64 = 86400.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtStats {
    pub malicious: i64,
    pub suspicious: i64,
    pub total: i64,
}

struct VtState {
    last: f64,
    cache: Map<String, Value>,
    disabled: Option<String>,
}

pub struct VirusTotal {
    key: String,
    url: String,
    cache_path: PathBuf,
    min_interval: f64,
    curl: PathBuf,
    state: Mutex<VtState>,
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

impl VirusTotal {
    /// Needs `WAREGONE_VT_API_KEY`. `Err` says why the lookup is off.
    pub fn from_env() -> Result<Self, String> {
        let key = std::env::var(ENV_VT_KEY).unwrap_or_default();
        if key.is_empty() {
            return Err(format!("{ENV_VT_KEY} is not set"));
        }
        let rate: f64 = std::env::var(ENV_VT_RATE)
            .ok()
            .and_then(|r| r.trim().parse().ok())
            .filter(|r: &f64| *r != 0.0)
            .unwrap_or(4.0);
        let curl =
            find_exe("curl").ok_or("the curl program was not found (needed for VirusTotal)")?;
        let url = std::env::var(ENV_VT_URL).unwrap_or_else(|_| API_URL.to_string());
        Ok(Self::with(
            key,
            url,
            waregone_home().join("vt_cache.json"),
            rate,
            curl,
        ))
    }

    pub fn with(
        key: String,
        url: String,
        cache_path: PathBuf,
        per_minute: f64,
        curl: PathBuf,
    ) -> Self {
        let cache = std::fs::read(&cache_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        VirusTotal {
            key,
            url,
            cache_path,
            min_interval: 60.0 / per_minute.max(0.01),
            curl,
            state: Mutex::new(VtState {
                last: 0.0,
                cache,
                disabled: None,
            }),
        }
    }

    /// The error that turned the lookup off for this run, if any.
    pub fn disabled_reason(&self) -> Option<String> {
        self.state.lock().unwrap().disabled.clone()
    }

    /// GET the file report: `Ok(None)` for 404 (unknown hash).
    fn fetch(&self, sha256: &str) -> Result<Option<Value>, String> {
        let q = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let config = format!(
            "url = \"{}{}\"\nheader = \"x-apikey: {}\"\nheader = \"User-Agent: waregone\"\n",
            q(&self.url),
            q(sha256),
            q(&self.key)
        );
        let mut cmd = Command::new(&self.curl);
        cmd.args([
            "-sS",
            "--max-time",
            "30",
            "-w",
            "\n%{http_code}",
            "--config",
            "-",
        ]);
        let out = run_with_timeout(cmd, Some(config.as_bytes()), Duration::from_secs(40))
            .map_err(|e| format!("VirusTotal request failed: {e}"))?;
        if !out.status.success() {
            let e = String::from_utf8_lossy(&out.stderr);
            return Err(format!("VirusTotal request failed: {}", e.trim()));
        }
        let body = &out.stdout;
        let cut = body.iter().rposition(|&b| b == b'\n').unwrap_or(0);
        let code: u32 = std::str::from_utf8(&body[(cut + 1).min(body.len())..])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        match code {
            200..=299 => serde_json::from_slice(&body[..cut])
                .map(Some)
                .map_err(|e| format!("VirusTotal request failed: {e}")),
            404 => Ok(None),
            401 | 403 => Err("VirusTotal rejected the API key".into()),
            429 => Err("VirusTotal rate limit or daily quota reached".into()),
            c => Err(format!("VirusTotal HTTP {c}")),
        }
    }

    /// The detection counts, or `None` if the hash is unknown or the lookup is off.
    /// An error turns off further lookups for this run.
    pub fn lookup(&self, sha256: &str) -> Option<VtStats> {
        let sha = sha256.to_lowercase();
        let mut st = self.state.lock().unwrap();
        if st.disabled.is_some() {
            return None;
        }
        let t = now();
        if let Some(hit) = st.cache.get(&sha).and_then(Value::as_object) {
            let found = hit.get("found").and_then(Value::as_bool).unwrap_or(false);
            let ttl = if found { TTL_FOUND } else { TTL_UNKNOWN };
            if t - hit.get("time").and_then(Value::as_f64).unwrap_or(0.0) < ttl {
                return found.then(|| stats_of(hit));
            }
        }
        let wait = self.min_interval - (t - st.last);
        if wait > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(wait));
        }
        st.last = now();
        let doc = match self.fetch(&sha) {
            Ok(d) => d,
            Err(e) => {
                st.disabled = Some(e);
                return None;
            }
        };
        let entry = match doc {
            None => json!({"found": false, "time": now()}),
            Some(doc) => {
                let stats = doc
                    .pointer("/data/attributes/last_analysis_stats")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let int = |v: &Value| v.as_i64().or_else(|| v.as_bool().map(i64::from));
                let total: i64 = stats.values().filter_map(int).sum();
                json!({
                    "found": true,
                    "time": now(),
                    "malicious": stats.get("malicious").and_then(int).unwrap_or(0),
                    "suspicious": stats.get("suspicious").and_then(int).unwrap_or(0),
                    "total": total,
                })
            }
        };
        let found = entry["found"].as_bool() == Some(true);
        let result = found.then(|| stats_of(entry.as_object().unwrap()));
        st.cache.insert(sha, entry);
        self.save(&st.cache);
        result
    }

    fn save(&self, cache: &Map<String, Value>) {
        let write = || -> std::io::Result<()> {
            if let Some(d) = self.cache_path.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = self.cache_path.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec(cache)?)?;
            std::fs::rename(&tmp, &self.cache_path)
        };
        let _ = write();
    }
}

fn stats_of(m: &Map<String, Value>) -> VtStats {
    let g = |k: &str| m.get(k).and_then(Value::as_i64).unwrap_or(0);
    VtStats {
        malicious: g("malicious"),
        suspicious: g("suspicious"),
        total: g("total"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_lines() {
        let (f, e) = parse_output(
            "/tmp/a: Eicar-Test-Signature FOUND\n/tmp/b: OK\n/tmp/c: Can't open ERROR\nstream: X.Y FOUND\0",
        );
        assert_eq!(f, vec!["Eicar-Test-Signature", "X.Y"]);
        assert_eq!(e, vec!["/tmp/c: Can't open ERROR"]);
    }

    #[test]
    fn tcp_targets() {
        assert_eq!(split_tcp("10.0.0.1:3310"), Some(("10.0.0.1".into(), 3310)));
        assert_eq!(split_tcp(":3310"), Some(("127.0.0.1".into(), 3310)));
        assert_eq!(split_tcp("x:y"), None);
    }

    #[test]
    fn vt_cache_is_used() {
        let dir = std::env::temp_dir().join(format!("wg-vt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("vt_cache.json");
        let sha = "ab".repeat(32);
        let doc = json!({ &sha: {"found": true, "time": now(), "malicious": 5, "suspicious": 1, "total": 70} });
        std::fs::write(&cache, doc.to_string()).unwrap();
        // the curl path does not exist: a cache miss would turn the lookup off
        let vt = VirusTotal::with("k".into(), API_URL.into(), cache, 4.0, dir.join("no-curl"));
        let s = vt.lookup(&sha.to_uppercase()).unwrap();
        assert_eq!((s.malicious, s.total), (5, 70));
        assert!(vt.disabled_reason().is_none());
        assert!(vt.lookup(&"cd".repeat(32)).is_none());
        assert!(vt
            .disabled_reason()
            .unwrap()
            .starts_with("VirusTotal request failed"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
