//! Start at login: the systemd user unit (Linux) or the per-user `Run` registry value
//! (Windows). Both run the agent as the user, without administrator rights.

use std::path::{Path, PathBuf};

pub const UNIT_NAME: &str = "wg-agent.service";

/// `~/.config/systemd/user/wg-agent.service` (or `$XDG_CONFIG_HOME/systemd/user/...`).
pub fn unit_path() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
    };
    Some(base.join("systemd").join("user").join(UNIT_NAME))
}

fn quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c))
    {
        s.into_owned()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// The unit text. The agent runs as the user (no root), restarts after a crash, and
/// logs to the journal (`journalctl --user -u wg-agent`).
pub fn systemd_unit(exe: &Path) -> String {
    format!(
        "[Unit]\n\
Description=Waregone agent (ransomware guard)\n\
After=default.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exe} run\n\
Restart=on-failure\n\
RestartSec=5\n\
# The agent stops the guard and removes its canary files on SIGTERM.\n\
KillSignal=SIGTERM\n\
TimeoutStopSec=20\n\
Nice=5\n\
NoNewPrivileges=true\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        exe = quote(exe),
    )
}

/// The `Run` key of the current user: Windows starts its values at each login.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// The value name under [`RUN_KEY`].
pub const RUN_VALUE: &str = "WaregoneAgent";
/// The program for the login start: the agent without a console window.
pub const WINDOWLESS_EXE: &str = if cfg!(windows) {
    "wg-agentw.exe"
} else {
    "wg-agentw"
};

/// The command line in the `Run` value: `"<dir>\wg-agentw.exe" run`.
pub fn run_command(exe: &Path) -> String {
    format!("\"{}\" run", exe.display())
}

#[cfg(windows)]
pub use registry::{delete_run_value, run_value, set_run_value};

#[cfg(windows)]
mod registry {
    use super::RUN_KEY;
    use std::io;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn err(code: u32) -> io::Error {
        io::Error::from_raw_os_error(code as i32)
    }

    /// The text of a value under the user's `Run` key, or None if it does not exist.
    pub fn run_value(name: &str) -> io::Result<Option<String>> {
        let (key, name) = (wide(RUN_KEY), wide(name));
        let mut size: u32 = 0;
        // SAFETY: valid NUL-terminated strings; a null buffer asks for the size.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: buf has `size` bytes.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(err(rc));
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(Some(String::from_utf16_lossy(&buf[..n])))
    }

    /// Write (or replace) a value under the user's `Run` key.
    pub fn set_run_value(name: &str, command: &str) -> io::Result<()> {
        let (key, name, data) = (wide(RUN_KEY), wide(name), wide(command));
        // SAFETY: valid strings; data length in bytes includes the NUL.
        let rc = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(err(rc))
        }
    }

    /// Remove a value. Ok(false) if it did not exist.
    pub fn delete_run_value(name: &str) -> io::Result<bool> {
        let (key, name) = (wide(RUN_KEY), wide(name));
        // SAFETY: valid NUL-terminated strings.
        let rc = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) };
        match rc {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            _ => Err(err(rc)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_text() {
        let u = systemd_unit(Path::new("/home/u/.local/bin/wg-agent"));
        assert!(u.contains("ExecStart=/home/u/.local/bin/wg-agent run\n"));
        assert!(u.contains("Restart=on-failure"));
        assert!(u.contains("WantedBy=default.target"));
        let q = systemd_unit(Path::new("/opt/my apps/wg-agent"));
        assert!(q.contains("ExecStart=\"/opt/my apps/wg-agent\" run"));
    }

    #[test]
    fn run_command_quotes_the_path() {
        let c = run_command(Path::new(r"C:\Program Files\Waregone\wg-agentw.exe"));
        assert_eq!(c, r#""C:\Program Files\Waregone\wg-agentw.exe" run"#);
    }

    #[cfg(windows)]
    #[test]
    fn run_value_round_trip() {
        // A test value name: the real "WaregoneAgent" value is never touched.
        let name = format!("WaregoneAgentTest{}", std::process::id());
        assert_eq!(run_value(&name).unwrap(), None);
        set_run_value(&name, r#""C:\x y\wg-agentw.exe" run"#).unwrap();
        assert_eq!(
            run_value(&name).unwrap().as_deref(),
            Some(r#""C:\x y\wg-agentw.exe" run"#)
        );
        assert!(delete_run_value(&name).unwrap());
        assert!(!delete_run_value(&name).unwrap());
        assert_eq!(run_value(&name).unwrap(), None);
    }
}
