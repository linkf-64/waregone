//! The systemd user unit for the agent.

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
}
