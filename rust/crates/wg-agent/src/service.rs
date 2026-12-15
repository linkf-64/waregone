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

// ---------------------------------------------------------------------------------
// The Windows service for all users (opt-in). This part is pure logic, so the unit
// tests run on every system. The code that calls the service manager is in `winsvc`.
// ---------------------------------------------------------------------------------

/// The service name that the service manager uses.
pub const SERVICE_NAME: &str = "WaregoneAgent";
/// The name in the Services list.
pub const SERVICE_DISPLAY: &str = "Waregone Agent";
/// The text in the Services list.
pub const SERVICE_DESCRIPTION: &str =
    "Waregone ransomware guard for all users. Watches the user folders and answers the Waregone app.";
/// The named pipe of the service. The pipe of a user agent has the user name in it.
pub const SYSTEM_PIPE: &str = r"\\.\pipe\waregone-service";
/// The program name of the installed copy.
pub const SERVICE_EXE: &str = "wg-agent.exe";
/// The arguments that the service manager gives to the program.
pub const SERVICE_ARGS: [&str; 1] = ["service-run"];

/// Well-known SIDs: they work on every language of Windows.
pub const SID_SYSTEM: &str = "S-1-5-18";
pub const SID_ADMINS: &str = "S-1-5-32-544";
pub const SID_USERS: &str = "S-1-5-32-545";

/// The data folder of the service: `%ProgramData%\Waregone`. Only administrators and
/// SYSTEM can write there (see [`acl_args`]).
pub fn system_home(program_data: Option<&std::ffi::OsStr>) -> PathBuf {
    let base = match program_data {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(r"C:\ProgramData"),
    };
    base.join("Waregone")
}

/// The folder for the installed program: `%ProgramFiles%\Waregone`. Only administrators
/// can write there. The service runs as SYSTEM, so its program must not be in a folder
/// that a normal user can change.
pub fn program_dir(program_files: Option<&std::ffi::OsStr>) -> PathBuf {
    let base = match program_files {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(r"C:\Program Files"),
    };
    base.join("Waregone")
}

/// The folder that holds the profiles: `%SystemDrive%\Users`.
pub fn users_dir(system_drive: Option<&std::ffi::OsStr>) -> PathBuf {
    let drive = match system_drive {
        Some(d) if !d.is_empty() => d.to_string_lossy().into_owned(),
        _ => "C:".to_string(),
    };
    PathBuf::from(format!(r"{drive}\Users"))
}

/// Profile folders that are not real users.
const SKIP_PROFILES: [&str; 6] = [
    "public",
    "default",
    "default user",
    "all users",
    "defaultapppool",
    "desktop.ini",
];

/// The folders that the service watches when `agent.json` has no `paths`: the document
/// folders of every profile in `users_dir`. A profile without such folders is skipped, so
/// the service does not watch `AppData`. The list is made when the service starts.
pub fn profile_watch_paths(users_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(users_dir) else {
        return Vec::new();
    };
    let mut profiles: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_lowercase();
            !SKIP_PROFILES.contains(&name.as_str())
                && e.file_type().map(|t| t.is_dir()).unwrap_or(false)
        })
        .map(|e| e.path())
        .collect();
    profiles.sort();
    profiles
        .iter()
        .flat_map(|p| crate::config::document_folders(p))
        .collect()
}

/// Who gets which rights on the data folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderAccess {
    /// SYSTEM and administrators: full control. Users: read and run.
    UsersRead,
    /// SYSTEM and administrators only (the quarantine vault).
    AdminOnly,
}

/// The arguments for `icacls.exe` that lock a folder. `/inheritance:r` removes the rights
/// that the folder copies from `%ProgramData%` (there, users can add files).
pub fn acl_args(dir: &Path, access: FolderAccess) -> Vec<String> {
    let mut a = vec![
        dir.display().to_string(),
        "/inheritance:r".to_string(),
        "/grant:r".to_string(),
        format!("*{SID_SYSTEM}:(OI)(CI)F"),
        "/grant:r".to_string(),
        format!("*{SID_ADMINS}:(OI)(CI)F"),
    ];
    if access == FolderAccess::UsersRead {
        a.push("/grant:r".to_string());
        a.push(format!("*{SID_USERS}:(OI)(CI)RX"));
    }
    a
}

/// The arguments for `icacls.exe` that make Administrators the owner of a fresh folder
/// (not recursive: never use `/T` here, it would follow planted hard links).
pub fn owner_args(dir: &Path) -> Vec<String> {
    vec![
        dir.display().to_string(),
        "/setowner".to_string(),
        format!("*{SID_ADMINS}"),
    ]
}

/// Where install moves an old data folder: `Waregone.old-<unix seconds>`, in the same
/// parent. A rename does not follow links, so a planted link is moved, not entered.
pub fn backup_name(dir: &Path, unix_secs: u64) -> PathBuf {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Waregone".to_string());
    dir.with_file_name(format!("{name}.old-{unix_secs}"))
}

/// `FILE_ATTRIBUTE_REPARSE_POINT`: symbolic links and junctions have it.
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub fn is_reparse(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn attrs_of(m: &std::fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes()
    }
    #[cfg(not(windows))]
    {
        let _ = m;
        0
    }
}

/// True if `dir` is a real folder: not a symbolic link, not a junction.
pub fn is_plain_dir(dir: &Path) -> bool {
    match std::fs::symlink_metadata(dir) {
        Ok(m) => m.file_type().is_dir() && !is_reparse(attrs_of(&m)),
        Err(_) => false,
    }
}

/// Open a log file for append. Refuses an existing entry that is not a plain file
/// (a symbolic link, a junction, a folder). The service runs as SYSTEM, so it must not
/// write through a link.
pub fn append_log(path: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() || is_reparse(attrs_of(&m)) => {
            return Err(std::io::Error::other(format!(
                "{} is not a plain file",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// The security descriptor (SDDL) of the service pipe.
///
/// * SYSTEM and administrators: full control.
/// * Authenticated users: read data, write data, read attributes. The mask is 0x120083,
///   the sum of `SYNCHRONIZE` (0x100000), `READ_CONTROL` (0x20000),
///   `FILE_READ_ATTRIBUTES` (0x80), `FILE_WRITE_DATA` (0x2) and `FILE_READ_DATA` (0x1).
///   It has no `FILE_CREATE_PIPE_INSTANCE` (0x4), so a user cannot make a fake pipe
///   server with the same name.
/// * Nobody else, and no anonymous or network access (the pipe also rejects remote clients).
///
/// The `P` flag stops the pipe from inheriting rights.
pub fn pipe_sddl() -> String {
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120083;;;AU)".to_string()
}

/// The access rights that a client asks for when it opens a pipe: the same as the mask
/// for authenticated users in [`pipe_sddl`]. Generic rights (`GENERIC_WRITE`) include
/// `FILE_CREATE_PIPE_INSTANCE`, so the client must ask for these exact rights.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_0083;

/// Commands that a normal user may not send to the system service. The service answers
/// `permission denied`. Stop the service with `wg-agent service stop --system`
/// (administrator) or the Services list.
pub fn system_denies(cmd: &str) -> bool {
    matches!(cmd, "stop")
}

/// A short message for a service manager error code.
pub fn scm_error_text(code: i32) -> Option<&'static str> {
    match code {
        5 => Some("access denied: start the terminal as administrator"),
        1060 => Some("the service is not installed"),
        1062 => Some("the service is not running"),
        1056 => Some("the service is already running"),
        1073 => Some("the service is already installed"),
        1072 => Some("the service is marked for deletion: wait or restart Windows"),
        _ => None,
    }
}

/// The recovery actions: restart after 5 s, 30 s and 60 s. The fail counter resets after
/// one day without a failure. Values in seconds.
pub const RESTART_DELAYS_S: [u64; 3] = [5, 30, 60];
pub const FAILURE_RESET_S: u64 = 24 * 60 * 60;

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

    #[test]
    fn system_paths() {
        use std::ffi::OsStr;
        assert_eq!(
            system_home(Some(OsStr::new(r"D:\PD"))),
            PathBuf::from(r"D:\PD").join("Waregone")
        );
        assert_eq!(
            system_home(None),
            PathBuf::from(r"C:\ProgramData").join("Waregone")
        );
        assert_eq!(
            system_home(Some(OsStr::new(""))),
            PathBuf::from(r"C:\ProgramData").join("Waregone")
        );
        assert_eq!(
            program_dir(Some(OsStr::new(r"D:\PF"))),
            PathBuf::from(r"D:\PF").join("Waregone")
        );
        assert_eq!(
            users_dir(Some(OsStr::new("E:"))),
            PathBuf::from(r"E:\Users")
        );
        assert_eq!(users_dir(None), PathBuf::from(r"C:\Users"));
    }

    #[test]
    fn profiles_are_found_and_system_profiles_skipped() {
        let d = tempfile::tempdir().unwrap();
        let u = d.path();
        for p in [
            "alice/Documents",
            "alice/Downloads",
            "alice/AppData",
            "bob/Desktop",
            "carol/AppData", // no document folders: skipped
            "Public/Documents",
            "Default/Documents",
            "All Users/Documents",
        ] {
            std::fs::create_dir_all(u.join(p)).unwrap();
        }
        std::fs::write(u.join("desktop.ini"), "x").unwrap();
        let got = profile_watch_paths(u);
        assert_eq!(
            got,
            vec![
                u.join("alice/Documents"),
                u.join("alice/Downloads"),
                u.join("bob/Desktop")
            ]
        );
        assert!(profile_watch_paths(&u.join("missing")).is_empty());
    }

    #[test]
    fn acl_text() {
        let a = acl_args(
            Path::new(r"C:\ProgramData\Waregone"),
            FolderAccess::UsersRead,
        );
        assert_eq!(a[0], r"C:\ProgramData\Waregone");
        assert!(a.contains(&"/inheritance:r".to_string()));
        assert!(a.contains(&"*S-1-5-18:(OI)(CI)F".to_string()));
        assert!(a.contains(&"*S-1-5-32-544:(OI)(CI)F".to_string()));
        assert!(a.contains(&"*S-1-5-32-545:(OI)(CI)RX".to_string()));
        let q = acl_args(Path::new("q"), FolderAccess::AdminOnly);
        assert!(!q.iter().any(|x| x.contains("S-1-5-32-545")));
    }

    #[test]
    fn pipe_rights() {
        let s = pipe_sddl();
        assert!(s.starts_with("D:P("), "no inherited rights");
        assert!(s.contains("(A;;GA;;;SY)") && s.contains("(A;;GA;;;BA)"));
        // Users: exactly the client mask, and never FILE_CREATE_PIPE_INSTANCE (0x4).
        assert!(s.contains("(A;;0x120083;;;AU)"));
        assert_eq!(PIPE_CLIENT_ACCESS, 0x120083);
        assert_eq!(PIPE_CLIENT_ACCESS & 0x4, 0);
        assert!(!s.contains(";;;WD)"), "Everyone has no rights");
        assert!(!s.contains(";;;AN)"), "anonymous has no rights");
        assert!(SYSTEM_PIPE.starts_with(r"\\.\pipe\"));
    }

    #[test]
    fn service_rules() {
        assert!(system_denies("stop"));
        assert!(!system_denies("status") && !system_denies("alerts") && !system_denies("ping"));
        assert_eq!(SERVICE_ARGS, ["service-run"]);
        assert!(scm_error_text(5).unwrap().contains("administrator"));
        assert!(scm_error_text(99999).is_none());
        assert!(RESTART_DELAYS_S.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn owner_backup_and_links() {
        let o = owner_args(Path::new(r"C:\ProgramData\Waregone"));
        assert_eq!(
            o,
            vec![r"C:\ProgramData\Waregone", "/setowner", "*S-1-5-32-544"]
        );
        assert!(
            !o.iter().any(|a| a.eq_ignore_ascii_case("/t")),
            "never recursive"
        );
        let b = backup_name(&PathBuf::from("base").join("Waregone"), 1234);
        assert_eq!(b, PathBuf::from("base").join("Waregone.old-1234"));
        assert!(is_reparse(0x410) && !is_reparse(0x10));
    }

    #[test]
    fn log_and_dir_safety() {
        let d = tempfile::tempdir().unwrap();
        assert!(is_plain_dir(d.path()));
        assert!(!is_plain_dir(&d.path().join("missing")));
        let f = d.path().join("events.log");
        {
            use std::io::Write;
            writeln!(append_log(&f).unwrap(), "a").unwrap();
            writeln!(append_log(&f).unwrap(), "b").unwrap();
        }
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "a\nb\n");
        // A folder is not a log file.
        assert!(append_log(d.path()).is_err());
        #[cfg(unix)]
        {
            let target = d.path().join("target");
            std::fs::write(&target, "x").unwrap();
            let link = d.path().join("link.log");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(append_log(&link).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "x");
            let dl = d.path().join("dirlink");
            std::os::unix::fs::symlink(d.path(), &dl).unwrap();
            assert!(!is_plain_dir(&dl));
        }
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
