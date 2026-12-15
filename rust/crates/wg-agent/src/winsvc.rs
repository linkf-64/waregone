//! The Windows service for all users: install, uninstall, start, stop, status, and the
//! entry point that the service manager calls (`wg-agent service-run`).
//!
//! The pure parts (paths, ACL text, rules) are in [`crate::service`] and have unit tests
//! on every system. This file talks to the service manager, so only Windows builds it.
//!
//! Install is all or nothing: the first step opens the service manager with the right to
//! create services. A user without administrator rights fails there, before the program
//! changes anything. If a later step fails, the program undoes the earlier steps.

use crate::service::{
    acl_args, append_log, backup_name, is_plain_dir, owner_args, profile_watch_paths, program_dir,
    scm_error_text, system_home, users_dir, FolderAccess, FAILURE_RESET_S, RESTART_DELAYS_S,
    SERVICE_ARGS, SERVICE_DESCRIPTION, SERVICE_DISPLAY, SERVICE_EXE, SERVICE_NAME,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

/// The error text of a service manager call. It names the Windows error code.
fn scm_err(what: &str, e: windows_service::Error) -> String {
    if let windows_service::Error::Winapi(io) = &e {
        if let Some(code) = io.raw_os_error() {
            return match scm_error_text(code) {
                Some(t) => format!("{what}: {t} (error {code})"),
                None => format!("{what}: {io}"),
            };
        }
    }
    format!("{what}: {e}")
}

/// True if the error means "the service does not exist" (error 1060).
fn is_not_installed(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(1060))
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| scm_err("cannot open the service manager", e))
}

fn env_path(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// The data folder of the service (`%ProgramData%\Waregone`).
pub fn data_dir() -> PathBuf {
    system_home(env_path("ProgramData").as_deref())
}

/// The folder of the installed program (`%ProgramFiles%\Waregone`).
pub fn install_dir() -> PathBuf {
    program_dir(env_path("ProgramFiles").as_deref())
}

fn wait_for(service: &Service, want: ServiceState, secs: u64) -> Result<(), String> {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        let st = service
            .query_status()
            .map_err(|e| scm_err("cannot query the service", e))?;
        if st.current_state == want {
            return Ok(());
        }
        if Instant::now() > end {
            return Err(format!(
                "timeout: the service is {:?}, not {want:?}",
                st.current_state
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn icacls(dir: &Path, access: FolderAccess) -> Result<(), String> {
    icacls_args(acl_args(dir, access))
}

fn icacls_args(args: Vec<String>) -> Result<(), String> {
    let root = env_path("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
    let exe = PathBuf::from(root).join("System32").join("icacls.exe");
    let out = std::process::Command::new(&exe)
        .args(&args)
        .output()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "icacls {}: {}",
            args.first().map(String::as_str).unwrap_or(""),
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}

/// What `install` made, so that it can undo it.
#[derive(Default)]
struct Undo {
    service: Option<Service>,
    exe: Option<PathBuf>,
    dirs: Vec<PathBuf>,
    /// An old data folder that install moved away: (where it is now, where it was).
    renamed: Option<(PathBuf, PathBuf)>,
}

impl Undo {
    fn rollback(self) {
        if let Some(s) = self.service {
            if s.query_status()
                .map(|st| st.current_state != ServiceState::Stopped)
                .unwrap_or(false)
            {
                let _ = s.stop();
                let _ = wait_for(&s, ServiceState::Stopped, 15);
            }
            let _ = s.delete();
        }
        if let Some(e) = self.exe {
            let _ = std::fs::remove_file(e);
        }
        for d in self.dirs.iter().rev() {
            let _ = std::fs::remove_dir_all(d);
        }
        // Put the old data folder back (a rename: it does not follow links).
        if let Some((moved, orig)) = self.renamed {
            let _ = std::fs::rename(moved, orig);
        }
    }
}

fn make_dir(d: &Path, undo: &mut Undo) -> Result<(), String> {
    if !d.exists() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        undo.dirs.push(d.to_path_buf());
    }
    Ok(())
}

/// Make a new, empty data folder. A user can create `%ProgramData%\Waregone` before the
/// install, and then owns it (and could plant links in it). So an existing folder is never
/// reused: it is renamed to `Waregone.old-<time>` (a rename does not follow links), and a
/// fresh folder is made, locked, and only then used.
fn fresh_data_dir(data: &Path, undo: &mut Undo) -> Result<(), String> {
    if std::fs::symlink_metadata(data).is_ok() {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let moved = backup_name(data, secs);
        std::fs::rename(data, &moved)
            .map_err(|e| format!("cannot move the old folder {} away: {e}", data.display()))?;
        println!(
            "The old folder {} is moved to {}. Check it, then delete it.",
            data.display(),
            moved.display()
        );
        undo.renamed = Some((moved, data.to_path_buf()));
    }
    std::fs::create_dir(data).map_err(|e| format!("{}: {e}", data.display()))?;
    undo.dirs.push(data.to_path_buf());
    Ok(())
}

fn do_install(mgr: &ServiceManager, undo: &mut Undo) -> Result<(), String> {
    let src = std::env::current_exe().map_err(|e| e.to_string())?;
    let (pdir, data) = (install_dir(), data_dir());
    let dest = pdir.join(SERVICE_EXE);

    // The service runs as SYSTEM: copy the program to a folder that only administrators
    // can write, so that no user can replace it.
    make_dir(&pdir, undo)?;
    std::fs::copy(&src, &dest).map_err(|e| format!("copy to {}: {e}", dest.display()))?;
    undo.exe = Some(dest.clone());

    let quarantine = data.join("quarantine");
    fresh_data_dir(&data, undo)?;
    icacls_args(owner_args(&data))?;
    icacls(&data, FolderAccess::UsersRead)?;
    // Before the lock, the new folder had the rights of %ProgramData%, where users can
    // add files. Make sure that nobody put a file or a link in it in that short time.
    let planted = std::fs::read_dir(&data)
        .map_err(|e| format!("{}: {e}", data.display()))?
        .next()
        .is_some();
    if planted {
        return Err(format!(
            "{} is not empty after the lock. Another user changed it during the install.",
            data.display()
        ));
    }
    std::fs::create_dir(&quarantine).map_err(|e| format!("{}: {e}", quarantine.display()))?;
    icacls(&quarantine, FolderAccess::AdminOnly)?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: dest,
        launch_arguments: SERVICE_ARGS.iter().map(OsString::from).collect(),
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = mgr
        .create_service(&info, ServiceAccess::ALL_ACCESS)
        .map_err(|e| scm_err("cannot create the service", e))?;
    undo.service = Some(service);
    let service = undo.service.as_ref().expect("just set");

    service
        .set_description(SERVICE_DESCRIPTION)
        .map_err(|e| scm_err("cannot set the description", e))?;
    let actions = RESTART_DELAYS_S
        .iter()
        .map(|s| ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(*s),
        })
        .collect();
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(FAILURE_RESET_S)),
            reboot_msg: None,
            command: None,
            actions: Some(actions),
        })
        .map_err(|e| scm_err("cannot set the recovery actions", e))?;
    // Also restart after a stop with an error code, not only after a crash.
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| scm_err("cannot set the recovery actions", e))?;

    service
        .start::<OsString>(&[])
        .map_err(|e| scm_err("cannot start the service", e))?;
    wait_for(service, ServiceState::Running, 30)
}

/// Install the service, start it, and wait until it runs. All or nothing.
pub fn install() -> Result<(), String> {
    // The administrator check: a normal user fails here (error 5), before any change.
    let mgr = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(_) => {
            return Err(
                "the service is already installed: run `wg-agent service uninstall --system` first"
                    .into(),
            )
        }
        Err(e) if is_not_installed(&e) => {}
        Err(e) => return Err(scm_err("cannot look for the service", e)),
    }
    let mut undo = Undo::default();
    match do_install(&mgr, &mut undo) {
        Ok(()) => {
            println!("The service {SERVICE_NAME} is installed and runs.");
            println!("Program: {}", install_dir().join(SERVICE_EXE).display());
            println!("Data, settings, log: {}", data_dir().display());
            println!("It starts at each boot and restarts after a failure.");
            Ok(())
        }
        Err(e) => {
            undo.rollback();
            Err(format!("{e} (nothing was installed)"))
        }
    }
}

/// Stop and remove the service and the installed program. The data folder stays.
pub fn uninstall() -> Result<(), String> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    let service = match mgr.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(s) => s,
        Err(e) if is_not_installed(&e) => {
            println!("The service is not installed.");
            return Ok(());
        }
        Err(e) => return Err(scm_err("cannot open the service", e)),
    };
    let st = service
        .query_status()
        .map_err(|e| scm_err("cannot query the service", e))?;
    if st.current_state != ServiceState::Stopped {
        // A service that is already stopping gives an error: the wait below handles it.
        let _ = service.stop();
        wait_for(&service, ServiceState::Stopped, 30)?;
    }
    service
        .delete()
        .map_err(|e| scm_err("cannot delete the service", e))?;
    drop(service);
    let exe = install_dir().join(SERVICE_EXE);
    for _ in 0..10 {
        match std::fs::remove_file(&exe) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
    let _ = std::fs::remove_dir(install_dir());
    println!("The service is removed.");
    println!("Settings and log stay in {}.", data_dir().display());
    Ok(())
}

fn open(access: ServiceAccess) -> Result<Service, String> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    mgr.open_service(SERVICE_NAME, access)
        .map_err(|e| scm_err("cannot open the service", e))
}

pub fn start() -> Result<(), String> {
    let s = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    s.start::<OsString>(&[])
        .map_err(|e| scm_err("cannot start the service", e))?;
    wait_for(&s, ServiceState::Running, 30)?;
    println!("The service runs.");
    Ok(())
}

pub fn stop() -> Result<(), String> {
    let s = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    s.stop()
        .map_err(|e| scm_err("cannot stop the service", e))?;
    wait_for(&s, ServiceState::Stopped, 30)?;
    println!("The service is stopped.");
    Ok(())
}

/// The state of the service, or None if it is not installed.
pub fn state() -> Result<Option<ServiceState>, String> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(s) => Ok(Some(
            s.query_status()
                .map_err(|e| scm_err("cannot query the service", e))?
                .current_state,
        )),
        Err(e) if is_not_installed(&e) => Ok(None),
        Err(e) => Err(scm_err("cannot open the service", e)),
    }
}

// ---- the service itself ----------------------------------------------------------

define_windows_service!(ffi_service_main, service_main);

/// `wg-agent service-run`: hand control to the service manager. It returns when the
/// service has stopped. Run from a terminal, it fails with error 1063.
pub fn run_dispatcher() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| match &e {
        windows_service::Error::Winapi(io) if io.raw_os_error() == Some(1063) => {
            "this command is for the service manager: use `wg-agent service install --system`"
                .to_string()
        }
        _ => scm_err("cannot start the service dispatcher", e),
    })
}

fn log_line(msg: &str) {
    use std::io::Write;
    let dir = data_dir();
    // Never write into a folder that is a link: the service runs as SYSTEM.
    if !is_plain_dir(&dir) {
        return;
    }
    if let Ok(mut f) = append_log(&dir.join("service.log")) {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "{t} {msg}");
    }
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        log_line(&e);
    }
}

fn status(
    state: ServiceState,
    accept: ServiceControlAccept,
    exit: ServiceExitCode,
    wait: u64,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: exit,
        checkpoint: 0,
        wait_hint: Duration::from_secs(wait),
        process_id: None,
    }
}

fn run_service() -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_h = stop.clone();
    // Stop and Shutdown use the same path as Ctrl+C and SIGTERM in `wg-agent run`: set the
    // flag, and `agent::run` stops the guard and removes the canary files.
    let handle = service_control_handler::register(SERVICE_NAME, move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop_h.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| scm_err("cannot register the service handler", e))?;
    let none = ServiceControlAccept::empty();
    let set = |st: ServiceStatus| {
        let _ = handle.set_service_status(st);
    };
    set(status(
        ServiceState::StartPending,
        none,
        ServiceExitCode::NO_ERROR,
        20,
    ));

    let finish = |r: Result<(), String>| -> Result<(), String> {
        let (code, out) = match &r {
            Ok(()) => (ServiceExitCode::NO_ERROR, Ok(())),
            Err(e) => (ServiceExitCode::ServiceSpecific(1), Err(e.clone())),
        };
        set(status(ServiceState::Stopped, none, code, 0));
        out
    };

    // The service runs as SYSTEM: its home folder is the data folder, not a profile.
    // The folder must exist (install makes it) and must be a real folder, not a link.
    let home = data_dir();
    if !is_plain_dir(&home) {
        return finish(Err(format!(
            "{} is missing, or is a link: the service does not run. Reinstall it.",
            home.display()
        )));
    }
    std::env::set_var("WAREGONE_HOME", &home);
    let mut config = match crate::config::AgentConfig::load(&crate::config::AgentConfig::file()) {
        Ok(c) => c,
        Err(e) => return finish(Err(e)),
    };
    if config.paths.is_empty() {
        config.paths = profile_watch_paths(&users_dir(env_path("SystemDrive").as_deref()));
        if config.paths.is_empty() {
            return finish(Err(
                "no folders to watch: no user profile has document folders. Set paths in agent.json"
                    .into(),
            ));
        }
    }

    // One helper thread reports Running when the agent answers, and StopPending when a
    // stop request arrives.
    let done = Arc::new(AtomicBool::new(false));
    let (done_h, stop_w) = (done.clone(), stop.clone());
    let helper = std::thread::spawn(move || {
        let ping = serde_json::json!({"cmd": "ping"});
        let sock = crate::ipc::system_socket_path();
        let end = Instant::now() + Duration::from_secs(20);
        while !done_h.load(Ordering::SeqCst) && Instant::now() < end {
            if crate::ipc::request(&sock, &ping).is_ok() {
                let acc = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
                let _ = handle.set_service_status(status(
                    ServiceState::Running,
                    acc,
                    ServiceExitCode::NO_ERROR,
                    0,
                ));
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        while !done_h.load(Ordering::SeqCst) {
            if stop_w.load(Ordering::SeqCst) {
                let _ = handle.set_service_status(status(
                    ServiceState::StopPending,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::NO_ERROR,
                    20,
                ));
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });

    let r = crate::agent::run(crate::agent::RunOptions {
        config,
        socket: crate::ipc::system_socket_path(),
        print: false,
        stop,
        system: true,
    });
    done.store(true, Ordering::SeqCst);
    let _ = helper.join();
    finish(r)
}
