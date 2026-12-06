# System check: rootkits, programs that pose as other apps, malware that hides from Task Manager

The system check examines the running computer. The file scanner examines files. The
system check finds three types of threat:

| Layer | Finds | How |
|---|---|---|
| Kernel integrity | Rootkits that hide processes, kernel modules, drivers or network ports | Cross-view: Waregone asks the kernel in two different ways and compares the answers |
| Masquerade | Programs that pose as a system file or a popular app | Name, path, parent process, look-alike names, version information |
| Anti-monitoring | Malware that pauses or exits while Task Manager, Process Explorer or htop is open | Static: lists of monitor names in a file. Live: a decoy test |

## Run the check

1. Open a terminal.
2. Run the check:
   ```bash
   waregone system
   ```
3. For complete results, run it as root (Linux) or from an Administrator terminal (Windows):
   ```bash
   sudo .venv/bin/waregone system --ports
   ```
4. To run the decoy test also, add `--probe`. The test takes about 30 seconds.

In the desktop app, open **System check** and click **Run system check**.

| Option | Effect |
|---|---|
| `--no-kernel` | Do not run the kernel checks |
| `--no-processes` | Do not run the masquerade checks on running processes |
| `--ports` | Also look for hidden TCP ports (Linux) |
| `--probe` | Run the decoy test |
| `--probe-seconds N`, `--probe-cycles N` | Length of each decoy phase (default 5 s) and number of cycles (default 2) |
| `--info` | Also show information-only results |
| `--json` | JSON output |

The exit code is 1 when Waregone finds a suspicious or malicious result, else 0.

## Kernel integrity (rootkits)

### Linux

| Check | Views that Waregone compares |
|---|---|
| Hidden processes | The `/proc` listing, `kill(pid, 0)` and `stat(/proc/PID)` for every PID up to `pid_max` |
| Hidden kernel modules | `/proc/modules`, `/sys/module` and `/proc/kallsyms` |
| Hidden TCP ports (`--ports`) | `/proc/net/tcp(6)` and `bind()` on every port |
| Kernel taint | The flags in `/proc/sys/kernel/tainted` and the modules that cause them (information only) |
| Preload hooks | `/etc/ld.so.preload` and `LD_PRELOAD` in process environments |
| eBPF programs | Tracing-type programs from `bpftool` (needs root, information only) |

Waregone ignores threads and processes that start during the check. It also ignores
other users' processes when `/proc` uses `hidepid`.

### Windows

| Check | Views that Waregone compares |
|---|---|
| Hidden processes | The process list and `OpenProcess` on every possible PID |
| Kernel drivers | The running drivers (`Win32_SystemDriver`). Waregone reports drivers that load from a user, temporary or unusual folder |
| Vulnerable drivers (BYOVD) | The SHA-256 of each running driver and the LOLDrivers list |

Attackers load a genuine but vulnerable driver ("bring your own vulnerable driver") to stop
security software. To get the LOLDrivers list, do this step:

1. Run `waregone update`. This writes `$WAREGONE_HOME/signatures/vulnerable_drivers.txt`.

The file scanner also uses this list. A known vulnerable driver file is "suspicious". A
known malicious driver file is "malicious".

### Limits

WARNING: The kernel checks run in user mode. A rootkit that controls the kernel completely
can hide from all of them at the same time. A clean result lowers the risk. It is not proof.
For certainty, start the computer from a trusted boot medium and examine the disk offline.

- Without root or Administrator rights, the checks are incomplete. Waregone tells you this in a note.
- The Windows checks are written for Windows, but they are tested only with mocked data.
- Hidden UDP ports and hidden files are not checked.

## Programs that pose as other apps (masquerade)

### File scanner (static)

- A program that contains 2 or more names of process-monitor tools is "suspicious". With 4 or more names, the score is higher.
- A program that looks for the Task Manager window (`TaskManagerWindow` class) gets more points.
- Shell scripts get points only when they also check the process list (`pgrep`, `pidof`, `ps`, `/proc`). An installer script that only installs htop is not flagged.

Window checks in Windows programs (PE files). One API or one string alone gives no points. Points come from a combination.

| Signal | Points |
|---|---|
| `FindWindow*` import and a monitor window class (`TaskManagerWindow`, `PROCEXPL`, `OLLYDBG`) | 20 |
| `FindWindow*` or `EnumWindows` and 2 monitor titles (3 or more titles: 20) | 15 |
| `EnumWindows`, `GetWindowText*` or `GetClassName*`, and a monitor title | 15 |
| `GetForegroundWindow`, `GetWindowText*`, and a monitor title | 10 |
| `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` or 2 debugger APIs, and monitor names, titles or classes (anti-analysis) | 15 |

The titles are "Task Manager", "Process Explorer", "Process Hacker", "System Informer" and "Resource Monitor". Waregone finds them as ASCII and as UTF-16 text. The class `MainWindowClassName` counts only together with the title "Process Hacker" or "System Informer".

A program that only imports `FindWindowW` for a normal window, or only calls `IsDebuggerPresent`, gets no points.

### Decoy test (live, `--probe`)

The decoy test does these steps in each cycle:

1. It measures the CPU use of each process.
2. It starts harmless decoys. The decoys are processes with monitor names and, by default, windows with monitor classes and titles.
3. It measures the CPU use again.
4. It stops the decoys and measures a third time.

Decoy processes: on Linux, a decoy is `sleep` with the name `htop`, `top`, `btop` and others. On Windows, a decoy is a copy of `ping.exe` with the name `Taskmgr.exe`, `procexp64.exe` and others.

Decoy windows (`waregone/system/decoywin.py`):

- Windows: Waregone makes real top-level windows with `RegisterClassExW` and `CreateWindowExW` (ctypes only). A thread runs the message loop. At the end, Waregone calls `DestroyWindow` and `UnregisterClassW`.
- The classes and titles are `TaskManagerWindow` / "Task Manager", `PROCEXPL` / "Process Explorer", `MainWindowClassName` / "Process Hacker" and "System Informer", and `ResMon` / "Resource Monitor".
- By default the windows are hidden. `FindWindow` finds hidden windows. With `visible_windows=True`, the windows are shown, but small, minimized and off-screen. Use this for malware that checks `IsWindowVisible`.
- The windows belong to the Waregone process. A check of the window owner shows `python.exe`, not `Taskmgr.exe`. With `host="process"`, a helper process (`python -I -m waregone.system.decoywin --class TaskManagerWindow --title "Task Manager"`) owns the windows. This helper is also named `python`. Decoy processes and decoy windows run at the same time, so malware that checks both is triggered.
- Linux: Waregone makes an X11 window with the WM_CLASS and title of `gnome-system-monitor`, `plasma-systemmonitor` or `ksysguard`. It needs PySide6 and an X11 display (XWayland is enough). Without a display, or on Wayland without XWayland, Waregone skips the windows and writes a note. Linux malware rarely checks windows.

Waregone reports a process that drops to a quarter of its CPU use (or stops) while the
decoys run, and recovers after they stop, in every cycle. It also reports a process that
exits while the decoys run and starts again after they stop. This applies to decoy windows too.

Split mode (`split=True`): Waregone runs one phase with only decoy processes and one phase with only decoy windows. The report then says "hides when a process named Taskmgr.exe runs" or "hides when a Task Manager window exists". Split mode takes about 5 * seconds * cycles. The normal mode takes about 3 * seconds * cycles.

The decoys do nothing. Waregone stops and deletes them at the end. It also does this after an error or Ctrl+C. The helper process stops when its input closes, also when the parent process dies.

Limits:

- The decoy test does not find malware that looks for user input or a debugger.
- Without root or Administrator rights, it watches only your own processes.
- The class `PROCEXPL` and `TaskManagerWindow` are well known. The classes for Process Hacker, System Informer and Resource Monitor come from memory and are not verified. A real tool can use another class name in a new version.
- Malware can check that a window belongs to the real `Taskmgr.exe` process, or can check the window size and position. Decoy windows do not pass this check.
- The Windows code is UNTESTED on real Windows. The tests use a fake `user32` object. The Linux window helper is tested only with the Qt `offscreen` platform.

## API

```python
from waregone.system import run_checks
report = run_checks(kernel=True, processes=True, ports=False, probe=False)
for f in report.flagged:            # SystemFinding: category, severity, title, detail, pid, path
    print(f.severity, f.title)
```
