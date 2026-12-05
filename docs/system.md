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

| Sign | Example |
|---|---|
| Windows system file name outside the Windows folder | `C:\Users\bob\AppData\svchost.exe` |
| Look-alike name (letters, digits, Cyrillic letters, one-letter typos) | `svch0st.exe`, `scvhost.exe`, `isass.exe` |
| Popular app name outside its install folder | `Downloads\chrome.exe` |
| Version information claims a big vendor, but the file name is different and there is no signature | "Microsoft Corporation notepad.exe" in `invoice.exe` |
| System file name with a different vendor in the version information | `lsass.exe` from "Acme" |
| Right-to-left override character in the name | `invoice‮gpj.exe` shows as `invoiceexe.jpg` |
| Extension hidden behind many spaces | `photo.jpg          .exe` |

### Running processes (live)

| Platform | Sign |
|---|---|
| Windows | System process name (svchost, lsass, services ...) that runs from the wrong folder |
| Windows | Wrong parent process (for example, lsass.exe that wininit.exe did not start) |
| Windows | More than one copy of a single-instance process (lsass.exe, services.exe) |
| Windows | Look-alike name, or popular app name outside its install folder |
| Linux | Fake kernel thread: a name such as `[kworker/0:1]`, but a normal process with a program file |
| Linux | Daemon name (sshd, systemd, cron ...) with a program outside the system folders |
| Linux | Program in `/tmp`, `/var/tmp` or `/dev/shm`, a deleted program file, or a memory-only (memfd) program |

Waregone allows known normal cases: AppImage mounts, `runc` (containers) and programs
that were updated while they ran.

## Malware that hides from Task Manager (anti-monitoring)

Some cryptominers and remote-access tools check the process list. While Task Manager,
Process Explorer, htop or a similar tool runs, they pause or exit.

### File scanner (static)

- A program that contains 2 or more names of process-monitor tools is "suspicious". With 4 or more names, the score is higher.
- A program that looks for the Task Manager window (`TaskManagerWindow` class) gets more points.
- Shell scripts get points only when they also check the process list (`pgrep`, `pidof`, `ps`, `/proc`). An installer script that only installs htop is not flagged.

### Decoy test (live, `--probe`)

The decoy test does these steps in each cycle:

1. It measures the CPU use of each process.
2. It starts harmless decoy processes with monitor names. On Linux, a decoy is `sleep` with the name `htop`, `top`, `btop` and others. On Windows, a decoy is a copy of `ping.exe` with the name `Taskmgr.exe`, `procexp64.exe` and others.
3. It measures the CPU use again.
4. It stops the decoys and measures a third time.

Waregone reports a process that drops to a quarter of its CPU use (or stops) while the
decoys run, and recovers after they stop, in every cycle. It also reports a process that
exits while the decoys run and starts again after they stop.

The decoys do nothing. Waregone stops and deletes them at the end.

Limits:

- The decoy test finds malware that checks process names. It does not find malware that looks for the Task Manager window, user input or a debugger.
- Without root or Administrator rights, it watches only your own processes.

## API

```python
from waregone.system import run_checks
report = run_checks(kernel=True, processes=True, ports=False, probe=False)
for f in report.flagged:            # SystemFinding: category, severity, title, detail, pid, path
    print(f.severity, f.title)
```
