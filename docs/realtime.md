# Real-time protection

Waregone can watch folders while you work. It finds malware files and finds ransomware that starts to encrypt your files.

## Install

1. Run `pip install -e ".[realtime]"`.
2. Run `waregone watch --help` to make sure the command works.

The extra `realtime` installs `watchdog` and `psutil`.

## Start the monitor

```
waregone watch PATH [PATH ...] [--response alert|suspend|kill] [--no-canaries] [--quarantine] [--threshold N]
```

1. Choose the folders to watch. Waregone watches all sub-folders.
2. Run the command.
3. Press Ctrl+C to stop.

Waregone prints each event. It also adds one JSON line per event to `$WAREGONE_HOME/events.log`. The default for `WAREGONE_HOME` is `~/.waregone`.

| Option | Meaning |
|---|---|
| `--response` | What to do with the process that causes an event. Default: `alert`. |
| `--no-canaries` | Do not create decoy files. |
| `--quarantine` | Move malicious files into the quarantine vault. |
| `--threshold N` | Score that starts a mass-encryption alert. Default: 100. |
| `--print-service` | Print an autostart file. Waregone does not install it. |

## What the monitor finds

| Event kind | Meaning |
|---|---|
| `malware` | A new or changed file got the verdict "malicious" from the scanner. |
| `mass_encryption` | Many files change in a way that looks like ransomware. |
| `canary_touched` | A decoy file changed, moved or went away. This is the strongest signal. |
| `info`, `error` | Status messages. |

The `action` field of an event has one of these values: `alerted`, `quarantined`, `process_suspended`, `process_killed`.

### Malware files

1. The monitor waits until a file is quiet for 0.5 seconds.
2. The monitor scans the file. It skips files larger than 50 MiB.
3. If the verdict is "malicious", the monitor sends an event.
4. With `--quarantine`, the monitor also moves the file to the vault.

Waregone never runs the file.

### Mass encryption

The detector gives points to the events in a 10-second window. An alert starts at 100 points.

| Signal | Points |
|---|---|
| A file is changed (maximum 30 in total) | 0.5 each |
| A file has very high entropy (more than 7.5 bits per byte) but its extension or magic bytes say it is a normal document | 10 each |
| A file gets a new, unknown extension that at least 5 files share | 5 each |
| A file looks like a ransom note (for example `HOW_TO_DECRYPT.txt`) | 15 |
| A note file also contains ransom words | 40 |

Normal work does not start an alert:

* Text edits have low entropy.
* A `.zip`, `.docx` or `.png` file with correct magic bytes is not suspicious, also if it has high entropy.
* A rename from `.crdownload` or `.part` to `.zip` is not counted.
* A file named `README.txt` is not a ransom note, unless it has ransom words.
* Plain changes alone can never reach 100 points.

After an alert, the detector waits 30 seconds before it alerts again.

### Canary files

The monitor creates two decoy files in each watched folder:

* `!000_waregone_canary.docx`
* `~zzz_waregone_canary.pdf`

The names sort first and last. Ransomware that goes through files in name order touches them early. On Windows, the files are hidden. On Linux, they are not hidden, because a hidden name would change the sort order.

Any change, rename or delete of a canary file gives a `canary_touched` event.

`Monitor.stop()` removes the canaries it made. The monitor keeps a list in `$WAREGONE_HOME/canaries.json`. After a crash, the next start removes old canaries from this list. It keeps a file if its content changed.

WARNING: Do not edit or open canary files in an editor that saves them. This gives a false alert.

## Process response

Default is `alert`. Waregone does not stop any process unless you ask.

WARNING: `suspend` and `kill` can stop a program that you need. Use them only if you accept this risk.

| Value | Action |
|---|---|
| `alert` | Report only. |
| `suspend` | Freeze the process. You can continue it later. Prefer this value. |
| `kill` | Freeze the process, then end it. Unsaved data of that process is lost. |

Waregone acts only on `mass_encryption` and `canary_touched` events. It never acts on these processes:

* PID 0 and PID 1.
* The Waregone process and all its parent processes.
* Windows: System, smss.exe, csrss.exe, wininit.exe, winlogon.exe, services.exe, lsass.exe, svchost.exe, explorer.exe.
* Linux: init, systemd, kthreadd, sshd, Xorg, Xwayland, gnome-shell, kwin, plasmashell, dbus-daemon.

Waregone also does not act if more than 3 processes match. It does not act on a process that it found only as the top writer.

## Process attribution and its limits

Waregone tries to find the process that caused the event. It uses `psutil`. It does not need root.

1. It looks for processes that have the affected file open.
2. If there is none, it looks for processes that have a writable file in the watched folder open.
3. If there is still none, it reports the process with the most written data in a short sample. This result is marked "low confidence". Waregone never acts on it.

Known limits:

* A process that opens, writes and closes a file fast can be missed.
* Without administrator rights, Waregone cannot see processes of other users.
* On Windows, the list of open files is less complete than on Linux.
* Exact attribution needs fanotify (Linux) or ETW (Windows) with administrator rights. Waregone does not use them.
* Ransomware that keeps the file header and changes only the body is not found by the entropy signal. The rename signal, the ransom note signal and the canary files can still find it.

## Start at logon

Waregone only prints the files. You must install them yourself.

Linux (systemd user unit):

1. Run `waregone watch ~/Documents --print-service > waregone-watch.service`.
2. Read the file. Make sure it is correct.
3. Copy it to `~/.config/systemd/user/`.
4. Run `systemctl --user daemon-reload`.
5. Run `systemctl --user enable --now waregone-watch.service`.

Windows (Task Scheduler):

1. Run `waregone watch C:\Users\me\Documents --print-service > waregone-watch.xml`.
2. Read the file. Make sure it is correct.
3. Run `schtasks /Create /TN WaregoneWatch /XML waregone-watch.xml`.

Use `--service-format systemd` or `--service-format windows` to choose the format. Options such as `--response` are copied into the service file.

## Use from Python

```python
from pathlib import Path
from waregone.realtime import Monitor, Event
from waregone.scanner import Scanner

m = Monitor([Path("~/Documents").expanduser()], on_event=print, scanner=Scanner())
m.start()   # does not block
...
m.stop()    # removes the canaries
```

The function `on_event` runs in a background thread. A GUI must pass the event to its own thread.
