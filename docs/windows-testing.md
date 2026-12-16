# Windows testing

Waregone was written on Linux. GitHub runs this self-test as Administrator on Windows Server
2022 and 2025. No one has tested Waregone on a normal Windows PC yet.
This page tells you how to test Waregone on a real Windows 10 or Windows 11 PC.
The test is safe. It uses only the EICAR test string and random data in a temporary folder.
It does not install a service, a task or a driver. It does not change system settings.

## Before you start

- You need Python 3.10, 3.11 or 3.12. Python 3.13 is not tested.
- You need the Waregone folder on the PC (copy it or use `git clone`).
- You need an internet connection. The script uses `pip` to download the packages.
- Your antivirus program can remove the EICAR test file. This is normal.
  The check then shows SKIP and says that the file was blocked.

## Test as a normal user

1. Open the Start menu. Type `PowerShell`. Open **Windows PowerShell**.
2. Go to the Waregone folder:
   `cd C:\path\to\waregone`
3. Start the script:
   `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-selftest.ps1`
4. Wait. The script takes 3 to 10 minutes. It prints each step.
5. Read the last line. It shows the path of the report file. The file is on your Desktop.

If the script says that Python is missing, install it first.
Use `winget install Python.Python.3.12`. Then start the script again.
The script never installs Python for you.

## Test as Administrator

Some checks need Administrator rights. These are the shadow copy list and the full kernel checks.

1. Open the Start menu. Type `PowerShell`.
2. Right-click **Windows PowerShell**. Click **Run as administrator**.
3. Do steps 2 to 5 from the section above.
4. Send both report files (normal and Administrator).

The two reports have different file names because the name contains the time.

## Options

| Option | Effect |
|---|---|
| `-Probe` | Also runs the decoy process-monitor test (about 10 seconds more). |
| `-SkipPytest` | Does not run the unit tests. |
| `-KeepWorkDir` | Keeps the temporary virtual environment. |
| `-ReportDir C:\folder` | Writes the report in another folder. |
| `-PythonExe C:\path\python.exe` | Uses this Python. |

## Run the self-test by hand

If you already have a working installation, you can run only the self-test:

1. `pip install -e ".[all,dev]"`
2. `waregone selftest`
3. For a machine-readable result, use `waregone selftest --json`.
4. To run one check, use `waregone selftest --only monitor_canary`.
5. To see all check names, use `waregone selftest --list`.

The exit code is 1 if one check shows FAIL. Otherwise it is 0.

## What to send back

1. Send the report file (`waregone-windows-report-<time>.txt`). Send both files if you ran two tests.
2. The report holds test results, the Windows version and the Python version.
   It holds no content from your own files.
3. If a step failed before the self-test ran, the report shows the error text. Send it too.
4. If something looks wrong on your screen, send a screenshot.

## How to read the results

| Result | Meaning |
|---|---|
| PASS | The feature works on this PC. |
| FAIL | The feature does not work. This is a bug or a missing part. Send the report. |
| SKIP | The check could not run. The reason is in the detail text. This is not an error. |

A SKIP with "needs more rights" means: run the test again as Administrator.
A SKIP with "antivirus" means: add a temporary exclusion for the test folder, or accept the result.

## What each check proves

| Check | What a PASS proves |
|---|---|
| `environment` | Python is new enough. Shows the Windows version and if you are Administrator. |
| `dep_yara`, `dep_pefile` | The detection packages load (YARA rules and PE file analysis). |
| `dep_psutil`, `dep_watchdog` | The packages for real-time protection load. |
| `dep_pyside6` | The GUI package loads. SKIP if you did not install it. |
| `scan_eicar` | The scanner reads a file and finds the EICAR test string. |
| `quarantine_restore` | A file moves to the vault, is made harmless, and returns byte for byte. File locking does not block it. |
| `unicode_paths` | Scan, quarantine and restore work with non-ASCII file names. |
| `long_path` | The scanner reads a path longer than 260 characters (`\\?\` prefix). Windows only. |
| `monitor_eicar` | The real-time monitor sees a new EICAR file in a watched folder. |
| `monitor_canary` | Decoy files are made, get the hidden attribute, raise an alert when changed, and are removed on stop. |
| `monitor_mass_encryption` | The monitor raises an alert when 30 files change to random data. |
| `process_suspend_resume` | Waregone can suspend, resume and kill a harmless child process that the test starts. It also checks that Waregone refuses to act on itself. |
| `snapshots` | The list of shadow copies (VSS) can be read. SKIP without Administrator rights. An empty list is normal. |
| `snapshot_access` | The root folder of a shadow copy can be opened with the device path. Windows only. SKIP if no shadow copy exists. |
| `system_checks` | The system checks (kernel, process names) run without an error. |
| `kernel_windows` | The Windows API calls work: the own process is found by `OpenProcess`, and the driver list is read. Windows only. |
| `decoy_probe` | Only with `--probe` or `-Probe`. The decoy test for process monitors runs. |
| `sensor_backends` | Shows which kernel sensors can run (ETW and Sysmon need Administrator). |
| `clamav` | Shows if a ClamAV engine is found. SKIP if not installed. This is optional. |
| `settings_file` | The GUI settings file is saved and read back. |
| `gui_offscreen` | The main window starts and closes without a screen. Shows if a tray icon is available. |
| `service_text` | The Task Scheduler XML and the systemd unit text are valid. The test only prints them. It installs nothing. |

## Known limits

- The test cannot prove that the tray icon and the pop-up notifications look right. Look at them yourself:
  run `waregone gui`, go to the real-time tab, start protection and drop an EICAR file in a watched folder.
- Windows Defender can remove the EICAR file before Waregone sees it. Then `scan_eicar` shows SKIP.
- Kernel checks run in user mode. A kernel rootkit can hide from them.
