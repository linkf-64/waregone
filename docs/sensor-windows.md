# Windows kernel sensor (ETW and Sysmon)

> **UNTESTED ON REAL WINDOWS.** The code was written from the Microsoft documentation and
> from memory, and tested only with mocks on Linux. See "What to check on a real system".

## What it does

The sensor shows live events from the Windows kernel. It has two sources.

| Source | Name | What you get |
|---|---|---|
| ETW session | `etw` | Process start and stop. Image loads. Driver loads. |
| Sysmon event log | `sysmon` | Process create, process end, driver load, image load, remote thread, lsass access, process tampering. |

`waregone sensor` uses `etw` first. It uses `sysmon` if `etw` is not available.

## How the ETW source works

1. The sensor stops an old session named `WaregoneKernelSensor`. A crash can leave one.
2. The sensor starts a new real-time session with this name.
3. The sensor enables the provider Microsoft-Windows-Kernel-Process.
4. The sensor reads the events in its own thread. It uses TDH to decode the properties.
5. When you stop the sensor, it stops the session and closes the trace handle.

| Item | Value | Status |
|---|---|---|
| Provider GUID | `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` | From documentation |
| Keyword process | `0x10` | From memory, not verified |
| Keyword image | `0x40` | From memory, not verified |
| Event 1 (process start), 2 (process stop), 5 (image load) | | From memory, not verified |
| Property names `ProcessID`, `ParentProcessID`, `ImageName` | | From memory. TDH gives the real names. |

The sensor changes each event to a Waregone event.

| Windows event | Waregone event |
|---|---|
| Process start | `process_start` (path as drive path, for example `C:\...`) |
| Process stop | `process_exit` |
| Image load of a `.sys` file, or load in process 4 (System) | `driver_load` |
| Other image load | `image_load` (only with the option `image_loads=True`) |

The sensor also makes one finding. A process starts from a user folder (Temp, AppData,
Downloads and others). Within 60 seconds, a driver loads from outside the system driver
folders. The sensor then sends `rootkit_behavior`. The driver path stays unchanged, so
`analysis.Analyzer` can apply the LOLDrivers and unusual-folder checks.

If ETW loses events, the sensor sends an `info` event with severity `suspicious`.

Process start events have no command line in this provider. The `cmdline` list is empty
unless the event has a `CommandLine` property. Use Sysmon for command lines.

## Requirements

* Windows 10 or Windows 11, 64-bit.
* Python 3.10 or newer. No other package is needed for ETW.
* An Administrator terminal.

## Run it

1. Click Start. Type `cmd` or `PowerShell`.
2. Right-click the result. Click **Run as administrator**.
3. Enter this command:

```
waregone sensor
```

4. Start a program. The sensor shows the event.
5. Press Ctrl+C to stop.

If the terminal is not Administrator, `waregone sensor` says that it needs Administrator.

## Optional: install Sysmon

Sysmon is a free tool from Microsoft Sysinternals. It gives more detail than ETW.

1. Download Sysmon from the Microsoft Sysinternals page (learn.microsoft.com, search "Sysmon").
2. Download a configuration file. Use a well-known one, or write your own.
3. Open an Administrator terminal.
4. Install with a configuration: `sysmon64.exe -accepteula -i sysmonconfig.xml`
5. Check that the event log exists: `wevtutil gl Microsoft-Windows-Sysmon/Operational`
6. Run `waregone sensor --backend sysmon` (or let it pick `sysmon` when `etw` is not usable).

The Sysmon source reads the channel `Microsoft-Windows-Sysmon/Operational`. Your Sysmon
configuration decides which events exist. Without a rule, an event ID is not logged.

| Sysmon ID | Waregone event |
|---|---|
| 1 | `process_start` |
| 5 | `process_exit` |
| 6 | `driver_load` (not signed is in the detail) |
| 7 | `image_load` |
| 8 CreateRemoteThread | `rootkit_behavior` (code injection) |
| 10 ProcessAccess to `lsass.exe` | `rootkit_behavior` (credential theft), only for access masks with read, write, operation or thread rights, and not for known system programs |
| 25 ProcessTampering | `rootkit_behavior` |

## Limits

* The sensor runs in user mode. It has no kernel driver.
* An attacker with Administrator rights can stop the ETW session, or change it.
* An attacker with kernel rights can hide events from ETW. They can also stop providers.
* A flood of events can fill the buffers. The sensor reports lost events but cannot get them back.
* The provider Microsoft-Windows-Threat-Intelligence is **not available**. Windows gives it only to a Protected Process Light (PPL) with an Anti-Malware certificate. The sensor does not use it.
* The provider Microsoft-Windows-Kernel-File is not used. The load is too high for this sensor.
* A short-lived process can start and end before the sensor reads its path.
* Sysmon can be removed or reconfigured by an attacker with Administrator rights.

## UNTESTED ON REAL WINDOWS: what to check on a real system

1. `waregone sensor` in an Administrator terminal starts and shows `ETW session WaregoneKernelSensor started`.
2. Open Notepad. A `process_start` event shows with a `C:\...` path and the correct parent PID.
3. Close Notepad. A `process_exit` event shows.
4. Run `logman query -ets`. The session `WaregoneKernelSensor` is in the list while the sensor runs, and not after you stop it.
5. Press Ctrl+C. The command returns in less than 10 seconds.
6. Kill the Python process with Task Manager, then start the sensor again. It must not fail with "already exists".
7. Run `wevtutil gp Microsoft-Windows-Kernel-Process /ge /gm`. Compare the keyword values (`0x10`, `0x40`), the event IDs (1, 2, 5) and the property names with the constants in `waregone/sensor/windows_etw.py`.
8. Load a test driver (for example a signed driver from a vendor tool). A `driver_load` event shows with a drive path.
9. Make sure `ImageName` in event 1 is a full `\Device\HarddiskVolumeN\...` path. If it is only a file name, the sensor shows only a name.
10. Start the sensor as a normal user. It must say "needs Administrator" and not crash.
11. Do a heavy test (for example `dir /s C:\` in a loop and start many programs). The sensor must not crash. Look for the "lost events" info.
12. With Sysmon installed, run `waregone sensor --backend sysmon`. Check IDs 1, 5, 6, 7, 8, 10 and 25 with a harmless test.
13. Check that the Python process does not crash after 10 minutes (callback references are kept).
