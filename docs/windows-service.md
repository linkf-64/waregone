# Windows service for all users

> **Tested only in CI.** The CI job on `windows-latest` (Windows Server) installs, starts,
> stops and removes the service. Nobody has tested it on a normal Windows PC. Do the checks
> at the end on a real computer before you trust it.

## What it is

`wg-agent` can run in two modes. Both use the same agent code.

| | Per-user mode (default) | Service mode (opt-in) |
|---|---|---|
| Starts | At login of one user | At boot, before any login |
| Runs as | The user | LocalSystem |
| Installed by | `wg-agent service install` | `wg-agent service install --system` |
| Needs administrator | No | Yes |
| Settings and log | `%USERPROFILE%\.waregone` | `%ProgramData%\Waregone` |
| Pipe | `\\.\pipe\waregone-agent-<user>` | `\\.\pipe\waregone-service` |
| Watches | Document folders of the user | Document folders of every user |

The per-user mode does not change. Do not run both modes on one computer. Both would watch
the same folders and make double canary files and double alerts.

## Commands

All service commands need `--system`. A normal terminal is enough for `status`.
All other commands need an Administrator terminal.

| Command | Action |
|---|---|
| `wg-agent service install --system` | Copy the program, make the service, start it |
| `wg-agent service uninstall --system` | Stop the service, remove it and the program copy |
| `wg-agent service start --system` | Start the service |
| `wg-agent service stop --system` | Stop the service |
| `wg-agent service status --system` | Show the state. Exit code 3 if not running |
| `wg-agent service print --system` | Show the names, the folders and the state |
| `wg-agent config --system ...` | Show or change the settings of the service |
| `wg-agent status --system` | Ask the agent in the service |

`wg-agent service-run` is a hidden command. Only the service manager starts it.

## Install

1. Open the Start menu. Type `cmd`.
2. Right-click the result. Click **Run as administrator**.
3. Enter: `wg-agent service install --system`
4. Enter: `wg-agent service status --system`
5. Make sure that the answer is "The service runs."

If you use a terminal without administrator rights, the command stops at once with
"access denied". It changes nothing.

Install is all or nothing. If one step fails, the command undoes the earlier steps. It
removes the service, the program copy and the folders that it made. The error text ends with
"(nothing was installed)".

## Design decisions

### Service

| Item | Value |
|---|---|
| Name | `WaregoneAgent` |
| Display name | Waregone Agent |
| Account | LocalSystem |
| Start type | Automatic |
| Recovery | Restart after 5 s, 30 s and 60 s. The fail counter resets after one day. |
| Failure by exit code | Also restarts (not only after a crash) |
| Controls | Stop and Shutdown |

Stop and Shutdown set the same stop flag as Ctrl+C and SIGTERM in `wg-agent run`.
The agent stops the guard, removes the canary files and closes the pipe. The service
reports `StopPending` while it does this. Then it reports `Stopped`.
The service reports `Running` after the agent answers a ping on its pipe.

### Where the files are

| What | Where | Who can write |
|---|---|---|
| Program | `%ProgramFiles%\Waregone\wg-agent.exe` | Administrators |
| Settings `agent.json` | `%ProgramData%\Waregone` | SYSTEM, administrators |
| `events.log`, `service.log` | `%ProgramData%\Waregone` | SYSTEM, administrators |
| Quarantine | `%ProgramData%\Waregone\quarantine` | SYSTEM, administrators (users cannot read it) |
| Signatures from `waregone update` | `%ProgramData%\Waregone\signatures` | SYSTEM, administrators |

The service runs as SYSTEM. If a normal user could replace the program, that user would get
SYSTEM rights. So install copies the program to `%ProgramFiles%` and does not run it from
the build folder or from a user folder. After an update, run `uninstall` and `install`
again.

Install sets the rights of the data folder with `icacls`. It removes the inherited rights
(`%ProgramData%` lets users add files). It gives full control to SYSTEM and administrators,
and read and run to users. The quarantine folder has no rights for users. The commands
use security identifiers (SID), so they work on every language of Windows.

Normal users can make folders in `%ProgramData%`. A user who makes `Waregone` before the
install would own it. The user could add rights, or plant hard links, junctions or a
`agent.json`. So install never reuses an old data folder. Follow these rules:

1. If `%ProgramData%\Waregone` exists, install renames it to `Waregone.old-<unix time>`
   in the same parent. A rename does not follow links. Install prints the new name.
2. Install makes a new, empty folder.
3. Install sets the owner to Administrators (`icacls /setowner *S-1-5-32-544`). It does this
   before anything is written to the folder.
4. Install sets the rights (`/inheritance:r` and `/grant:r`).
5. If a later step fails, install removes the new folder and renames the old one back.

Do not use `icacls /T` or `/reset /T` on a folder that a user controls. On a hard link,
these change the rights of the link target. Check the old folder, then delete it by hand.

When the service starts, it checks the data folder. If the folder is missing, a symbolic
link or a junction, the service does not run. It stops with an error code. The service
also opens `events.log` and `service.log` only if they are plain files (not links).

Uninstall keeps the data folder. The settings and the log stay. Delete the folder by hand
if you do not want them.

### Which folders it watches

1. If `agent.json` has `paths`, the service watches these folders.
2. If not, the service reads `%SystemDrive%\Users`. For each profile, it watches the folders
   Documents, Desktop, Pictures, Music, Videos and Downloads that exist.
3. The service skips Public, Default, Default User, All Users and DefaultAppPool.
4. The service skips a profile that has none of these folders. It does not watch `AppData`.
5. The service makes this list when it starts. A user who first logs in later is not
   watched. Restart the service to add the new user.

If the list is empty, the service does not start. It writes the reason to `service.log`.

### How the app talks to the service

The service has its own pipe, `\\.\pipe\waregone-service`. The security descriptor is
`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120083;;;AU)`.

| Who | Rights on the pipe |
|---|---|
| SYSTEM, administrators | Full control |
| Authenticated users | Read data, write data, read attributes |
| Everyone else, anonymous | None |
| Network clients | Refused (`PIPE_REJECT_REMOTE_CLIENTS`) |

* Users must write to the pipe to send a request. So the default pipe security does not
  work here (it gives users read access only).
* The mask for users does not include `FILE_CREATE_PIPE_INSTANCE`. A user cannot make a
  second pipe server with the same name and give fake answers to other users. The first
  instance also uses `FILE_FLAG_FIRST_PIPE_INSTANCE`.
* Generic write rights include `FILE_CREATE_PIPE_INSTANCE`. So the Rust client opens the
  pipe with the exact mask `0x120083`.
* The requests are `ping`, `status` and `alerts`. They only read. The service has no
  request that changes settings. An administrator changes settings in `agent.json`
  (`wg-agent config --system ...`) and restarts the service.
* The service refuses the `stop` request with "permission denied". Only the service manager
  stops the service (`wg-agent service stop --system` or the Services list). The service
  manager already limits this right to administrators.

`wg-agent status` and `wg-agent alerts` try the pipe of the user first. Then they try the
service pipe. `--system` uses the service pipe only. `WG_AGENT_SOCKET` still overrides both.

## Privacy

Any logged-in user can read `status` and `alerts`. These show file paths and alert texts
from the folders of all users. The same is true for `events.log`. This is a decision for
version 1.0: a shared computer shows all alerts to all users. If you do not want this,
remove the `Users` line from `acl_args` in `service.rs` and the pipe rights for
Authenticated users in `pipe_sddl`. Then only administrators see the alerts.

## Tests

| Test | Where it runs |
|---|---|
| Paths, profile list, ACL text, owner text, backup name, link checks, SDDL text, rules (`service.rs` unit tests) | Linux and Windows, `cargo test` |
| Install (with a planted old data folder), start, status Running, pipe answers, `stop` refused, stop, start, uninstall (`tests/winsvc.rs`) | Windows with administrator rights. `#[ignore]`: run with `--ignored`. CI does this on `windows-latest`. |

Run the Windows test by hand in an Administrator terminal:

```
cargo test -p wg-agent --test winsvc -- --ignored --test-threads=1
```

## What to check on a real system

0. Make `%ProgramData%\Waregone` as a normal user, then install. Make sure that the old folder
   is renamed and the new folder is owned by Administrators.

1. Install, reboot, and make sure the service runs before login.
2. Log in as a normal user. Run `wg-agent status`. Make sure that you see the service.
3. As a normal user, run `wg-agent stop`. Make sure that the answer is "permission denied".
4. As a normal user, run `wg-agent service install --system`. Make sure that it says
   "access denied" and changes nothing.
5. Kill the process `wg-agent.exe` in Task Manager. Make sure that Windows restarts it.
6. Change a file in the document folder of a second user. Make sure that an event appears.
7. Open the Python app. It uses the user pipe only (see below).

## Open items

* The Python client (`waregone/agent_client.py`) and the desktop app do not know the
  service pipe yet. They need to try `\\.\pipe\waregone-service`. They must open it with
  the exact access mask `0x120083` (for example `CreateFileW` through `ctypes`), because the
  Python `open()` asks for generic write rights.
* Users added after the service start need a service restart.
* The service does not use the Windows event log yet. It writes `service.log`.
