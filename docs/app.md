# The Waregone desktop app

The app is one program folder that contains Python, Qt and all Waregone features. You do
not need Python on the computer that runs it.

## Build and install

### Linux

1. Run `scripts/build-app.sh`. The script installs PyInstaller into `.venv`, makes the icons
   and builds `dist/waregone/`.
2. Run `scripts/install-linux.sh`. The script copies the app to `~/.local/opt/waregone`, adds
   `~/.local/bin/waregone-app` and adds Waregone to the application menu.
3. To update, do steps 1 and 2 again.
4. To remove the app, run `scripts/install-linux.sh --remove`. Your settings, quarantine and
   signature updates in `~/.waregone` stay.

### Windows

Build on Windows. PyInstaller cannot build a Windows app on Linux.

1. Install Python 3.12 (64-bit) from python.org.
2. Run `powershell -ExecutionPolicy Bypass -File scripts\build-app.ps1`.
3. Copy `dist\waregone-windows.zip` to the target PC and extract it.
4. Start `waregone.exe`.

The Windows build has no console window. For command-line use on Windows, use
`python -m waregone` from a development install.

## One program, two modes

| Start | Result |
|---|---|
| `waregone` (no arguments), or the menu entry | Opens the window |
| `waregone <command> ...` (for example `waregone system --json`) | Command line, same as `python -m waregone` |

## Administrator rights

The rootkit checks and the live kernel sensor need root (Linux) or Administrator (Windows).
The app does not ask for these rights when it starts.

| System | What happens |
|---|---|
| Linux | On the **System check** page, select **Use administrator rights**. The app then runs `waregone system --json` and `waregone sensor --json` through `pkexec`, which asks for your password. The window itself never runs as root. |
| Windows | On the **System check** page, click **Restart as Administrator**. Windows shows the UAC prompt and starts a new copy of the app. |

The root helper uses your Waregone folder (`WAREGONE_HOME`), so it also uses your
signature updates. It only reads from this folder.

To stop the root sensor, the app closes the pipe to the helper
(`--stop-on-stdin-close`). A normal user cannot send a signal to a root process.

## Limits

- The Linux build contains the libraries of the build computer. Build on the oldest Linux
  that you want to support (glibc is not backward compatible).
- The Windows build is not tested on a real PC yet. It is not code-signed, so Windows
  SmartScreen can show a warning.
- The live eBPF sensor needs `bpftrace` (or `bcc`) on the computer. The app does not
  include it.
