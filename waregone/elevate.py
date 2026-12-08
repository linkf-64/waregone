"""Administrator / root rights for the desktop app.

The GUI itself never runs as root on Linux. When the user asks for administrator
rights, the GUI starts the command line (`waregone system --json`, `waregone sensor
--json`) through pkexec and reads its JSON output. On Windows a process cannot get
more rights while it runs, so the app starts a new copy of itself with "runas".
"""
from __future__ import annotations

import os
import shutil
import sys


def is_elevated() -> bool:
    """True if this process runs as root (Linux/macOS) or as Administrator (Windows)."""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def frozen() -> bool:
    """True inside a PyInstaller build."""
    return bool(getattr(sys, "frozen", False))


def self_command(args: list[str]) -> list[str]:
    """Command that runs this Waregone (built app or Python package) with CLI `args`."""
    if frozen():
        return [sys.executable, *args]
    return [sys.executable, "-m", "waregone", *args]


def helper_available() -> tuple[bool, str]:
    """Can the GUI run a command with administrator rights? Returns (ok, reason)."""
    if is_elevated():
        return True, "already running with administrator rights"
    if sys.platform == "win32":
        return True, "restart the app as Administrator"
    if shutil.which("pkexec"):
        return True, "pkexec asks for your password"
    return False, "pkexec (polkit) is not installed"


def elevated_command(args: list[str]) -> list[str]:
    """Command that runs CLI `args` as root (Linux). Keeps the user's Waregone folder
    so root also uses the signature updates of the user."""
    cmd = self_command(args)
    if is_elevated() or sys.platform == "win32":
        return cmd
    from .gui.settings import waregone_home
    return ["pkexec", "env", f"WAREGONE_HOME={waregone_home()}", *cmd]


def relaunch_as_admin_windows() -> bool:
    """Start a new copy of the app as Administrator (UAC prompt). True if it started."""
    if sys.platform != "win32":
        return False
    import ctypes
    import subprocess
    exe, *rest = self_command(["gui"]) if not frozen() else [sys.executable]
    params = subprocess.list2cmdline(rest)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)  # type: ignore[attr-defined]
    return int(rc) > 32
