"""Safety rules for process response. Never act on critical or own processes."""
from __future__ import annotations

import os

try:  # optional
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

PROTECTED_WINDOWS = frozenset({
    "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "explorer.exe",
    "lsaiso.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe",
    "spoolsv.exe", "audiodg.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "memory compression", "secure system", "wudfhost.exe", "dllhost.exe",
})
PROTECTED_LINUX = frozenset({
    "init", "systemd", "kthreadd", "sshd", "xorg", "xwayland", "gnome-shell", "kwin",
    "kwin_x11", "kwin_wayland", "plasmashell", "dbus-daemon", "dbus-broker",
})
PROTECTED_NAMES = PROTECTED_WINDOWS | PROTECTED_LINUX
PROTECTED_PREFIXES = ("systemd", "kwin", "xorg", "kworker", "ksoftirqd")


def _own_chain() -> set[int]:
    """Own PID, the parent PID and all further ancestors."""
    pids = {os.getpid(), os.getppid()}
    if psutil is not None:
        try:
            pids.update(p.pid for p in psutil.Process().parents())
        except Exception:
            pass
    return pids


def protected_reason(pid: int, name: str | None = None) -> str | None:
    """Return why ``pid`` must not be touched, or None if it may be acted on."""
    if pid <= 1:
        return f"PID {pid} is reserved"
    if os.name == "nt" and pid == 4:
        return "PID 4 is the Windows System process"
    if pid in _own_chain():
        return "Waregone's own process or one of its parent processes"
    if name is None and psutil is not None:
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = None
    if name:
        n = name.lower()
        if n in PROTECTED_NAMES or n.startswith(PROTECTED_PREFIXES):
            return f"'{name}' is a protected system process"
    return None


def respond(pid: int, mode: str, name: str | None = None) -> tuple[str, str]:
    """Apply ``mode`` ("alert" | "suspend" | "kill") to ``pid`` if safe.

    Returns ``(action, note)``. ``action`` is "alerted", "process_suspended" or
    "process_killed". In kill mode the process is suspended first (this stops the
    writes at once), then killed. A protected process is never touched.
    """
    if mode not in ("suspend", "kill"):
        return "alerted", ""
    reason = protected_reason(pid, name)
    if reason:
        return "alerted", f"not acting on PID {pid}: {reason}"
    if psutil is None:
        return "alerted", "psutil is not installed: cannot act on a process"
    try:
        proc = psutil.Process(pid)
        if mode == "suspend":
            proc.suspend()
            return "process_suspended", ""
        try:
            proc.suspend()
        except Exception:
            pass
        proc.kill()
        return "process_killed", ""
    except Exception as e:  # NoSuchProcess, AccessDenied, ...
        return "alerted", f"could not {mode} PID {pid}: {e}"
