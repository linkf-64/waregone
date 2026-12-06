"""Windows kernel-integrity checks (user mode).

* hidden processes - the normal process list (EnumProcesses via psutil) vs opening
  every possible PID with OpenProcess. A rootkit that unlinks a process from the list
  usually still lets OpenProcess find it.
* kernel drivers   - running drivers (Win32_SystemDriver) that load from an unusual
  folder, and drivers whose SHA-256 is on the LOLDrivers list of vulnerable or
  malicious drivers ("bring your own vulnerable driver" attacks, used to kill
  antivirus programs and to load rootkits).

LIMITS: user mode only. A kernel rootkit can hide from these views. Run as
Administrator for complete results. This module is written for Windows but is tested
only with mocked data.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import subprocess
from pathlib import Path

from . import names as N
from .report import SystemFinding

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
DRIVER_DIRS = ("/windows/system32/drivers/", "/windows/system32/driverstore/", "/windows/syswow64/drivers/")
DRIVER_RISKY = ("/appdata/", "/temp/", "/users/public/", "/downloads/", "/programdata/", "/$recycle.bin/")


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _open_pids(max_pid: int = 1 << 18) -> set[int]:
    """PIDs that OpenProcess can open and that are still running (Windows only)."""
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    # Without these types ctypes treats a HANDLE as a 32-bit int and cuts it on 64-bit Windows.
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    found = set()
    code = wintypes.DWORD()
    for pid in range(8, max_pid, 4):
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            continue
        try:
            if k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value == STILL_ACTIVE:
                found.add(pid)
        finally:
            k32.CloseHandle(h)
    return found


def hidden_processes(listed=None, opened=None) -> list[SystemFinding]:
    """Compare the process list with brute-force OpenProcess. Both views can be given for tests."""
    live = listed is None
    if live:
        import psutil  # type: ignore
        listed = set(psutil.pids())
    if opened is None:
        opened = _open_pids()
    cand = set(opened) - set(listed)
    if cand and live:
        cand -= set(psutil.pids())   # check again: processes started during the scan are not hidden
    if not cand:
        return []
    return [SystemFinding(category="kernel", severity="malicious", score=80, pid=pid,
                          title=f"Hidden process: PID {pid}",
                          detail="OpenProcess finds this running process, but the process list does not "
                                 "show it. A rootkit hides processes this way.")
            for pid in sorted(cand)]


def _powershell_json(cmd: str, run=subprocess.run):
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)   # no console flash
    r = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd + " | ConvertTo-Json -Depth 3"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, **kw)
    out = (r.stdout or "").lstrip("\ufeff")
    if r.returncode != 0 or not out.strip():
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


def _expand(path: str) -> str:
    s = path.strip().strip('"')
    root = os.environ.get("SystemRoot", r"C:\Windows")
    low = s.lower()
    for pre in ("\\systemroot\\", "systemroot\\"):
        if low.startswith(pre):
            return root + "\\" + s[len(pre):]
    if low.startswith("system32\\"):
        return root + "\\" + s
    if low.startswith("\\??\\"):
        return s[4:]
    return s


def load_driver_hashes(paths: list[Path]) -> dict[str, str]:
    """sha256 -> label from 'sha256 label' lines (the format `waregone update` writes)."""
    out: dict[str, str] = {}
    for p in paths:
        try:
            for line in Path(p).read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    h, _, label = line.partition(" ")
                    if len(h) == 64:
                        out[h.lower()] = label.strip() or "vulnerable driver"
        except OSError:
            continue
    return out


def drivers(driver_list=None, bad_hashes: dict[str, str] | None = None, hasher=None) -> list[SystemFinding]:
    """Check running kernel drivers. `driver_list`: dicts with Name, PathName, State."""
    if driver_list is None:
        driver_list = _powershell_json("Get-CimInstance Win32_SystemDriver | "
                                       "Select-Object Name,PathName,State,StartMode")
    bad_hashes = bad_hashes or {}
    hasher = hasher or _sha256
    out = []
    for d in driver_list:
        if str(d.get("State", "")).lower() != "running" or not d.get("PathName"):
            continue
        path = _expand(str(d["PathName"]))
        np = N.norm_path(path)
        name = d.get("Name", "?")
        if any(r in np for r in DRIVER_RISKY):
            out.append(SystemFinding(category="kernel", severity="malicious", score=70, path=path,
                                     title=f"Kernel driver {name} loads from a user or temporary folder",
                                     detail="Normal drivers live in System32\\drivers or the DriverStore."))
        elif not any(dd in np for dd in DRIVER_DIRS):
            out.append(SystemFinding(category="kernel", severity="suspicious", score=30, path=path,
                                     title=f"Kernel driver {name} loads from an unusual folder",
                                     detail="Some legitimate software does this (anti-cheat, VPN). "
                                            "Check that you know the program."))
        if bad_hashes:
            h = hasher(path)
            if h and h in bad_hashes:
                out.append(SystemFinding(category="kernel", severity="malicious", score=90, path=path,
                                         title=f"Known vulnerable or malicious driver: {name}",
                                         detail=f"SHA-256 matches LOLDrivers entry: {bad_hashes[h]}. Attackers "
                                                "load such drivers to stop security software and to get "
                                                "kernel access.", evidence={"sha256": h}))
    return out


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def run_all(driver_hash_files: list[Path] | None = None) -> tuple[list[SystemFinding], list[str]]:
    notes = []
    if not is_admin():
        notes.append("Not running as Administrator: protected processes and some drivers cannot be "
                     "read, so the kernel checks are incomplete.")
    findings: list[SystemFinding] = []
    try:
        findings += hidden_processes()
    except Exception as e:   # pragma: no cover - Windows only
        notes.append(f"Hidden-process check failed: {e}")
    try:
        bad = load_driver_hashes(driver_hash_files or [])
        if not bad:
            notes.append("No vulnerable-driver list found. Run 'waregone update' to download LOLDrivers.")
        findings += drivers(bad_hashes=bad)
    except Exception as e:   # pragma: no cover - Windows only
        notes.append(f"Driver check failed: {e}")
    notes.append("Kernel checks run in user mode. A rootkit with full kernel control can hide from them.")
    return findings, notes
