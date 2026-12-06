"""Find programs that pose as another program (masquerading).

Two parts:

* `file_hits()`  - static, used by the scanner for each file: system-file names in the
  wrong folder, look-alike names (svch0st.exe), right-to-left override tricks, and PE
  version information that claims a big vendor but does not match the file name.
* `check_processes()` - live: running processes with a system name but the wrong path
  or parent, fake Linux kernel threads, programs that run from temp folders or from a
  deleted / memory-only file.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field

from . import names as N
from .report import SystemFinding

Hit = tuple[int, str]


# --------------------------------------------------------------------------------------
# Static (file) checks
# --------------------------------------------------------------------------------------

def file_hits(name: str, path: str, kind: str, details: dict) -> list[Hit]:
    """Masquerade hits for one file. `details` is Finding.details (may hold
    "version_info" and "authenticode" from the PE analysis)."""
    hits: list[Hit] = []
    # Archive members and Windows paths may use "\\" as the separator.
    base = name.rsplit("!", 1)[-1].replace("\\", "/").rsplit("/", 1)[-1]
    low = base.lower()

    if N.RLO in base:
        hits.append((60, "File name has a right-to-left override character (hides the real extension)"))
    stem, dot, ext = low.rpartition(".")
    if dot and ext in ("exe", "scr", "com", "bat", "cmd", "js", "vbs", "ps1", "hta") and \
            stem.endswith("   ") and "." in stem.strip():
        hits.append((40, "File name hides its extension behind many spaces"))

    if kind != "pe":
        return hits
    signed = str(details.get("authenticode", "")).startswith("present")

    if low in N.WINDOWS_SYSTEM:
        expected = N.WINDOWS_SYSTEM[low][0]
        if not N.windows_dir_ok(path, expected):
            hits.append((45, f"Named like the Windows system file {low} but not in the Windows folder"))
    target = N.imitates(low)
    if target:
        hits.append((45, f"Name imitates {target}"))
    if low in N.POPULAR_APPS and not any(fr in N.norm_path(path) for fr in N.POPULAR_APPS[low]):
        hits.append((20, f"Named like the application {low} but not in its install folder"))

    vi = {k.lower(): str(v) for k, v in (details.get("version_info") or {}).items()}
    company = vi.get("companyname", "").lower()
    orig = vi.get("originalfilename", "").lower().removesuffix(".mui").strip()
    if orig and company and any(v in company for v in N.BIG_VENDORS):
        if orig != low and orig.rsplit(".", 1)[0] != low.rsplit(".", 1)[0]:
            pts = 10 if signed else 40
            hits.append((pts, f"Version info claims {vi.get('companyname')} {orig}, but the file is named {base}"
                              + ("" if signed else " and is not signed")))
        elif not signed and (low in N.WINDOWS_SYSTEM or low in N.POPULAR_APPS):
            hits.append((15, f"Claims to be {vi.get('companyname')} {orig} but has no signature"))
    if low in N.WINDOWS_SYSTEM and company and "microsoft" not in company:
        hits.append((30, f"System file name {low} but the version info says {vi.get('companyname')}"))
    return hits


# --------------------------------------------------------------------------------------
# Live (process) checks
# --------------------------------------------------------------------------------------

@dataclass
class ProcInfo:
    """A process snapshot. Fields that cannot be read (no permission) are None."""
    pid: int
    ppid: int | None
    name: str
    exe: str | None = None
    cmdline: list[str] = field(default_factory=list)
    username: str | None = None
    parent_name: str | None = None


def snapshot() -> list[ProcInfo]:
    """Read all processes. Uses psutil if installed, else /proc on Linux."""
    try:
        import psutil  # type: ignore
    except ImportError:
        psutil = None
    procs: list[ProcInfo] = []
    if psutil is not None:
        for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
            i = p.info
            procs.append(ProcInfo(i["pid"], i.get("ppid"), i.get("name") or "", i.get("exe") or None,
                                  i.get("cmdline") or [], i.get("username")))
    elif sys.platform.startswith("linux"):
        procs = _proc_snapshot("/proc")
    by_pid = {p.pid: p for p in procs}
    for p in procs:
        if p.ppid in by_pid:
            p.parent_name = by_pid[p.ppid].name
    return procs


def _proc_snapshot(proc: str) -> list[ProcInfo]:
    out = []
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        base = os.path.join(proc, d)
        try:
            with open(os.path.join(base, "stat"), "rb") as f:
                stat = f.read().decode(errors="replace")
            name = stat[stat.index("(") + 1: stat.rindex(")")]
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])
        except (OSError, ValueError):
            continue
        try:
            exe = os.readlink(os.path.join(base, "exe"))
        except OSError:
            exe = None
        try:
            with open(os.path.join(base, "cmdline"), "rb") as f:
                cmd = [c.decode(errors="replace") for c in f.read().split(b"\0") if c]
        except OSError:
            cmd = []
        out.append(ProcInfo(int(d), ppid, name, exe, cmd))
    return out


def check_processes(procs: list[ProcInfo] | None = None, platform: str | None = None) -> list[SystemFinding]:
    """Check running processes for masquerading. `platform` is "windows" or "linux"
    (default: this computer)."""
    if procs is None:
        procs = snapshot()
    plat = platform or ("windows" if sys.platform == "win32" else "linux")
    out: list[SystemFinding] = []
    counts: dict[str, int] = {}
    for p in procs:
        counts[p.name.lower()] = counts.get(p.name.lower(), 0) + 1
    for p in procs:
        hits = _windows_proc(p, counts) if plat == "windows" else _linux_proc(p)
        score = sum(h[0] for h in hits)
        if score >= 25:
            out.append(SystemFinding(
                category="masquerade", severity="malicious" if score >= 50 else "suspicious",
                title=f"Process {p.name} (PID {p.pid}) poses as another program",
                detail="; ".join(h[1] for h in hits), pid=p.pid, path=p.exe, score=score,
                evidence={"ppid": p.ppid, "parent": p.parent_name, "cmdline": p.cmdline[:8]}))
    return out


def _windows_proc(p: ProcInfo, counts: dict[str, int]) -> list[Hit]:
    hits: list[Hit] = []
    low = p.name.lower()
    exe = p.exe or ""
    if N.RLO in p.name or N.RLO in exe:
        hits.append((60, "Name has a right-to-left override character"))
    if low in N.WINDOWS_SYSTEM:
        expected, parents, single = N.WINDOWS_SYSTEM[low]
        if exe and not N.windows_dir_ok(exe, expected):
            hits.append((60, f"System process name, but it runs from {exe}"))
        if parents and p.parent_name and p.parent_name.lower() not in parents:
            hits.append((30, f"Unexpected parent {p.parent_name} (expected {', '.join(sorted(parents))})"))
        if single and counts.get(low, 0) > 1:
            hits.append((30, f"More than one {low} is running (only one is normal)"))
    target = N.imitates(low)
    if target:
        hits.append((55, f"Name imitates {target}"))
    if low in N.POPULAR_APPS and exe and not any(fr in N.norm_path(exe) for fr in N.POPULAR_APPS[low]):
        hits.append((30, f"Named like {low} but runs from {exe}"))
    if hits and exe and any(d in N.norm_path(exe) for d in N.WINDOWS_RISKY_DIRS):
        hits.append((15, "Runs from a temporary or public folder"))
    return hits


def _linux_proc(p: ProcInfo) -> list[Hit]:
    hits: list[Hit] = []
    exe = p.exe or ""
    shown = {p.name.lower()}
    if p.cmdline:
        a0 = p.cmdline[0].split()[0] if p.cmdline[0].strip() else ""
        shown.add(a0.rsplit("/", 1)[-1].rstrip(":").lower())

    # Fake kernel thread: real kernel threads are children of kthreadd (PID 2), have no
    # program file and an empty command line. Fakes usually show "[kworker/0:1]".
    bracketed = bool(p.cmdline) and p.cmdline[0].startswith("[") and p.cmdline[0].rstrip().endswith("]")
    comm_like = bool(N.KERNEL_THREAD_RX.match(p.name))
    hint = (exe or (p.cmdline[0] if p.cmdline else "")).lower()
    hint_system = any(hint.startswith(d) for d in N.SYSTEM_BIN_DIRS)
    is_kthread = p.ppid in (0, 2) and not exe and not p.cmdline
    if (bracketed or (comm_like and not hint_system)) and p.pid not in (1, 2) and not is_kthread:
        where = f"program file {exe}" if exe else f"parent PID {p.ppid}"
        hits.append((70, f"Looks like a kernel thread, but it is a normal process ({where})"))

    if exe:
        ex = exe.lower()
        deleted = ex.endswith(" (deleted)")
        path = ex.removesuffix(" (deleted)")
        risky = any(path.startswith(d) for d in N.LINUX_RISKY_DIRS) and \
            not any(path.startswith(d) for d in N.LINUX_RISKY_EXCEPT)
        in_system = any(path.startswith(d) for d in N.SYSTEM_BIN_DIRS)
        daemon = shown & N.LINUX_DAEMONS
        if daemon and not in_system:
            hits.append((50, f"Uses the name of {sorted(daemon)[0]}, but runs from {exe}"))
        if path.startswith("/memfd:"):
            # A memfd always shows "(deleted)". runc (containers) runs from one normally.
            if "runc" not in path:
                hits.append((40, "Runs from a memory-only file (fileless)"))
        elif risky:
            hits.append((30 if not deleted else 45, f"Runs from a temporary folder: {exe}"))
        elif deleted and not in_system:
            hits.append((25, f"Program file was deleted after start: {exe}"))
    return hits
