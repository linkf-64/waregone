"""Find malware that hides while a process monitor (Task Manager, htop ...) is open.

Cryptominers and some RATs check the process list for Task Manager, Process Explorer,
htop and similar tools. While one runs, they pause, lower their CPU use, or exit and
start again later. Two checks find this:

* `static_hits()` - used by the scanner: a program that contains a list of
  process-monitor names, process-enumeration APIs, or the Task Manager window class.
* `probe()` - live decoy test: start harmless decoy processes with monitor names
  (a renamed `sleep` on Linux, a renamed `ping.exe` on Windows), and find processes
  that drop their CPU use, stop, or exit while the decoys run, and recover after.
  The decoys do nothing. They are stopped and deleted at the end.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import names as N
from .report import SystemFinding

Hit = tuple[int, str]

_WIN_RX = re.compile(b"|".join(re.escape(n.encode()) for n in N.WINDOWS_MONITORS), re.I)
_WIN_RX16 = re.compile(b"|".join(re.escape(n.encode("utf-16le")) for n in N.WINDOWS_MONITORS), re.I)
_LIN_RX = re.compile(rb"(?<![\w.-])(" + b"|".join(re.escape(n.encode()) for n in N.LINUX_MONITORS) + rb")(?![\w.-])")
_ENUM_APIS = (b"CreateToolhelp32Snapshot", b"Process32FirstW", b"Process32First", b"EnumProcesses",
              b"NtQuerySystemInformation", b"WTSEnumerateProcesses")
_TASKMGR_CLASS = re.compile(b"TaskManagerWindow|" + re.escape("TaskManagerWindow".encode("utf-16le")))
_LINUX_PROC_CHECK = re.compile(rb"\b(pgrep|pidof|ps\s+(-\w+\s+)*(aux|-e|-A))\b|/proc/\d*\*?/(comm|cmdline|stat)\b|"
                               rb"/proc/%d/(comm|cmdline)")


def _wide(words) -> re.Pattern:
    alts = []
    for w in words:
        alts.append(re.escape(w.encode()))
        alts.append(re.escape(w.encode("utf-16le")))
    return re.compile(b"|".join(alts), re.I)


def _norm(raw: bytes) -> str:
    if b"\0" in raw:
        return raw.decode("utf-16le", errors="replace").lower()
    return raw.decode(errors="replace").lower()


_TITLE_RX = _wide(N.WINDOW_TITLES)
_CLASS_RX = _wide(N.WINDOW_CLASSES)
_WEAK_CLASSES = {c.lower() for c in N.WEAK_WINDOW_CLASSES}
_FIND_APIS = (b"FindWindowA", b"FindWindowW", b"FindWindowExA", b"FindWindowExW")
_TEXT_APIS = (b"GetWindowTextA", b"GetWindowTextW", b"GetClassNameA", b"GetClassNameW")
_DEBUG_APIS = (b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"NtQueryInformationProcess",
               b"ProcessDebugPort", b"ProcessDebugObjectHandle")


def _has(head: bytes, apis) -> list[bytes]:
    return [a for a in apis if a in head]


def _window_hits(head: bytes, names: list[str]) -> list[Hit]:
    """Window-based monitor detection. One generic API never gives points. Points come from
    an API combined with the class or title of a process monitor."""
    titles = sorted({_norm(m.group()) for m in _TITLE_RX.finditer(head)})
    classes = {_norm(m.group()) for m in _CLASS_RX.finditer(head)}
    ph_title = any(t in ("process hacker", "system informer") for t in titles)
    classes = {c for c in classes if c not in _WEAK_CLASSES or ph_title}
    strong_class = bool(classes)
    find = _has(head, _FIND_APIS)
    enum = b"EnumWindows" in head or b"EnumChildWindows" in head
    text = _has(head, _TEXT_APIS)
    fg = b"GetForegroundWindow" in head
    hits: list[Hit] = []
    if find and classes:
        hits.append((20, "Looks for process-monitor windows by class (FindWindow + "
                     + ", ".join(sorted(classes)) + ")"))
    if (find or enum) and len(titles) >= 2:
        hits.append((20 if len(titles) >= 3 else 15,
                     "Looks for process-monitor window titles: " + ", ".join(titles)))
    if enum and text and titles:
        hits.append((15, "Lists all windows and reads their titles or classes, and has monitor titles"))
    if fg and text and titles:
        hits.append((10, "Reads the active window title and has process-monitor titles"))
    debug = _has(head, _DEBUG_APIS)
    strong_dbg = [a for a in debug if a != b"IsDebuggerPresent"]
    monitor_evidence = len(names) >= 2 or strong_class or len(titles) >= 2
    if monitor_evidence and (strong_dbg or len(debug) >= 2):
        hits.append((15, "Debugger checks (" + ", ".join(a.decode() for a in debug)
                     + ") together with process-monitor names (anti-analysis)"))
    return hits


def static_hits(head: bytes, kind: str) -> list[Hit]:
    """Anti-monitoring hits for a PE, ELF or script. Other kinds return []."""
    if kind not in ("pe", "elf", "script"):
        return []
    hits: list[Hit] = []
    found: set[str] = set()
    if kind in ("pe", "script"):
        found |= {m.group().decode(errors="replace").lower() for m in _WIN_RX.finditer(head)}
        found |= {m.group().decode("utf-16le", errors="replace").lower() for m in _WIN_RX16.finditer(head)}
    lin: set[str] = set()
    if kind in ("elf", "script"):
        lin = {m.group(1).decode().lower() for m in _LIN_RX.finditer(head)}
        if lin and not _LINUX_PROC_CHECK.search(head) and kind == "script":
            lin = set()     # a script that only mentions "htop" (e.g. an installer) is fine
    names = sorted(found | lin)
    if len(names) >= 4:
        hits.append((40, "Checks for process-monitoring tools (may hide when Task Manager is open): "
                     + ", ".join(names[:6])))
    elif len(names) >= 2:
        hits.append((25, "Checks for process-monitoring tools: " + ", ".join(names)))
    if names and kind == "pe" and any(a in head for a in _ENUM_APIS):
        hits.append((10, "Lists running processes (process-enumeration API)"))
    if kind == "pe" and _TASKMGR_CLASS.search(head):
        hits.append((30, "Looks for the Task Manager window (TaskManagerWindow class)"))
    if kind == "pe":
        hits.extend(_window_hits(head, names))
    return hits


# --------------------------------------------------------------------------------------
# Live decoy probe
# --------------------------------------------------------------------------------------

@dataclass
class ProbeResult:
    findings: list[SystemFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    decoys: list[str] = field(default_factory=list)
    watched: int = 0
    window_decoys: list[str] = field(default_factory=list)


class _Decoys:
    """Start and stop harmless decoy processes with monitor names."""

    def __init__(self, names: tuple[str, ...] | None = None):
        self.dir = Path(tempfile.mkdtemp(prefix="waregone-decoy-"))
        self.procs: list[subprocess.Popen] = []
        self.names = names or (N.WINDOWS_DECOYS if sys.platform == "win32" else N.LINUX_DECOYS)
        self.started: list[str] = []

    def start(self) -> None:
        self.started = []
        for n in self.names:
            try:
                self.procs.append(self._spawn(n))
                self.started.append(n)
            except OSError:
                continue

    def _spawn(self, name: str) -> subprocess.Popen:
        dst = self.dir / name
        if sys.platform == "win32":
            src = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
            if not dst.exists():
                shutil.copyfile(src, dst)
            return subprocess.Popen([str(dst), "-n", "86400", "127.0.0.1"], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=0x08000000)  # CREATE_NO_WINDOW
        sleep = shutil.which("sleep") or "/bin/sleep"
        if not dst.exists():
            os.symlink(sleep, dst)   # the process name (comm) comes from the link name
        return subprocess.Popen([str(dst), "86400"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @property
    def pids(self) -> set[int]:
        return {p.pid for p in self.procs}

    def stop(self) -> None:
        for p in self.procs:
            try:
                p.kill()
                p.wait(timeout=5)
            except Exception:
                pass
        self.procs.clear()

    def cleanup(self) -> None:
        self.stop()
        shutil.rmtree(self.dir, ignore_errors=True)


def _cpu_sample(psutil, pids: set[int] | None, skip: set[int]) -> dict[int, tuple[float, str, str, str]]:
    """pid -> (cpu seconds, name, status, identity) for all (or the given) processes."""
    out = {}
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        if p.pid in skip or (pids is not None and p.pid not in pids):
            continue
        try:
            t = p.cpu_times()
            ident = (p.info.get("exe") or "") + "\0" + " ".join(p.info.get("cmdline") or [])
            out[p.pid] = (t.user + t.system, p.info.get("name") or "", p.status(), ident)
        except Exception:
            continue
    return out


def _phase(psutil, seconds: float, pids, skip, sleep: Callable[[float], None]):
    a = _cpu_sample(psutil, pids, skip)
    t0 = time.monotonic()
    sleep(seconds)
    b = _cpu_sample(psutil, pids, skip)
    dt = max(1e-3, time.monotonic() - t0)
    cpu = {pid: (b[pid][0] - a[pid][0]) / dt * 100 for pid in a if pid in b}
    return a, b, cpu


def _title(kind: str, name: str, pid: int, procs: list[str], wins: list[str]) -> str:
    head = f"Process {name} (PID {pid}) hides "
    p = procs[0] if procs else "a monitor name"
    w = wins[0] if wins else "Task Manager"
    if kind == "process":
        return head + f"when a process named {p} runs"
    if kind == "window":
        return head + f"when a {w} window exists"
    if kind == "either":
        return head + f"when a process named {p} runs and when a {w} window exists"
    return head + "when a process monitor is open"


def probe(seconds: float = 5.0, cycles: int = 2, min_cpu: float = 5.0, pids: set[int] | None = None,
          decoy_names: tuple[str, ...] | None = None, progress: Callable[[str], None] | None = None,
          sleep: Callable[[float], None] = time.sleep, *, windows: bool = True,
          visible_windows: bool = False, split: bool = False, process_decoys=None,
          window_decoys=None) -> ProbeResult:
    """Run the decoy test. Takes about 3 * seconds * cycles (5 * seconds * cycles with `split`).

    A process is reported when, in every cycle, it used at least `min_cpu` percent of one
    CPU before the decoys started, dropped to a quarter of that (or stopped) while they
    ran, and recovered after they stopped. A process that exits while the decoys run and
    starts again (same program and command line) after they stop is also reported.

    windows: also create decoy monitor windows (Windows: Task Manager, Process Explorer ...;
    Linux: X11 only, skipped without a display) together with the decoy processes.
    visible_windows: show the windows (small, minimized, off-screen) instead of hidden ones.
    split: run one phase with decoy processes only and one phase with decoy windows only,
    so a finding says which of the two triggers the hiding.
    process_decoys, window_decoys: controllers (start, stop, cleanup, started) for tests.
    """
    res = ProbeResult()
    try:
        import psutil  # type: ignore
    except ImportError:
        res.notes.append("The decoy test needs psutil (pip install 'waregone[realtime]').")
        return res
    say = progress or (lambda _m: None)
    skip = {os.getpid(), os.getppid()}       # the decoys are added to this set when they start
    pdec = process_decoys if process_decoys is not None else _Decoys(decoy_names)
    wdec = None
    if windows:
        if window_decoys is not None:
            wdec = window_decoys
        else:
            from .decoywin import DecoyWindows
            wdec = DecoyWindows(visible=visible_windows)
    plan: list[tuple[str, list]] = ([("process", [pdec]), ("window", [wdec])] if split and wdec is not None
                                    else [("both", [pdec] + ([wdec] if wdec is not None else []))])
    per_key: dict[str, list[dict[int, str]]] = {}
    respawned: dict[tuple[str, str], tuple[str, int]] = {}
    names: dict[int, str] = {}
    win_notes: set[str] = set()
    try:
        for c in range(max(1, cycles)):
            say(f"cycle {c + 1}/{cycles}: measure normal CPU use")
            _, base_b, base = _phase(psutil, seconds, pids, skip, sleep)
            for key, ctrls in plan:
                win_ok = False
                for ctl in ctrls:
                    ok = ctl.start()
                    if ctl is wdec:
                        win_ok = bool(getattr(ctl, "started", ok))
                        if not win_ok:
                            win_notes.add("Decoy windows were not made: "
                                          + (getattr(ctl, "error", "") or "unknown reason"))
                if key == "window" and not win_ok:
                    for ctl in ctrls:
                        ctl.stop()
                    continue            # split mode and no window: nothing to test in this phase
                kind = "process" if key == "both" and wdec is not None and not win_ok else key
                if pdec in ctrls:
                    res.decoys = list(getattr(pdec, "started", []))
                if win_ok:
                    res.window_decoys = list(wdec.started)
                skip = skip | set(getattr(pdec, "pids", set()))
                label = {"process": "decoy processes", "window": "decoy windows"}.get(kind, "decoys")
                say(f"cycle {c + 1}/{cycles}: start {label}")
                sleep(min(1.0, seconds / 3))           # give the malware time to see the decoys
                _on_a, on_b, on = _phase(psutil, seconds, pids, skip, sleep)
                for ctl in ctrls:
                    ctl.stop()
                say(f"cycle {c + 1}/{cycles}: {label} stopped, measure recovery")
                sleep(min(1.0, seconds / 3))
                _off_a, off_b, off = _phase(psutil, seconds, pids, skip, sleep)

                flagged: dict[int, str] = {}
                for pid, b in base.items():
                    if b < min_cpu:
                        continue
                    names[pid] = base_b[pid][1]
                    status_on = on_b.get(pid, (0, "", "", ""))[2]
                    if pid in on and pid in off and (on[pid] <= b * 0.25 or status_on == "stopped") \
                            and off[pid] >= b * 0.5:
                        flagged[pid] = f"CPU {b:.0f}% -> {on[pid]:.0f}% with {label} -> {off[pid]:.0f}% after"
                    elif pid not in on_b and pid not in off_b:
                        ident = base_b[pid][3]
                        for npid, v in off_b.items():
                            if npid not in base_b and npid not in on_b and v[3] == ident and ident.strip("\0 "):
                                respawned[(kind, ident)] = (v[1], npid)
                per_key.setdefault(kind, []).append(flagged)
                res.watched = max(res.watched, len(base))
    finally:
        for ctl in {id(x): x for _, cs in plan for x in cs}.values():
            try:
                (ctl.cleanup if hasattr(ctl, "cleanup") else ctl.stop)()
            except Exception:       # noqa: BLE001 - cleanup must not hide the real error
                pass

    common: dict[int, set[str]] = {}
    detail: dict[int, list[str]] = {}
    for key, lst in per_key.items():
        com = set(lst[0])
        for fl in lst[1:]:
            com &= set(fl)
        for pid in com:
            common.setdefault(pid, set()).add(key)
            detail.setdefault(pid, []).extend(fl[pid] for fl in lst)
    ncycles = max((len(v) for v in per_key.values()), default=0)
    for pid in sorted(common):
        keys = common[pid]
        kind = "either" if {"process", "window"} <= keys else next(iter(keys))
        trigger = {"both": "process or window", "either": "process and window"}.get(kind, kind)
        res.findings.append(SystemFinding(
            category="anti_monitor", severity="malicious" if ncycles >= 2 else "suspicious",
            title=_title(kind, names.get(pid, "?"), pid, res.decoys, res.window_decoys),
            detail="; ".join(detail[pid]), pid=pid, score=60,
            evidence={"cycles": detail[pid], "decoys": res.decoys, "window_decoys": res.window_decoys,
                      "trigger": trigger}))
    for (kind, ident), (name, npid) in respawned.items():
        what = {"process": "decoy monitor processes", "window": "decoy monitor windows"}.get(
            kind, "the decoy monitors")
        res.findings.append(SystemFinding(
            category="anti_monitor", severity="suspicious",
            title=f"Process {name} exited while {what} ran and started again after",
            detail=ident.replace("\0", " "), pid=npid, score=40,
            evidence={"trigger": kind, "decoys": res.decoys, "window_decoys": res.window_decoys}))
    if not res.decoys:
        res.notes.append("No decoy process could be started.")
    res.notes.extend(sorted(win_notes))
    res.notes.append(f"{res.watched} processes were watched. Processes of other users are only "
                     "watched when you run as root or Administrator.")
    res.notes.append("The decoy test finds malware that watches the process list by name or looks for "
                     "a monitor window. Malware that looks for user input or a debugger is not found by it.")
    return res
