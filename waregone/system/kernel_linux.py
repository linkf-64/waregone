"""Linux kernel-integrity checks (rootkit detection by cross-view comparison).

A kernel rootkit hides its processes, modules and network ports by changing what one
kernel interface returns (for example, it hooks getdents so a PID is missing from the
/proc listing). The kernel usually still shows the object through another interface.
These checks compare two or more views and report the differences:

* hidden processes - /proc listing  vs  kill(pid, 0) and stat(/proc/PID) for every PID
* hidden modules   - /proc/modules  vs  /sys/module and /proc/kallsyms
* hidden ports     - /proc/net/tcp  vs  bind() on every port
* kernel taint, /etc/ld.so.preload, LD_PRELOAD and loaded eBPF programs

LIMITS: this code runs in user mode. A rootkit that controls the kernel completely can
hide from every user-mode view at the same time. A clean result lowers the risk; it is
not proof. Run as root for complete results. For full certainty, boot from trusted
media and examine the disk offline.

All paths are parameters so that tests can use a fake /proc and /sys tree.
"""
from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import subprocess
from pathlib import Path

from .report import SystemFinding

TAINT_FLAGS = {
    0: ("P", "proprietary module loaded"), 1: ("F", "module was force-loaded"),
    2: ("S", "kernel running on an out-of-spec system"), 3: ("R", "module was force-unloaded"),
    4: ("M", "machine check exception"), 5: ("B", "bad page referenced"),
    6: ("U", "taint requested by user space"), 7: ("D", "kernel died recently (oops)"),
    8: ("A", "ACPI table overridden"), 9: ("W", "kernel warning occurred"),
    10: ("C", "staging driver loaded"), 11: ("I", "firmware bug workaround"),
    12: ("O", "out-of-tree module loaded"), 13: ("E", "unsigned module loaded"),
    14: ("L", "soft lockup occurred"), 15: ("K", "kernel live-patched"),
    16: ("X", "auxiliary taint"), 17: ("T", "built with struct randomization plugin"),
    18: ("N", "in-kernel test taint"),
}
# Taint bits that rootkit loading commonly causes.
TAINT_SUSPECT = {1, 3, 13}
# Names in /proc/kallsyms "[...]" that are not modules.
KALLSYMS_PSEUDO = ("bpf", "__builtin__")
BPF_TRACE_TYPES = {"kprobe", "tracepoint", "raw_tracepoint", "tracing", "lsm", "perf_event", "raw_tracepoint_writable"}


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


# --------------------------------------------------------------------------------------
# Hidden processes
# --------------------------------------------------------------------------------------

def _listed_pids(proc: Path) -> set[int]:
    return {int(d) for d in os.listdir(proc) if d.isdigit()}


def _pid_max(proc: Path) -> int:
    try:
        return int((proc / "sys/kernel/pid_max").read_text().strip())
    except (OSError, ValueError):
        return 1 << 22


def _is_thread(proc: Path, pid: int) -> bool | None:
    """True if pid is a thread (not a thread-group leader); None if unknown."""
    try:
        for line in (proc / str(pid) / "status").read_text().splitlines():
            if line.startswith("Tgid:"):
                return int(line.split()[1]) != pid
    except (OSError, ValueError):
        return None
    return None


def proc_hidepid(proc: Path = Path("/proc")) -> bool:
    """True if /proc is mounted with hidepid (other users' processes are hidden on purpose)."""
    try:
        for line in (Path(proc) / "self/mountinfo").read_text().splitlines():
            parts = line.split()
            if len(parts) > 4 and parts[4] == "/proc" and ("hidepid=" in line or "subset=pid" in line):
                return not any(o in line for o in ("hidepid=0", "hidepid=off"))
    except OSError:
        pass
    return False


def _signal_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError as e:
        return e.errno == errno.EPERM


def hidden_processes(proc: Path = Path("/proc"), max_pid: int | None = None,
                     use_signals: bool | None = None) -> list[SystemFinding]:
    """PIDs that exist (stat or kill) but are missing from the /proc listing.

    Threads are excluded (their /proc/TID entry is reachable but never listed). Every
    candidate is checked again after a new listing, so short-lived processes do not count.
    """
    proc = Path(proc)
    if use_signals is None:
        use_signals = proc == Path("/proc")
    if use_signals and not is_root() and proc_hidepid(proc):
        return []      # hidepid hides other users' processes on purpose; see run_all() note
    listed = _listed_pids(proc)
    top = max_pid or _pid_max(proc)
    cand: dict[int, str] = {}
    for pid in range(1, top + 1):
        if pid in listed:
            continue
        if use_signals:
            if not _signal_exists(pid):
                continue
            how = "kill(0) finds it"
        else:
            how = ""
        if os.path.exists(proc / str(pid)):
            how = (how + ", " if how else "") + f"{proc}/{pid} exists"
        elif not use_signals:
            continue
        cand[pid] = how
    if not cand:
        return []
    relisted = _listed_pids(proc)
    out = []
    for pid, how in sorted(cand.items()):
        if pid in relisted:
            continue
        if use_signals and not _signal_exists(pid):
            continue               # it exited
        thread = _is_thread(proc, pid)
        if thread:
            continue
        name = ""
        try:
            name = (proc / str(pid) / "comm").read_text().strip()
        except OSError:
            pass
        out.append(SystemFinding(
            category="kernel", severity="malicious", score=80, pid=pid,
            title=f"Hidden process: PID {pid} {name}".strip(),
            detail=f"The PID is missing from the {proc} listing, but {how}. "
                   "A rootkit hides processes this way.",
            evidence={"thread_check": "unknown" if thread is None else "not a thread"}))
    return out


# --------------------------------------------------------------------------------------
# Hidden kernel modules
# --------------------------------------------------------------------------------------

def _proc_modules(proc: Path) -> set[str]:
    try:
        return {ln.split()[0] for ln in (proc / "modules").read_text().splitlines() if ln.strip()}
    except OSError:
        return set()


def hidden_modules(proc: Path = Path("/proc"), sys_root: Path = Path("/sys")) -> list[SystemFinding]:
    """Modules that /sys/module or /proc/kallsyms show but /proc/modules does not."""
    proc, sys_root = Path(proc), Path(sys_root)
    loaded = _proc_modules(proc)
    if not loaded and not (proc / "modules").exists():
        return []
    views: dict[str, set[str]] = {}
    mod_dir = sys_root / "module"
    try:
        for d in os.listdir(mod_dir):
            # Only loadable modules have "initstate"; built-in ones do not.
            if (mod_dir / d / "initstate").exists() and d not in loaded:
                views.setdefault(d, set()).add("/sys/module")
    except OSError:
        pass
    try:
        with open(proc / "kallsyms", "r", errors="replace") as f:
            seen: set[str] = set()
            for line in f:
                if line.endswith("]\n"):
                    m = line[line.rfind("[") + 1:-2].strip()
                    if m and m not in seen:
                        seen.add(m)
        for m in seen:
            if m not in loaded and not m.startswith(KALLSYMS_PSEUDO):
                views.setdefault(m, set()).add("/proc/kallsyms")
    except OSError:
        pass
    if not views:
        return []
    loaded = _proc_modules(proc)          # check again: a module may have just loaded
    out = []
    for m, where in sorted(views.items()):
        if m in loaded:
            continue
        out.append(SystemFinding(
            category="kernel", severity="malicious", score=80, path=m,
            title=f"Hidden kernel module: {m}",
            detail=f"Shown by {', '.join(sorted(where))} but missing from /proc/modules. "
                   "A rootkit removes itself from the module list this way."))
    return out


# --------------------------------------------------------------------------------------
# Taint, preload, eBPF
# --------------------------------------------------------------------------------------

def kernel_taint(proc: Path = Path("/proc"), sys_root: Path = Path("/sys")) -> list[SystemFinding]:
    """Decode the kernel taint flags and list out-of-tree / unsigned modules."""
    proc, sys_root = Path(proc), Path(sys_root)
    try:
        value = int((proc / "sys/kernel/tainted").read_text().strip())
    except (OSError, ValueError):
        return []
    if not value:
        return []
    flags = [(b, *TAINT_FLAGS.get(b, ("?", f"bit {b}"))) for b in range(32) if value >> b & 1]
    mods: dict[str, str] = {}
    try:
        for d in os.listdir(sys_root / "module"):
            try:
                t = (sys_root / "module" / d / "taint").read_text().strip()
            except OSError:
                continue
            if t:
                mods[d] = t
    except OSError:
        pass
    suspect = {b for b, *_ in flags} & TAINT_SUSPECT
    text = ", ".join(f"{c} ({why})" for _, c, why in flags)
    detail = f"Taint value {value}: {text}."
    if mods:
        detail += " Tainting modules: " + ", ".join(f"{m} [{t}]" for m, t in sorted(mods.items())) + "."
    detail += (" Out-of-tree and unsigned modules are often normal drivers (for example NVIDIA or "
               "VirtualBox). Check that you know every module in the list.")
    return [SystemFinding(category="kernel", severity="info", score=10 if suspect else 0,
                          title="Kernel is tainted", detail=detail,
                          evidence={"value": value, "flags": [c for _, c, _ in flags], "modules": mods})]


def preload_hooks(etc: Path = Path("/etc"), proc: Path = Path("/proc")) -> list[SystemFinding]:
    """/etc/ld.so.preload entries and LD_PRELOAD in process environments (user-mode rootkits)."""
    out = []
    pre = Path(etc) / "ld.so.preload"
    try:
        libs = [ln.strip() for ln in pre.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    except OSError:
        libs = []
    for lib in libs:
        risky = lib.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or not os.path.exists(lib)
        out.append(SystemFinding(
            category="kernel", severity="malicious" if risky else "suspicious", score=70 if risky else 40,
            path=lib, title=f"Library forced into every program: {lib}",
            detail=f"{pre} loads this library into every process. User-mode rootkits use this "
                   "to hide files and processes." + (" The file is missing or in a temporary folder."
                                                     if risky else " Check that you installed it.")))
    seen: dict[str, list[int]] = {}
    proc = Path(proc)
    for d in os.listdir(proc) if proc.exists() else []:
        if not d.isdigit():
            continue
        try:
            env = (proc / d / "environ").read_bytes()
        except OSError:
            continue
        for item in env.split(b"\0"):
            if item.startswith(b"LD_PRELOAD="):
                val = item[11:].decode(errors="replace")
                seen.setdefault(val, []).append(int(d))
    for val, pids in seen.items():
        risky = any(p.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) for p in val.replace(":", " ").split())
        out.append(SystemFinding(
            category="kernel", severity="suspicious" if risky else "info", score=35 if risky else 0,
            title=f"LD_PRELOAD={val} in {len(pids)} process(es)",
            detail="Programs such as game overlays use LD_PRELOAD normally. A library in a temporary "
                   "folder is suspicious.", evidence={"pids": pids[:20]}))
    return out


def ebpf_programs(run=subprocess.run) -> tuple[list[SystemFinding], list[str]]:
    """List loaded tracing-type eBPF programs (eBPF rootkits use these). Needs bpftool and root."""
    notes: list[str] = []
    tool = shutil.which("bpftool")
    if not tool:
        return [], ["bpftool is not installed: eBPF programs were not checked."]
    try:
        r = run([tool, "-j", "prog", "show"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return [], [f"bpftool failed: {e}"]
    if r.returncode != 0:
        return [], ["bpftool needs root: eBPF programs were not checked."]
    try:
        progs = json.loads(r.stdout or "[]")
    except ValueError:
        return [], ["bpftool output could not be read."]
    trace = [p for p in progs if p.get("type") in BPF_TRACE_TYPES]
    if not trace:
        return [], notes
    owners = sorted({o.get("comm", "?") for p in trace for o in p.get("pids", [])})
    detail = ", ".join(f"{p.get('name', '?')} ({p.get('type')})" for p in trace[:15])
    return [SystemFinding(
        category="kernel", severity="info", score=0, title=f"{len(trace)} tracing eBPF program(s) loaded",
        detail=f"{detail}. Loaded by: {', '.join(owners) or 'unknown'}. Security and monitoring tools "
               "(Falco, Tetragon, bpftrace, systemd) use these normally; eBPF rootkits also do.",
        evidence={"programs": trace[:50]})], notes


# --------------------------------------------------------------------------------------
# Hidden network ports
# --------------------------------------------------------------------------------------

def _proc_ports(proc: Path) -> set[int]:
    ports: set[int] = set()
    for name in ("net/tcp", "net/tcp6"):
        try:
            lines = (proc / name).read_text().splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            parts = ln.split()
            if len(parts) > 1 and ":" in parts[1]:
                ports.add(int(parts[1].rsplit(":", 1)[1], 16))
    return ports


def _port_in_use(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        return False
    except OSError as e:
        return e.errno == errno.EADDRINUSE
    finally:
        s.close()


def hidden_ports(proc: Path = Path("/proc"), first: int | None = None, last: int = 65535,
                 in_use=_port_in_use) -> list[SystemFinding]:
    """TCP ports that cannot be bound (in use) but are missing from /proc/net/tcp(6)."""
    proc = Path(proc)
    if first is None:
        first = 1 if is_root() else 1024
    listed = _proc_ports(proc)
    cand = [p for p in range(first, last + 1) if p not in listed and in_use(p)]
    if not cand:
        return []
    listed = _proc_ports(proc)
    out = []
    for port in cand:
        if port in listed or not in_use(port):
            continue
        out.append(SystemFinding(
            category="kernel", severity="malicious", score=70, title=f"Hidden TCP port {port}",
            detail="The port is in use, but /proc/net/tcp does not show it. Rootkits hide backdoor "
                   "ports this way. (Sockets of other network namespaces, such as containers, do not "
                   "cause this.)", evidence={"port": port}))
    return out


def run_all(ports: bool = False, proc: Path = Path("/proc"), sys_root: Path = Path("/sys"),
            etc: Path = Path("/etc")) -> tuple[list[SystemFinding], list[str]]:
    findings: list[SystemFinding] = []
    notes: list[str] = []
    if not is_root():
        notes.append("Not running as root: some processes, modules and ports cannot be read, so the "
                     "kernel checks are incomplete. Run 'sudo waregone system' for full results.")
        if proc_hidepid(proc):
            notes.append("/proc uses hidepid: the hidden-process check needs root and was skipped.")
    findings += hidden_processes(proc)
    findings += hidden_modules(proc, sys_root)
    findings += kernel_taint(proc, sys_root)
    findings += preload_hooks(etc, proc)
    f, n = ebpf_programs()
    findings += f
    notes += n
    if ports:
        findings += hidden_ports(proc)
    notes.append("Kernel checks run in user mode. A rootkit with full kernel control can hide from all "
                 "of them. For certainty, examine the disk from a trusted boot medium.")
    return findings, notes
