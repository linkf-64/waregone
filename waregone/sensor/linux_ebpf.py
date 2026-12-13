"""Linux kernel sensor: eBPF through bpftrace (primary) or bcc (secondary).

Needs root, a kernel with BTF, and `bpftrace` (or the python `bcc` module).
The eBPF programs are in `waregone/sensor/bpf/`. They print one line per event:
`WG<US>type<US>fields...` (see that module). `parse_line` turns a line into a raw
`SensorEvent`. `Judge` adds backend findings (`rootkit_behavior`).

Known-tool lists (all in this file, section "KNOWN TOOLS") say which program names
are normal for a behavior. A name on a list is NOT trusted by path: the comm name is
only 15 characters and a user can choose it. Judge raises the severity when the
program runs from /tmp, /dev/shm or a home folder.
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .base import KernelSensor, OnEvent
from .bpf import BCC_PROGRAM, BCC_TYPES, BPFTRACE_PROGRAMS, US
from .events import SensorEvent

# --------------------------------------------------------------------------------------
# KNOWN TOOLS (one place; edit here). Names are the kernel "comm" (max 15 characters).
# A name that ends with "*" is a prefix.
# --------------------------------------------------------------------------------------

#: Programs that normally load kernel modules.
MODULE_LOADERS = ("modprobe", "kmod", "systemd-udevd", "udevd", "systemd-modules*", "(modprobe)",
                  "insmod", "depmod", "dracut*", "mkinitcpio", "dkms", "kworker*")

#: Programs that normally load tracing / kprobe / LSM eBPF programs (root-owned, on purpose).
#: systemd, ananicy-cpp (CachyOS priority daemon) and libvirtd load eBPF on a normal system.
BPF_TOOLS = ("bpftrace", "bpftool", "systemd", "systemd-*", "(sd-*)", "falco", "falco-*", "tetragon",
             "tetragon-*", "cilium-agent", "ananicy-cpp", "libvirtd", "virtqemud", "tracee*", "pixie*",
             "parca-agent", "bcc*", "opensnoop*", "execsnoop*", "perf")

#: Programs that normally call setuid(0) / setresuid(0) while the real uid is not 0.
SETUID_HELPERS = ("sudo", "su", "pkexec", "passwd", "unix_chkpwd", "doas", "newgrp", "chsh", "chfn",
                  "gpasswd", "mount", "umount", "fusermount", "fusermount3", "ping", "crontab", "at",
                  "sudoedit", "polkit-agent-*", "login", "sshd", "sshd-session", "snap-confine",
                  "bwrap", "newuidmap", "newgidmap", "chage", "expiry", "ssh-keysign", "Xorg", "Xwayland")

#: Debuggers: a ptrace attach to a process that is not their child is normal for them.
DEBUGGERS = ("gdb", "gdbserver", "strace", "ltrace", "lldb", "lldb-server", "rr", "valgrind*", "dlv",
             "perf", "bpftrace", "sysdig", "py-spy", "rbspy", "pstack", "eu-stack", "crash",
             "criu", "reptyr", "systemd-coredump", "code", "gdb-multiarch")

#: Security tools. A kill -9 / -STOP from another program is reported.
SECURITY_TOOLS = ("waregone", "clamd", "clamav-daemon", "freshclam", "clamonacc", "auditd", "falco",
                  "tetragon", "osqueryd", "wazuh-agent", "ossec-*", "rkhunter", "chkrootkit", "aide",
                  "samhain", "tripwire", "crowdsec", "fail2ban-serve*", "apparmor*", "tracee*", "sysmon")

#: Programs that may stop services (systemd sends SIGKILL after a timeout; shells in a stop script).
SERVICE_MANAGERS = ("systemd", "systemctl", "init", "service", "supervisord", "runit", "s6-*")

#: eBPF program types that can observe or change the kernel (enum bpf_prog_type).
BPF_PROG_TYPES = {0: "unspec", 1: "socket_filter", 2: "kprobe", 3: "sched_cls", 4: "sched_act",
                  5: "tracepoint", 6: "xdp", 7: "perf_event", 8: "cgroup_skb", 9: "cgroup_sock",
                  13: "sock_ops", 15: "cgroup_device", 17: "raw_tracepoint", 24: "raw_tracepoint_writable",
                  26: "tracing", 27: "struct_ops", 28: "ext", 29: "lsm", 31: "syscall", 32: "netfilter"}
SENSITIVE_BPF_TYPES = {2, 5, 7, 17, 24, 26, 29}

PTRACE_NAMES = {4: "PTRACE_POKETEXT", 5: "PTRACE_POKEDATA", 16: "PTRACE_ATTACH", 0x4206: "PTRACE_SEIZE"}
SIGNAMES = {9: "SIGKILL", 19: "SIGSTOP"}
UNTRUSTED_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/run/user/", "/root/", "/memfd:")

STRLEN = 200   # BPFTRACE_STRLEN: longest string the program copies


def _match(name: str, patterns: tuple[str, ...]) -> bool:
    for p in patterns:
        if p.endswith("*"):
            if name.startswith(p[:-1]):
                return True
        elif name == p:
            return True
    return False


# --------------------------------------------------------------------------------------
# Parsing (pure)
# --------------------------------------------------------------------------------------

def _int(s: str, default: int | None = None) -> int | None:
    try:
        return int(s)
    except (TypeError, ValueError):
        return default


# type -> (number of fields after the type, names). The last names are free text.
_FIELDS = {
    "exec": ("pid", "uid", "ppid", "comm", "filename"),
    "exit": ("pid", "uid", "code", "comm"),
    "modload": ("pid", "uid", "comm", "name"),
    "modfree": ("pid", "uid", "comm", "name"),
    "memfd": ("pid", "uid", "flags", "comm", "name"),
    "ptrace": ("pid", "uid", "request", "target", "comm"),
    "bpf": ("pid", "uid", "cmd", "progtype", "comm"),
    "modsys": ("pid", "uid", "fd", "comm", "what"),
    "kill": ("pid", "uid", "target", "sig", "comm"),
    "setuid": ("pid", "uid", "newuid", "comm", "what"),
}


def event_from_fields(kind: str, values: list[str]) -> SensorEvent | None:
    """Make a raw event from a type word and its field values. None if the shape is wrong."""
    names = _FIELDS.get(kind)
    if names is None or len(values) != len(names):
        return None
    f = dict(zip(names, values))
    pid, uid = _int(f["pid"]), _int(f["uid"])
    if pid is None:
        return None
    comm = f.get("comm", "")
    if kind == "exec":
        return SensorEvent("process_start", pid, _int(f["ppid"]), comm, f["filename"], uid=uid,
                           evidence={"filename": f["filename"]})
    if kind == "exit":
        return SensorEvent("process_exit", pid, None, comm, uid=uid, evidence={"exit_code": _int(f["code"])})
    if kind in ("modload", "modfree"):
        return SensorEvent("module_load" if kind == "modload" else "module_unload", pid, None, f["name"],
                           uid=uid, detail=f"by {comm} (pid {pid})", evidence={"by": comm, "pid": pid})
    if kind == "memfd":
        return SensorEvent("memfd_create", pid, None, comm, uid=uid, detail=f"memfd_create({f['name']!r})",
                           evidence={"memfd_name": f["name"], "flags": _int(f["flags"])})
    if kind == "ptrace":
        req, target = _int(f["request"]), _int(f["target"])
        return SensorEvent("ptrace", pid, None, comm, uid=uid,
                           detail=f"{PTRACE_NAMES.get(req, req)} on pid {target}",
                           evidence={"request": req, "request_name": PTRACE_NAMES.get(req, ""), "target": target})
    if kind == "bpf":
        t = _int(f["progtype"], -1)
        tname = BPF_PROG_TYPES.get(t, "unknown" if t != -1 else "unreadable")
        return SensorEvent("bpf_load", pid, None, comm, uid=uid, detail=f"BPF_PROG_LOAD type {tname}",
                           evidence={"prog_type": t, "prog_type_name": tname})
    if kind == "modsys":
        return SensorEvent("module_load", pid, None, "", uid=uid, detail=f"{f['what']} by {comm}",
                           evidence={"syscall": f["what"], "fd": _int(f["fd"]), "by": comm, "pid": pid})
    if kind == "kill":
        sig = _int(f["sig"])
        return SensorEvent("kill", pid, None, comm, uid=uid,
                           detail=f"{SIGNAMES.get(sig, sig)} to pid {_int(f['target'])}",
                           evidence={"target": _int(f["target"]), "signal": sig})
    if kind == "setuid":
        return SensorEvent("setuid", pid, None, comm, uid=uid, detail=f"{f['what']}(0) from uid {uid}",
                           evidence={"syscall": f["what"], "new_uid": _int(f["newuid"], 0)})
    return None


def parse_printf(text: str) -> SensorEvent | None:
    """Parse the text of one `WG<US>...` printf line (no newline needed)."""
    text = text.rstrip("\r\n")
    if not text.startswith("WG" + US):
        return None
    parts = text.split(US, 2)
    if len(parts) < 3:
        return None
    kind = parts[1]
    names = _FIELDS.get(kind)
    if names is None:
        return None
    values = parts[2].split(US, len(names) - 1)     # free text is last: extra separators stay in it
    return event_from_fields(kind, values)


def parse_line(line: str | bytes) -> SensorEvent | None:
    """One line of bpftrace output (`-f json` or plain text) -> raw SensorEvent, or None.

    Also returns an "error" event for lost-event notices and for bpftrace error lines.
    Never raises.
    """
    try:
        if isinstance(line, bytes):
            line = line.decode("utf-8", "replace")
        line = line.strip("\r\n")
        if not line.strip():
            return None
        if line.lstrip().startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                return None
            if not isinstance(obj, dict):
                return None
            typ = obj.get("type")
            data = obj.get("data")
            if typ == "printf" and isinstance(data, str):
                return parse_printf(data)
            if typ == "lost_events":
                n = data.get("events") if isinstance(data, dict) else data
                return SensorEvent("error", detail=f"The kernel dropped {n} events (too many events).",
                                   severity="info", evidence={"lost": n})
            return None      # attached_probes, time, map, ...
        if line.startswith("WG" + US):
            return parse_printf(line)
        if line.startswith("Lost ") and "events" in line:
            return SensorEvent("error", detail=line.strip(), severity="info")
        if line.startswith(("ERROR", "stdin:", "<stdin>:", "Error")):
            return SensorEvent("error", detail=line.strip(), severity="info")
    except Exception:       # pragma: no cover - parse must never raise
        return None
    return None


# --------------------------------------------------------------------------------------
# /proc helpers (best effort, injectable root for tests)
# --------------------------------------------------------------------------------------

class ProcReader:
    def __init__(self, root: Path | str = "/proc") -> None:
        self.root = Path(root)

    def cmdline(self, pid: int) -> list[str]:
        try:
            raw = (self.root / str(pid) / "cmdline").read_bytes()
        except OSError:
            return []
        return [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a][:64]

    def exe(self, pid: int) -> str:
        try:
            return os.readlink(self.root / str(pid) / "exe")
        except OSError:
            return ""

    def comm(self, pid: int) -> str:
        try:
            return (self.root / str(pid) / "comm").read_text(errors="replace").strip()
        except OSError:
            return ""

    def ppid(self, pid: int) -> int | None:
        try:
            data = (self.root / str(pid) / "stat").read_text(errors="replace")
            return int(data.rsplit(")", 1)[1].split()[1])      # field 4, after "(comm)"
        except (OSError, ValueError, IndexError):
            return None

    def fd_target(self, pid: int, fd: int) -> str:
        try:
            return os.readlink(self.root / str(pid) / "fd" / str(fd))
        except OSError:
            return ""


def _untrusted(path: str) -> bool:
    return path.startswith(UNTRUSTED_DIRS)


# --------------------------------------------------------------------------------------
# Findings (backend specific)
# --------------------------------------------------------------------------------------

class Judge:
    """Look at one raw event and return findings (rootkit_behavior) for it."""

    def __init__(self, proc: ProcReader | None = None, own_pids: set[int] | None = None) -> None:
        self.proc = proc or ProcReader()
        self.own_pids = own_pids if own_pids is not None else {os.getpid()}

    def _finding(self, ev: SensorEvent, severity: str, detail: str, **evidence) -> SensorEvent:
        return SensorEvent("rootkit_behavior", ev.pid, ev.ppid, ev.name, ev.path, detail=detail,
                           severity=severity, uid=ev.uid, evidence={"trigger": ev.kind, **evidence},
                           source=ev.source)

    def judge(self, ev: SensorEvent) -> list[SensorEvent]:
        try:
            fn = {"ptrace": self._ptrace, "bpf_load": self._bpf, "kill": self._kill,
                  "setuid": self._setuid, "module_load": self._module}.get(ev.kind)
            return fn(ev) if fn else []
        except Exception:       # pragma: no cover - defensive
            return []

    def _exe(self, ev: SensorEvent) -> str:
        return ev.path or (self.proc.exe(ev.pid) if ev.pid else "")

    def _ptrace(self, ev: SensorEvent) -> list[SensorEvent]:
        req, target = ev.evidence.get("request"), ev.evidence.get("target")
        if target is None or ev.pid is None or target == ev.pid or ev.pid in self.own_pids:
            return []
        if _match(ev.name, DEBUGGERS):
            return []
        parent = self.proc.ppid(target)
        if parent == ev.pid:
            return []          # a child: its own debugger or a launcher
        exe = self._exe(ev)
        poke = req in (4, 5)
        sev = "malicious" if poke or _untrusted(exe) else "suspicious"
        where = "target process is gone" if parent is None else f"target parent is pid {parent}"
        return [self._finding(ev, sev,
                              f"{ev.name} (pid {ev.pid}) used {PTRACE_NAMES.get(req, req)} on pid {target}, "
                              f"which is not its child ({where}). This is how code injection works.",
                              target=target, request=req)]

    def _module(self, ev: SensorEvent) -> list[SensorEvent]:
        if "syscall" not in ev.evidence:      # only the init_module / finit_module syscalls
            return []
        by = ev.evidence.get("by", "")
        if _match(by, MODULE_LOADERS) or ev.pid in self.own_pids:
            return []
        module = ""
        fd = ev.evidence.get("fd")
        if isinstance(fd, int) and fd >= 0 and ev.pid:
            module = self.proc.fd_target(ev.pid, fd)
        exe = self.proc.exe(ev.pid) if ev.pid else ""
        sev = "malicious" if _untrusted(exe) or _untrusted(module) else "suspicious"
        return [self._finding(ev, sev,
                              f"{by} (pid {ev.pid}) loaded a kernel module with {ev.evidence['syscall']}"
                              f"{' (' + module + ')' if module else ''}. It is not modprobe, udev or kmod.",
                              module=module, exe=exe)]

    def _bpf(self, ev: SensorEvent) -> list[SensorEvent]:
        t = ev.evidence.get("prog_type", -1)
        if ev.pid in self.own_pids or _match(ev.name, BPF_TOOLS):
            return []
        if t != -1 and t not in SENSITIVE_BPF_TYPES:
            return []
        exe = self._exe(ev)
        sev = "malicious" if _untrusted(exe) else "suspicious"
        what = ev.evidence.get("prog_type_name", "?")
        why = ("The program type is unknown, so the load may be a tracing or LSM program."
               if t == -1 else "This type can watch or change the kernel.")
        return [self._finding(ev, sev,
                              f"{ev.name} (pid {ev.pid}) loaded an eBPF program of type {what}. {why} "
                              "It is not a known eBPF tool.", prog_type=t, exe=exe)]

    def _kill(self, ev: SensorEvent) -> list[SensorEvent]:
        target = ev.evidence.get("target")
        sig = ev.evidence.get("signal")
        if target is None or ev.pid in self.own_pids or _match(ev.name, SERVICE_MANAGERS):
            return []
        tcomm = self.proc.comm(target)
        tcmd = self.proc.cmdline(target)
        is_tool = target in self.own_pids or _match(tcomm, SECURITY_TOOLS) or any(
            Path(a).name == "waregone" or a == "waregone" or a.endswith("/waregone") for a in tcmd[:3]) or any(
            a in ("-m",) and i + 1 < len(tcmd) and tcmd[i + 1] == "waregone" for i, a in enumerate(tcmd[:3]))
        if not is_tool or _match(ev.name, (tcomm,) if tcomm else ()):
            return []
        sev = "malicious" if sig == 9 else "suspicious"
        return [self._finding(ev, sev,
                              f"{ev.name} (pid {ev.pid}) sent {SIGNAMES.get(sig, sig)} to the security tool "
                              f"{tcomm or '?'} (pid {target}). Malware does this to blind a defender.",
                              target=target, target_name=tcomm, signal=sig)]

    def _setuid(self, ev: SensorEvent) -> list[SensorEvent]:
        if ev.pid in self.own_pids or _match(ev.name, SETUID_HELPERS):
            return []
        exe = self._exe(ev)
        sev = "malicious" if _untrusted(exe) else "suspicious"
        return [self._finding(ev, sev,
                              f"{ev.name} (pid {ev.pid}, uid {ev.uid}) called {ev.evidence.get('syscall')}(0) "
                              "to become root. It is not a known setuid helper (sudo, su, pkexec ...). "
                              "This can be a privilege escalation exploit.", exe=exe)]


# --------------------------------------------------------------------------------------
# Rate limit
# --------------------------------------------------------------------------------------

class RateLimiter:
    """Token bucket per class. Dropped events are counted and reported as one summary."""

    def __init__(self, rate: float = 400.0, burst: float = 800.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.rate, self.burst, self.clock = rate, burst, clock
        self.tokens: dict[str, float] = {}
        self.stamp: dict[str, float] = {}
        self.dropped = 0
        self.dropped_since = clock()

    def allow(self, cls: str) -> bool:
        now = self.clock()
        t = min(self.burst, self.tokens.get(cls, self.burst) + (now - self.stamp.get(cls, now)) * self.rate)
        self.stamp[cls] = now
        if t >= 1.0:
            self.tokens[cls] = t - 1.0
            return True
        self.tokens[cls] = t
        self.dropped += 1
        return False

    def summary(self, force: bool = False) -> SensorEvent | None:
        """A summary event if events were dropped and a second has passed."""
        now = self.clock()
        if self.dropped and (force or now - self.dropped_since >= 1.0):
            n, span = self.dropped, max(now - self.dropped_since, 0.001)
            self.dropped, self.dropped_since = 0, now
            return SensorEvent("error", detail=f"Event flood: {n} events dropped in {span:.0f} s "
                                               "(rate limit). A fork bomb or a busy system can cause this.",
                               severity="info", evidence={"dropped": n})
        if not self.dropped:
            self.dropped_since = now
        return None


_FLOOD_CLASS = {"process_start": "proc", "process_exit": "proc", "module_unload": "proc"}


# --------------------------------------------------------------------------------------
# Common sensor logic
# --------------------------------------------------------------------------------------

class _EbpfSensor(KernelSensor):
    platform = "linux"
    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.proc = options.get("proc") or ProcReader()
        self.judge = Judge(self.proc, {os.getpid()})
        self.limiter = RateLimiter(rate=options.get("rate", 400.0), burst=options.get("burst", 800.0))

    @staticmethod
    def _base_checks(tool_ok: bool, tool_reason: str) -> tuple[bool, str]:
        try:
            if not sys.platform.startswith("linux"):
                return False, "Linux only"
            if os.geteuid() != 0:
                return False, "needs root (run with sudo)"
            if not tool_ok:
                return False, tool_reason
            if not os.path.exists("/sys/kernel/btf/vmlinux"):
                return False, "kernel has no BTF (/sys/kernel/btf/vmlinux is missing)"
            return True, ""
        except Exception as e:     # pragma: no cover - never raise
            return False, str(e)

    def _handle(self, ev: SensorEvent, emit: OnEvent) -> None:
        """Rate limit, enrich, judge, emit."""
        flood = self.limiter.summary()
        if flood is not None:
            emit(flood)
        if ev.kind == "error":
            emit(ev)
            return
        if not self.limiter.allow(_FLOOD_CLASS.get(ev.kind, "other")):
            return
        if ev.kind == "process_start" and ev.pid:
            self._enrich_exec(ev)
        emit(ev)
        for f in self.judge.judge(ev):
            emit(f)

    def _enrich_exec(self, ev: SensorEvent) -> None:
        ev.cmdline = self.proc.cmdline(ev.pid)
        fn = ev.path
        if not fn or fn.startswith(("/proc/self/fd/", "/dev/fd/", "/proc/")) or len(fn) >= STRLEN - 1:
            exe = self.proc.exe(ev.pid)
            if exe:
                ev.path = exe
        if not ev.cmdline and not ev.path:
            ev.path = fn


class BpftraceSensor(_EbpfSensor):
    name = "bpftrace"

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self._proc: subprocess.Popen | None = None
        self._plock = threading.Lock()
        self._atexit = False

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            exe = shutil.which("bpftrace")
            return cls._base_checks(bool(exe), "bpftrace not found (install the bpftrace package)")
        except Exception as e:     # pragma: no cover
            return False, str(e)

    # --- run ---
    def _command(self, program: str) -> list[str]:
        return [shutil.which("bpftrace") or "bpftrace", "-B", "line", "-f", "json", "-e", program]

    def _run(self, emit: OnEvent) -> None:
        if not self._atexit:
            atexit.register(self._shutdown)
            self._atexit = True
        try:
            variants = BPFTRACE_PROGRAMS
            for i, (label, program) in enumerate(variants):
                if self._stop.is_set():
                    return
                ok_started, rc, err = self._run_once(program, emit)
                if self._stop.is_set():
                    return
                if ok_started:
                    emit(SensorEvent("error", detail=f"bpftrace exited (code {rc}). {err}".strip(),
                                     severity="info"))
                    return
                last = i == len(variants) - 1
                emit(SensorEvent("error", severity="info",
                                 detail=f"bpftrace failed to start with program '{label}' (code {rc}): {err}"
                                        + ("" if last else " Trying a simpler program.")))
        finally:
            self._shutdown()
            if self._atexit:
                try:
                    atexit.unregister(self._shutdown)
                except Exception:   # pragma: no cover
                    pass
                self._atexit = False

    def _run_once(self, program: str, emit: OnEvent) -> tuple[bool, int | None, str]:
        """Run one bpftrace. Returns (started_ok, return code, stderr text)."""
        env = dict(os.environ, BPFTRACE_STRLEN=str(STRLEN), LC_ALL="C")
        errs: list[str] = []
        proc = subprocess.Popen(self._command(program), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, bufsize=0)
        with self._plock:
            self._proc = proc
        self.judge.own_pids.add(proc.pid)
        if self._stop.is_set():
            self._shutdown()

        def read_err() -> None:
            try:
                for raw in iter(proc.stderr.readline, b""):
                    errs.append(raw.decode("utf-8", "replace").rstrip())
                    del errs[:-40]
            except (OSError, ValueError):
                pass
        et = threading.Thread(target=read_err, name="waregone-bpftrace-stderr", daemon=True)
        et.start()
        started = False
        try:
            for raw in iter(proc.stdout.readline, b""):
                if self._stop.is_set():
                    break
                if raw.lstrip().startswith(b'{"type": "attached_probes"') or b"attached_probes" in raw[:60]:
                    started = True
                ev = parse_line(raw)
                if ev is not None:
                    started = True
                    self._handle(ev, emit)
        finally:
            rc = self._reap(proc)
            et.join(2.0)
        return started, rc, " ".join(e for e in errs if e)[-1500:]

    # --- stop ---
    @staticmethod
    def _reap(proc, grace: float = 5.0) -> int | None:
        """Make sure proc is dead: terminate, then kill after `grace` seconds."""
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(grace)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(grace)
                    except subprocess.TimeoutExpired:   # pragma: no cover
                        pass
            return proc.poll()
        except Exception:      # pragma: no cover
            return None

    def _shutdown(self) -> None:
        with self._plock:
            proc, self._proc = self._proc, None
        if proc is not None:
            self._reap(proc)
            for stream in (proc.stdout, proc.stderr):
                try:
                    if stream:
                        stream.close()
                except Exception:   # pragma: no cover
                    pass


class BccSensor(_EbpfSensor):
    name = "bcc"

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self._bpf = None

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            import importlib.util
            ok = importlib.util.find_spec("bcc") is not None
        except Exception:
            ok = False
        return cls._base_checks(ok, "python module 'bcc' not importable (install python-bcc for this Python)")

    def _run(self, emit: OnEvent) -> None:
        from bcc import BPF     # type: ignore[import-not-found]
        import ctypes as ct

        class Data(ct.Structure):
            _fields_ = [("type", ct.c_uint32), ("pid", ct.c_uint32), ("uid", ct.c_uint32),
                        ("ppid", ct.c_uint32), ("a", ct.c_int64), ("b", ct.c_int64),
                        ("comm", ct.c_char * 16), ("name", ct.c_char * 200)]

        b = BPF(text=BCC_PROGRAM)
        self._bpf = b

        def cb(cpu, data, size):
            try:
                d = ct.cast(data, ct.POINTER(Data)).contents
                ev = bcc_event(BCC_TYPES.get(d.type, ""), d.pid, d.uid, d.ppid, d.a, d.b,
                               bytes(d.comm).split(b"\0")[0].decode("utf-8", "replace"),
                               bytes(d.name).split(b"\0")[0].decode("utf-8", "replace"))
                if ev is not None:
                    self._handle(ev, emit)
            except Exception:
                pass

        b["events"].open_perf_buffer(cb, page_cnt=256,
                                     lost_cb=lambda n: emit(SensorEvent(
                                         "error", detail=f"The kernel dropped {n} events (too many events).",
                                         severity="info", evidence={"lost": n})))
        try:
            while not self._stop.is_set():
                b.perf_buffer_poll(timeout=500)
        finally:
            self._shutdown()

    def _shutdown(self) -> None:
        b, self._bpf = self._bpf, None
        if b is not None:
            try:
                b.cleanup()
            except Exception:   # pragma: no cover
                pass


def bcc_event(kind: str, pid: int, uid: int, ppid: int, a: int, b: int, comm: str, name: str) -> SensorEvent | None:
    """Map a bcc perf record to the same raw event as a bpftrace line."""
    s = str
    vals = {
        "exec": [s(pid), s(uid), s(ppid), comm, name],
        "exit": [s(pid), s(uid), "0", comm],
        "modload": [s(pid), s(uid), comm, name],
        "modfree": [s(pid), s(uid), comm, name],
        "memfd": [s(pid), s(uid), s(a), comm, name],
        "ptrace": [s(pid), s(uid), s(a), s(b), comm],
        "bpf": [s(pid), s(uid), s(a), s(b), comm],
        "modsys": [s(pid), s(uid), s(a), comm, name],
        "kill": [s(pid), s(uid), s(a), s(b), comm],
        "setuid": [s(pid), s(uid), "0", comm, name],
    }.get(kind)
    return event_from_fields(kind, vals) if vals else None
