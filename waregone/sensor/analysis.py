"""Findings from raw kernel events (backend independent).

* process_start -> masquerade checks (waregone.system.masquerade) at the moment of start
* process_start from a memfd             -> memfd_exec (fileless program)
* process_start, then missing from /proc -> hidden_process (Linux; real-time cross-view)
* module_load, then missing from /proc/modules -> hidden_module (Linux)
* driver_load from a user/temp folder or on the LOLDrivers list -> rootkit_behavior (Windows)

Cross-view checks run `delay` seconds after the event, so the object has time to appear
in the normal lists. Call `run_pending()` to run due checks (AnalyzingSensor does this in
a background thread; tests call it directly).
"""
from __future__ import annotations

import errno
import os
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path

from ..system import masquerade
from .base import KernelSensor, OnEvent
from .events import SensorEvent

MAX_TRACKED = 20000


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        # os.kill(pid, 0) stops the process on Windows. The /proc check is Linux-only.
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError as e:
        return e.errno == errno.EPERM


class Analyzer:
    def __init__(self, emit: OnEvent, platform: str | None = None, delay: float = 2.0,
                 proc: Path = Path("/proc"), pid_alive: Callable[[int], bool] = _pid_alive,
                 clock: Callable[[], float] = time.monotonic, driver_hashes: dict[str, str] | None = None,
                 hasher: Callable[[str], str | None] | None = None) -> None:
        self.emit = emit
        self.platform = platform or ("windows" if sys.platform == "win32" else "linux")
        self.delay = delay
        self.proc = Path(proc)
        self.pid_alive = pid_alive
        self.clock = clock
        self.names: OrderedDict[int, str] = OrderedDict()     # pid -> name, for parent names
        self.pending: list[tuple[float, str, SensorEvent]] = []
        self.lock = threading.Lock()
        self.driver_hashes = driver_hashes
        self.hasher = hasher

    # --- events ---
    def process(self, ev: SensorEvent) -> None:
        if ev.kind == "process_start":
            self._on_start(ev)
        elif ev.kind == "process_exit" and ev.pid is not None:
            self.names.pop(ev.pid, None)
        elif ev.kind == "module_load" and self.platform == "linux":
            self._later("module", ev)
        elif ev.kind == "driver_load" and self.platform == "windows":
            self._on_driver(ev)

    def _on_start(self, ev: SensorEvent) -> None:
        if ev.pid is not None:
            self.names[ev.pid] = ev.name
            while len(self.names) > MAX_TRACKED:
                self.names.popitem(last=False)
        p = masquerade.ProcInfo(ev.pid or 0, ev.ppid, ev.name, ev.path or None, list(ev.cmdline),
                                parent_name=self.names.get(ev.ppid) if ev.ppid is not None else None)
        hits = masquerade._windows_proc(p, {}) if self.platform == "windows" else masquerade._linux_proc(p)
        score = sum(h[0] for h in hits)
        if ev.path.lower().startswith("/memfd:") and "runc" not in ev.path.lower():
            self.emit(SensorEvent("memfd_exec", ev.pid, ev.ppid, ev.name, ev.path, severity="malicious",
                                  detail="A program started from a memory-only file (fileless malware technique).",
                                  cmdline=ev.cmdline, source="analysis"))
            hits = [h for h in hits if "memory-only" not in h[1]]
            score = sum(h[0] for h in hits)
        if score >= 25:
            self.emit(SensorEvent("suspicious_exec", ev.pid, ev.ppid, ev.name, ev.path,
                                  severity="malicious" if score >= 50 else "suspicious",
                                  detail="; ".join(h[1] for h in hits), cmdline=ev.cmdline,
                                  evidence={"score": score}, source="analysis"))
        if self.platform == "linux" and ev.pid:
            self._later("process", ev)

    def _on_driver(self, ev: SensorEvent) -> None:
        from ..system import kernel_windows as kw
        found = kw.drivers([{"Name": ev.name or ev.path, "PathName": ev.path, "State": "Running"}],
                           self.driver_hashes or {}, self.hasher)
        for f in found:
            self.emit(SensorEvent("rootkit_behavior", ev.pid, None, ev.name, f.path or ev.path,
                                  severity=f.severity, detail=f"{f.title}. {f.detail}", source="analysis"))

    # --- delayed cross-view checks ---
    def _later(self, what: str, ev: SensorEvent) -> None:
        with self.lock:
            self.pending.append((self.clock() + self.delay, what, ev))

    def run_pending(self) -> None:
        now = self.clock()
        with self.lock:
            due = [p for p in self.pending if p[0] <= now]
            self.pending = [p for p in self.pending if p[0] > now]
        for _, what, ev in due:
            try:
                if what == "process":
                    self._check_process(ev)
                else:
                    self._check_module(ev)
            except OSError:
                continue

    def _check_process(self, ev: SensorEvent) -> None:
        pid = ev.pid
        if not pid or not self.pid_alive(pid):
            return
        if str(pid) in os.listdir(self.proc):
            return
        # Not listed. A thread is reachable but never listed: check Tgid.
        try:
            for line in (self.proc / str(pid) / "status").read_text().splitlines():
                if line.startswith("Tgid:") and int(line.split()[1]) != pid:
                    return
        except (OSError, ValueError):
            pass
        if str(pid) in os.listdir(self.proc) or not self.pid_alive(pid):
            return
        self.emit(SensorEvent("hidden_process", pid, ev.ppid, ev.name, ev.path, severity="malicious",
                              detail=f"The kernel reported this process start, but {self.proc} does not list "
                                     "it. A rootkit hides processes this way.", cmdline=ev.cmdline,
                              source="analysis"))

    def _check_module(self, ev: SensorEvent) -> None:
        name = ev.name or ev.path
        if not name:
            return
        try:
            mods = {ln.split()[0] for ln in (self.proc / "modules").read_text().splitlines() if ln.strip()}
        except OSError:
            return
        if name in mods or name.replace("-", "_") in mods:
            return
        if (Path("/sys/module") / name).exists() and not (Path("/sys/module") / name / "initstate").exists():
            return      # built-in
        self.emit(SensorEvent("hidden_module", ev.pid, None, name, ev.path, severity="malicious",
                              detail="The kernel reported this module load, but /proc/modules does not list "
                                     "it. A rootkit hides its module this way. (A module that loaded and "
                                     "unloaded at once also looks like this.)", source="analysis"))


class AnalyzingSensor(KernelSensor):
    """Wrap a backend: pass its events through and add Analyzer findings."""

    def __init__(self, inner: KernelSensor, **analyzer_options) -> None:
        super().__init__()
        self.inner = inner
        self.name = inner.name
        self.platform = inner.platform
        if inner.platform:
            analyzer_options.setdefault("platform", inner.platform)
        self.analyzer_options = analyzer_options
        self.analyzer: Analyzer | None = None

    @classmethod
    def available(cls) -> tuple[bool, str]:
        return True, ""

    @property
    def running(self) -> bool:
        return self.inner.running

    def start(self, on_event: OnEvent) -> None:
        self._on_event = on_event
        self.analyzer = Analyzer(self.emit, **self.analyzer_options)
        self._stop.clear()

        def handle(ev: SensorEvent) -> None:
            self.emit(ev)
            try:
                self.analyzer.process(ev)
            except Exception as e:
                self.emit(SensorEvent("error", detail=f"analysis failed: {e}", source="analysis"))

        self.inner.start(handle)
        self._thread = threading.Thread(target=self._tick, name="waregone-sensor-analysis", daemon=True)
        self._thread.start()

    def _tick(self) -> None:
        while not self._stop.wait(0.5):
            if self.analyzer is not None:
                self.analyzer.run_pending()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        self.inner.stop(timeout)
        if self._thread is not None:
            self._thread.join(timeout)
        self._thread = None
