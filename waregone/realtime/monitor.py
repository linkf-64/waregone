"""The real-time Monitor: watchdog events -> scan, mass-encryption score, canaries."""
from __future__ import annotations

import os
import queue
import threading
import time
from pathlib import Path
from typing import Callable

from .attribution import Suspect, attribute
from .canary import CanaryManager
from .detector import MassEncryptionDetector
from .events import Event, waregone_home
from .safety import respond

try:  # guarded: the core must import without the realtime extra
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    from watchdog.observers.polling import PollingObserver
except ImportError:  # pragma: no cover
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = PollingObserver = None  # type: ignore[assignment,misc]

_STOP = object()
DEFAULT_MAX_SCAN_SIZE = 50 * 1024 * 1024
MAX_RESPONSE_TARGETS = 3
MAX_QUEUE = 200_000
MAX_DEBOUNCE = 5.0


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


class Monitor:
    """Watch folders and report malware, mass encryption and canary changes.

    Parameters follow docs/INTERFACES.md. Extra keyword arguments (all optional):
    ``threshold`` (detector score, default 100), ``window`` (seconds, default 10),
    ``debounce`` (seconds a file must be quiet before it is scanned, default 0.5),
    ``max_scan_size`` (bytes, default 50 MiB), ``detector`` (custom detector).

    ``response`` is "alert" (default), "suspend" or "kill". A process is acted on only
    for ``mass_encryption`` and ``canary_touched`` events, only when it is attributed
    through an open file, and never when it is protected (see ``safety.py``).
    ``on_event`` is called from a background thread.
    """

    def __init__(self, paths: list[Path], on_event: Callable[[Event], None],
                 scanner=None, canaries: bool = True, response: str = "alert",
                 quarantine=None, *, threshold: float = 100.0, window: float = 10.0,
                 debounce: float = 0.5, max_scan_size: int = DEFAULT_MAX_SCAN_SIZE,
                 detector: MassEncryptionDetector | None = None) -> None:
        if response not in ("alert", "suspend", "kill"):
            raise ValueError("response must be 'alert', 'suspend' or 'kill'")
        self.paths = [Path(p) for p in paths]
        self.on_event = on_event
        self.scanner = scanner
        self.use_canaries = canaries
        self.response = response
        self.quarantine = quarantine
        self.debounce = debounce
        self.max_scan_size = max_scan_size
        self.detector = detector or MassEncryptionDetector(threshold=threshold, window=window)
        self.canaries = CanaryManager()
        self._roots: list[str] = []
        self._q: queue.Queue = queue.Queue(MAX_QUEUE)
        self._pending: dict[str, float] = {}
        self._first_seen: dict[str, float] = {}
        self._scanned: dict[str, tuple[float, int]] = {}
        self._canary_seen: dict[str, float] = {}
        self._observer = None
        self._worker: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._lock = threading.RLock()
        self._running = False
        self._ignore: list[str] = []

    # -- public ------------------------------------------------------------
    @property
    def running(self) -> bool:
        """True between a successful ``start()`` and ``stop()``."""
        return self._running

    def start(self) -> None:
        """Start watching in background threads. Does not block."""
        with self._lock:
            if self._running:
                return
            if Observer is None:
                raise ImportError("watchdog is not installed: pip install 'waregone[realtime]'")
            roots = []
            for p in self.paths:
                if p.is_dir():
                    # Keep the real letter case: normcase lower-cases on Windows and the
                    # event paths shown to the user would be lower case. Comparisons
                    # normalize on their own (_ignored, attribution, canaries).
                    roots.append(os.path.abspath(p))
                else:
                    self._emit(Event("error", str(p), "watch path is not a folder: skipped", time.time()))
            if not roots:
                raise FileNotFoundError("none of the watch paths is an existing folder")
            self._roots = roots
            self._ignore = [os.path.normcase(os.path.abspath(waregone_home()))]
            if self.quarantine is not None:
                self._ignore.append(os.path.normcase(os.path.abspath(self.quarantine.vault)))
            if self.scanner is None:
                from ..scanner import Scanner
                self.scanner = Scanner()
            self._stop_evt.clear()
            if self.use_canaries:
                for stale in self.canaries.cleanup_stale():
                    self._emit(Event("info", stale, "removed stale canary from an earlier run", time.time()))
                self.canaries.create([Path(r) for r in roots])
            self._observer = self._start_observer(roots)
            self._worker = threading.Thread(target=self._run, name="waregone-monitor", daemon=True)
            self._worker.start()
            self._running = True

    def stop(self) -> None:
        """Stop all threads and remove the canaries this monitor created. Idempotent."""
        with self._lock:
            obs, worker = self._observer, self._worker
            self._observer = self._worker = None
            self._running = False
        self._stop_evt.set()
        if obs is not None:
            try:
                obs.stop()
                obs.join(timeout=5)
            except Exception:
                pass
        if worker is not None:
            try:
                self._q.put_nowait(_STOP)
            except queue.Full:
                pass
            worker.join(timeout=10)
        self.canaries.remove_all()

    # -- internals: watchdog -------------------------------------------------
    def _start_observer(self, roots: list[str]):
        mon = self

        class Handler(FileSystemEventHandler):  # type: ignore[misc,valid-type]
            def on_any_event(self, event):  # noqa: D401
                if event.is_directory:
                    return
                et = event.event_type
                if et in ("created", "modified", "deleted"):
                    mon._enqueue((et, event.src_path, None))
                elif et == "moved":
                    mon._enqueue((et, event.src_path, event.dest_path))

        handler = Handler()
        for cls in (Observer, PollingObserver):
            obs = cls()
            try:
                for r in roots:
                    obs.schedule(handler, r, recursive=True)
                obs.start()
            except OSError as e:  # for example the inotify watch limit
                try:
                    obs.stop()
                except Exception:
                    pass
                if cls is PollingObserver:
                    raise
                self._emit(Event("info", roots[0], f"native file watching failed ({e}); "
                                 "using slower polling", time.time()))
                continue
            return obs

    def _enqueue(self, item: tuple) -> None:
        try:
            self._q.put_nowait(item)
        except queue.Full:
            pass  # drop under extreme load

    # -- internals: worker ---------------------------------------------------
    def _run(self) -> None:
        while not self._stop_evt.is_set():
            try:
                item = self._q.get(timeout=0.1)
            except queue.Empty:
                item = None
            n = 0
            while item is not None:
                if item is _STOP:
                    return
                self._safe(self._handle, item)
                n += 1
                if n >= 200:
                    break
                try:
                    item = self._q.get_nowait()
                except queue.Empty:
                    item = None
            self._safe(self._flush_pending)
            self._safe(self._evaluate)

    def _safe(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as e:  # never let the worker die
            self._emit(Event("error", "", f"{fn.__name__} failed: {e!r}", time.time()))

    def _emit(self, ev: Event) -> None:
        try:
            self.on_event(ev)
        except Exception:
            pass

    def _ignored(self, path: str) -> bool:
        n = os.path.normcase(os.path.abspath(path))
        return any(_under(n, r) for r in self._ignore)

    def _handle(self, item: tuple) -> None:
        kind, src, dest = item
        if self.use_canaries:
            for p in (src, dest):
                if p and self.canaries.is_canary(p):
                    self._canary_event(kind, src, dest)
                    return
        if self._ignored(src) or (dest and self._ignored(dest)):
            return
        if kind == "created":
            self.detector.note_created(src)
            self._schedule(src)
        elif kind == "modified":
            self.detector.note_modified(src)
            self._schedule(src)
        elif kind == "moved":
            self._pending.pop(src, None)
            self._first_seen.pop(src, None)
            self.detector.note_rename(src, dest)
            self._schedule(dest)
        elif kind == "deleted":
            self._pending.pop(src, None)
            self._first_seen.pop(src, None)

    def _schedule(self, path: str) -> None:
        """Debounce: scan after ``debounce`` s of quiet, but at most 5 s after the first event."""
        now = time.monotonic()
        first = self._first_seen.setdefault(path, now)
        self._pending[path] = min(now + self.debounce, first + MAX_DEBOUNCE)

    def _canary_event(self, kind: str, src: str, dest: str | None) -> None:
        if kind == "created":
            return
        if kind == "modified" and self.canaries.is_intact(src):
            return  # our own write or an attribute change: content is unchanged
        now = time.monotonic()
        if now - self._canary_seen.get(src, -10.0) < 2.0:
            return
        self._canary_seen[src] = now
        what = {"modified": "was modified", "deleted": "was deleted",
                "moved": f"was renamed to {dest}"}.get(kind, kind)
        self._alert("canary_touched", src, f"Canary (decoy) file {what}. "
                    "No normal program changes this file: treat it as ransomware activity.")

    def _flush_pending(self) -> None:
        now = time.monotonic()
        due = [p for p, t in self._pending.items() if t <= now]
        for i, path in enumerate(due):
            self._pending.pop(path, None)
            self._first_seen.pop(path, None)
            self._process_file(path)
            if i % 10 == 9:
                self._evaluate()

    def _process_file(self, path: str) -> None:
        try:
            st = os.stat(path)
        except OSError:
            return
        if not os.path.isfile(path):
            return
        self.detector.inspect_content(path)
        sig = (st.st_mtime, st.st_size)
        if self._scanned.get(path) == sig or st.st_size > self.max_scan_size:
            return
        if len(self._scanned) > 20_000:
            self._scanned.clear()
        self._scanned[path] = sig
        f = self.scanner.scan_file(Path(path))
        if f.verdict != "malicious":
            return
        detail = f"Malicious file (score {f.score}): " + "; ".join(f.reasons)
        action = "alerted"
        if self.quarantine is not None:
            try:
                qid = self.quarantine.add(Path(path), f.reasons, f.sha256)
                action, detail = "quarantined", detail + f" -> quarantined as {qid}"
            except OSError as e:
                detail += f" (could not quarantine: {e})"
        self._emit(Event("malware", path, detail, time.time(), action=action))

    def _evaluate(self) -> None:
        trig = self.detector.evaluate()
        if trig:
            self._alert("mass_encryption", trig.path, trig.detail)

    def _alert(self, kind: str, path: str, detail: str) -> None:
        """Attribute the event to a process, apply the response, emit the event."""
        suspects: list[Suspect] = []
        try:
            suspects = attribute(path, self._roots)
        except Exception:
            pass
        pid = name = None
        action = "alerted"
        if suspects:
            pid, name = suspects[0].pid, suspects[0].name
            detail += (f" Likely process: {name} (PID {pid}, {suspects[0].confidence}"
                       + (", low confidence" if suspects[0].confidence == "top_writer" else "") + ").")
        else:
            detail += " No process could be attributed."
        if self.response != "alert":
            strong = [s for s in suspects if s.confidence != "top_writer"]
            if len(strong) > MAX_RESPONSE_TARGETS:
                detail += f" {len(strong)} processes match: no action taken (too ambiguous)."
            for s in strong[:MAX_RESPONSE_TARGETS] if len(strong) <= MAX_RESPONSE_TARGETS else []:
                act, note = respond(s.pid, self.response, s.name)
                if note:
                    detail += f" {note}."
                if act != "alerted":
                    action = act if action == "alerted" else action
                    if s.pid != pid:
                        detail += f" Also {act.replace('_', ' ')}: {s.name} (PID {s.pid})."
                    else:
                        pid, name = s.pid, s.name
        self._emit(Event(kind, path, detail, time.time(), pid=pid, process=name, action=action))
