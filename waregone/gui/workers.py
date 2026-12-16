"""Background workers. Long jobs run here, never on the UI thread."""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QThread, Signal

_ACTIVE: set["Worker"] = set()


class TaskContext:
    """Passed to a task function so it can report progress and honour cancel."""

    def __init__(self, worker: "Worker") -> None:
        self._worker = worker

    @property
    def cancelled(self) -> bool:
        """True after the user asked to cancel."""
        return self._worker.cancel_event.is_set()

    def progress(self, current: int, message: str = "") -> None:
        """Report a progress count and a short message."""
        self._worker.progress.emit(int(current), str(message))

    def item(self, obj: Any) -> None:
        """Send one result object to the UI thread."""
        self._worker.item.emit(obj)


class Worker(QThread):
    """Run ``fn(ctx)`` in a thread. Exactly one of ``succeeded`` or ``failed`` fires."""

    progress = Signal(int, str)
    item = Signal(object)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[TaskContext], Any]) -> None:
        super().__init__()
        self.fn = fn
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        """Ask the task to stop."""
        self.cancel_event.set()

    def run(self) -> None:  # Qt override
        try:
            result = self.fn(TaskContext(self))
        except Exception as exc:  # report every failure to the UI
            self.failed.emit(f"{type(exc).__name__}: {exc}")
        else:
            self.succeeded.emit(result)


def start_worker(fn: Callable[[TaskContext], Any], *, on_item: Callable | None = None,
                 on_progress: Callable | None = None, on_done: Callable | None = None,
                 on_error: Callable | None = None, on_finished: Callable | None = None) -> Worker:
    """Create, wire and start a worker. ``on_finished`` runs after success or failure."""
    w = Worker(fn)
    if on_item:
        w.item.connect(on_item)
    if on_progress:
        w.progress.connect(on_progress)
    if on_done:
        w.succeeded.connect(on_done)
    if on_error:
        w.failed.connect(on_error)

    def _cleanup() -> None:
        w.wait()
        _ACTIVE.discard(w)
        if on_finished:
            on_finished()
        w.deleteLater()

    w.finished.connect(_cleanup)
    _ACTIVE.add(w)
    w.start()
    return w


def shutdown_workers(timeout_ms: int = 5000) -> None:
    """Cancel every running worker and wait for it (used when the app closes)."""
    for w in list(_ACTIVE):
        w.cancel()
    for w in list(_ACTIVE):
        w.wait(timeout_ms)


def scan_task(paths: list[Path], threshold: int, exclude: tuple[Path, ...] = (),
              engine: str = "auto") -> Callable[[TaskContext], dict]:
    """Build a task function that scans files and folders.

    ``engine``: "auto" uses the Rust scanner ``wg`` when it is available (Python still does
    the deep analysis and ClamAV/VirusTotal), "python" uses only Python.
    Non-clean findings are sent with ``ctx.item``. The result is a summary dict.
    """

    def run(ctx: TaskContext) -> dict:
        from waregone.scanner import Scanner

        sc = Scanner(threshold=threshold)
        summary: dict[str, Any] = {"scanned": 0, "clean": 0, "threats": 0, "errors": [],
                                   "cancelled": False, "engine": "python"}
        last = 0.0

        def handle(f) -> None:
            nonlocal last
            summary["scanned"] += 1
            if f.verdict == "clean":
                summary["clean"] += 1
            else:
                if f.verdict in ("malicious", "suspicious"):
                    summary["threats"] += 1
                elif f.verdict == "error":  # for example a file that cannot be read
                    summary["errors"].append(f"{f.path}: {'; '.join(f.reasons)}")
                ctx.item(f)
            now = time.monotonic()
            if now - last > 0.05:
                last = now
                ctx.progress(summary["scanned"], f.path)

        hybrid = None
        if engine == "auto":
            from waregone import rust_engine
            wg = rust_engine.find_wg()
            if wg is not None:
                hybrid = rust_engine.HybridScan(threshold, exclude, wg=wg, scanner=sc)

        if hybrid is not None:
            summary["engine"] = "rust"
            for f in hybrid.run([Path(p) for p in paths], cancelled=lambda: ctx.cancelled,
                                on_phase=lambda m: ctx.progress(summary["scanned"], m)):
                handle(f)
            summary["errors"].extend(hybrid.errors)
            summary["deep"] = hybrid.deep
        else:
            for root in paths:
                if ctx.cancelled:
                    break
                root = Path(root)
                try:
                    if root.is_file():
                        handle(sc.scan_file(root))
                    else:
                        for f in sc.scan(root, exclude=exclude):
                            handle(f)
                            if ctx.cancelled:
                                break
                except OSError as exc:  # FileNotFoundError is an OSError
                    summary["errors"].append(f"{root}: {exc}")
        summary["cancelled"] = ctx.cancelled
        ctx.progress(summary["scanned"], "")
        return summary

    return run
