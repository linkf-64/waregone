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
              engine: str = "auto", *, jobs: int = 0, retry: bool = False,
              partial_limit: int = 100, on_overflow: Callable | None = None) -> Callable[[TaskContext], dict]:
    """Build a task function that scans files and folders.

    ``engine``: "auto" uses the Rust scanner ``wg`` when it is available (Python still does
    the deep analysis and ClamAV/VirusTotal), "python" uses only Python.
    Send non-clean findings and a limited sample of partial clean results to the table.
    Stream any additional partial results to ``on_overflow`` for the full report.
    """

    def run(ctx: TaskContext) -> dict:
        from waregone.scanner import Scanner

        sc = Scanner(threshold=threshold)
        summary: dict[str, Any] = {"scanned": 0, "clean": 0, "threats": 0, "malicious": 0, "suspicious": 0, "errors": [],
                                   "cancelled": False, "engine": "python", "partial": 0,
                                   "rule_errors": sc.rule_errors, "retry_paths": [],
                                   "file_errors": 0, "partial_rows": 0}
        pending = {str(path) for path in paths} if retry else set()
        last = 0.0

        def handle(f) -> None:
            nonlocal last
            pending.discard(f.path)
            summary["scanned"] += 1
            if f.partial:
                summary["partial"] += 1
            if f.verdict == "clean":
                summary["clean"] += 1
                if f.partial and summary["partial_rows"] < partial_limit:
                    summary["partial_rows"] += 1
                    ctx.item(f)
                elif f.partial and on_overflow is not None:
                    on_overflow(f)
            else:
                if f.verdict in ("malicious", "suspicious"):
                    summary["threats"] += 1
                    summary[f.verdict] += 1
                elif f.verdict == "error":  # for example a file that cannot be read
                    summary["file_errors"] += 1
                    summary["retry_paths"].append(f.path)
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
                hybrid = rust_engine.HybridScan(threshold, exclude, wg=wg, scanner=sc, jobs=jobs)

        if hybrid is not None:
            summary["engine"] = "rust"
            for f in hybrid.run([Path(p) for p in paths], cancelled=lambda: ctx.cancelled,
                                on_phase=lambda m: ctx.progress(summary["scanned"], m)):
                handle(f)
            summary["errors"].extend(hybrid.errors)
            summary["retry_paths"].extend(hybrid.error_paths)
            summary["rule_errors"] = list(dict.fromkeys(sc.rule_errors + hybrid.rule_errors))
            summary["deep"] = hybrid.deep
        else:
            for root in paths:
                if ctx.cancelled:
                    break
                root = Path(root)
                try:
                    # Scanner.scan also handles individual files. Its error findings keep
                    # the row and the file count consistent across retries.
                    for f in sc.scan(root, exclude=exclude):
                        handle(f)
                        if ctx.cancelled:
                            break
                except OSError as exc:  # FileNotFoundError is an OSError
                    summary["retry_paths"].append(str(root))
                    summary["errors"].append(f"{root}: {exc}")
        # On interruption, retain unresolved retry targets even if the engine emitted no row.
        if retry and (ctx.cancelled or len(summary["errors"]) > len(summary["retry_paths"])):
            summary["pending"] = pending.difference(summary["retry_paths"])
        summary["cancelled"] = ctx.cancelled
        summary["complete"] = not (ctx.cancelled or summary["partial"] or summary["errors"]
                                   or summary["rule_errors"])
        ctx.progress(summary["scanned"], "")
        return summary

    return run
