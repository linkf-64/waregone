"""Best-effort process attribution (psutil, no root needed).

Method 1 (strong): processes that hold the affected file, or a writable file in the
watched folder, open. Method 2 (weak, info only): the process with the largest
write delta over a short sample.

Limits: a short-lived handle (open, write, close) is often gone before we look.
Without admin rights, psutil cannot read other users' processes. Exact attribution
needs fanotify (Linux) or ETW (Windows) with administrator rights.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]


@dataclass
class Suspect:
    """A process that may have caused an event."""

    pid: int
    name: str
    confidence: str  # "open_file" | "open_file_in_folder" | "top_writer"


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p))


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def find_open_file_holders(path: str, roots: list[str]) -> list[Suspect]:
    """Find processes with ``path`` open (exact), else with a writable file under a root open."""
    if psutil is None:
        return []
    target = _norm(path)
    norm_roots = [_norm(r) for r in roots]
    me = os.getpid()
    exact: list[Suspect] = []
    folder: list[Suspect] = []
    for proc in psutil.process_iter(["pid", "name"]):
        pid = proc.info["pid"]
        if pid == me:
            continue
        try:
            files = proc.open_files()
        except (psutil.Error, OSError):
            continue
        name = proc.info.get("name") or "?"
        hit_exact = hit_folder = False
        for f in files:
            fp = _norm(f.path)
            if fp == target:
                hit_exact = True
                break
            mode = getattr(f, "mode", "") or ""
            writable = (mode != "r") if mode else True
            if writable and any(_under(fp, r) for r in norm_roots):
                hit_folder = True
        if hit_exact:
            exact.append(Suspect(pid, name, "open_file"))
        elif hit_folder:
            folder.append(Suspect(pid, name, "open_file_in_folder"))
    return exact or folder


def top_writer(sample: float = 0.25) -> Suspect | None:
    """Return the process with the largest write delta over ``sample`` seconds, or None."""
    if psutil is None:
        return None
    me = os.getpid()

    def snap() -> dict[int, tuple[str, int]]:
        out: dict[int, tuple[str, int]] = {}
        for proc in psutil.process_iter(["pid", "name"]):
            if proc.info["pid"] == me:
                continue
            try:
                io = proc.io_counters()
            except (psutil.Error, OSError, AttributeError):
                continue
            val = getattr(io, "write_chars", None)
            out[proc.info["pid"]] = (proc.info.get("name") or "?",
                                     val if val is not None else io.write_bytes)
        return out

    a = snap()
    time.sleep(sample)
    b = snap()
    best: Suspect | None = None
    best_delta = 0
    for pid, (name, val) in b.items():
        if pid in a and val - a[pid][1] > best_delta:
            best_delta = val - a[pid][1]
            best = Suspect(pid, name, "top_writer")
    return best


def attribute(path: str, roots: list[str]) -> list[Suspect]:
    """Return suspects for an event on ``path``: open-file holders, else the top writer."""
    found = find_open_file_holders(path, roots)
    if found:
        return found
    w = top_writer()
    return [w] if w else []
