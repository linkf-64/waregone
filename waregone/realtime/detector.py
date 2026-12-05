"""Mass-encryption detector: scores file events inside a sliding time window.

Signals (points per unique file in the window):

* modification: 0.5 each, capped at 30 in total (so plain edits never trigger alone);
* high-entropy content (> 7.5 bits/byte) in a file whose extension implies a
  low-entropy or known-magic format, and whose magic bytes do not match: 10 each;
* rename to a new extension that is unknown and shared by at least ``min_shared_ext``
  files: 5 each (the renamed file also counts 10 if its content has high entropy);
* ransom-note-like file: 15 for a strong name, 40 when the content also has ransom
  words. A note named only README is ignored without ransom words.

A trigger happens when the total reaches ``threshold`` (default 100).
Valid compressed files (a .zip with ``PK`` magic) never count as suspicious.
The class reads a file sample only in :meth:`inspect_content`. It has its own lock.
Time comes from an injectable ``clock``.
"""
from __future__ import annotations

import re
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .magic import (MIN_SAMPLE, SAMPLE_SIZE, TEXT_EXTS, is_known_extension, magic_matches,
                    shannon_entropy)

NOTE_EXTS = frozenset({".txt", ".html", ".htm", ".hta"})
_STRONG_NAME = re.compile(r"(decrypt|restore|recover|how[_ .-]?to|ransom|unlock|your[_ .-]?files|"
                          r"files[_ .-]?(are|were)[_ .-]?encrypted|instructions?)", re.I)
_WEAK_NAME = re.compile(r"(readme|read[_ -]?me|help|info|attention)", re.I)
_NOTE_WORDS = ("bitcoin", "btc", "decrypt", "ransom", "wallet", "tor browser", "your files",
               "encrypted", "private key", ".onion")

MODIFY_POINTS, MODIFY_CAP = 0.5, 30.0
SUSPICIOUS_POINTS = 10.0
RENAME_POINTS = 5.0
NOTE_STRONG_POINTS, NOTE_CONTENT_POINTS = 15.0, 40.0
MAX_TRACKED = 50_000


@dataclass
class Trigger:
    """Result of a positive evaluation."""

    score: float
    detail: str
    path: str


class _Window:
    """Time-ordered dict key -> (time, value) with cheap pruning from the front."""

    def __init__(self) -> None:
        self.d: OrderedDict[str, tuple[float, object]] = OrderedDict()

    def put(self, key: str, t: float, value: object = None) -> None:
        self.d.pop(key, None)
        self.d[key] = (t, value)
        while len(self.d) > MAX_TRACKED:
            self.d.popitem(last=False)

    def prune(self, cutoff: float) -> None:
        while self.d:
            k, (t, _) = next(iter(self.d.items()))
            if t >= cutoff:
                break
            del self.d[k]

    def clear(self) -> None:
        self.d.clear()

    def __contains__(self, key: str) -> bool:
        return key in self.d

    def __len__(self) -> int:
        return len(self.d)


def _read_sample(path: str, size: int = SAMPLE_SIZE) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read(size)
    except OSError:
        return None


class MassEncryptionDetector:
    """Sliding-window scorer. Thread-safe."""

    def __init__(self, threshold: float = 100.0, window: float = 10.0, entropy_limit: float = 7.5,
                 min_shared_ext: int = 5, cooldown: float = 30.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.threshold = float(threshold)
        self.window = float(window)
        self.entropy_limit = float(entropy_limit)
        self.min_shared_ext = int(min_shared_ext)
        self.cooldown = float(cooldown)
        self._clock = clock
        self._lock = threading.Lock()
        self._mods, self._susp = _Window(), _Window()
        self._renames, self._notes = _Window(), _Window()
        self._muted_until = 0.0
        self._last_path = ""

    # -- recording ---------------------------------------------------------
    def note_modified(self, path: str, now: float | None = None) -> None:
        """Record that ``path`` was modified."""
        with self._lock:
            self._mods.put(path, self._now(now))
            self._last_path = path

    def note_rename(self, src: str, dst: str, now: float | None = None) -> None:
        """Record a rename. Only a change to a new, unknown, non-benign extension counts."""
        with self._lock:
            t = self._now(now)
            self._last_path = dst
            self._mods.put(dst, t)
            old, new = Path(src).suffix.lower(), Path(dst).suffix.lower()
            if new and new != old and not is_known_extension(new):
                self._renames.put(dst, t, new)

    def note_created(self, path: str, now: float | None = None) -> None:
        """Record a created file and check its name for ransom-note patterns."""
        with self._lock:
            t = self._now(now)
            self._mods.put(path, t)
            self._last_path = path
            p = Path(path)
            if p.suffix.lower() in NOTE_EXTS and _STRONG_NAME.search(p.stem):
                self._notes.put(path, t, NOTE_STRONG_POINTS)

    def inspect_content(self, path: str, now: float | None = None) -> bool:
        """Read a sample of ``path``; record it if the content looks encrypted.

        Returns True if the file counted as suspicious.
        """
        p = Path(path)
        ext = p.suffix.lower()
        sample = _read_sample(path)
        if sample is None:
            return False
        with self._lock:
            t = self._now(now)
            if ext in NOTE_EXTS and (_STRONG_NAME.search(p.stem) or _WEAK_NAME.search(p.stem)):
                low = sample[:8192].lower()
                words = sum(1 for w in _NOTE_WORDS if w.encode() in low)
                if words >= 2:
                    self._notes.put(path, t, NOTE_CONTENT_POINTS)
                    self._last_path = path
                return False
            if len(sample) < MIN_SAMPLE:
                return False
            if shannon_entropy(sample) <= self.entropy_limit:
                return False
            ok = magic_matches(ext, sample)
            if ok is True:
                return False  # valid compressed/binary format with correct header
            if ok is None and ext not in TEXT_EXTS and path not in self._renames:
                return False  # unknown format: high entropy is normal
            self._susp.put(path, t)
            self._last_path = path
            return True

    # -- evaluation --------------------------------------------------------
    def evaluate(self, now: float | None = None) -> Trigger | None:
        """Return a Trigger if the window score reached the threshold, else None."""
        with self._lock:
            t = self._now(now)
            if t < self._muted_until:
                return None
            cutoff = t - self.window
            for w in (self._mods, self._susp, self._renames, self._notes):
                w.prune(cutoff)
            mod_pts = min(len(self._mods) * MODIFY_POINTS, MODIFY_CAP)
            susp_pts = len(self._susp) * SUSPICIOUS_POINTS
            ext_counts = Counter(v for _, v in self._renames.d.values())
            shared = {e: n for e, n in ext_counts.items() if n >= self.min_shared_ext}
            ren_pts = sum(shared.values()) * RENAME_POINTS
            note_pts = min(sum(v for _, v in self._notes.d.values()), 80.0)
            score = mod_pts + susp_pts + ren_pts + note_pts
            if score < self.threshold:
                return None
            parts = [f"{len(self._mods)} files created or changed"]
            if len(self._susp):
                parts.append(f"{len(self._susp)} files with high-entropy content that does not match "
                             "their extension")
            for e, n in shared.items():
                parts.append(f"{n} files renamed to the unknown extension '{e}'")
            if len(self._notes):
                names = ", ".join(sorted({Path(k).name for k in self._notes.d})[:3])
                parts.append(f"ransom-note-like file(s): {names}")
            detail = (f"Possible mass encryption: score {score:.0f} (threshold {self.threshold:.0f}) "
                      f"in {self.window:.0f} s. " + "; ".join(parts) + ".")
            trig = Trigger(score, detail, self._last_path)
            for w in (self._mods, self._susp, self._renames, self._notes):
                w.clear()
            self._muted_until = t + self.cooldown
            return trig

    def _now(self, now: float | None) -> float:
        return self._clock() if now is None else now
