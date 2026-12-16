"""Scan with the Rust scanner `wg`, and use Python only for what Rust cannot do yet.

`wg scan --jsonl` does hashes, YARA rules and heuristics on all CPUs. Python then:

- rescans the files whose deep analysis is not in Rust yet (some OLE, PE and ZIP files:
  Rust sets `details.deep_analysis` to NOT_IN_RUST; ELF, ZIP, PE and OLE are analysed in Rust),
- runs the optional engines (ClamAV, VirusTotal) on the results, as `Scanner` does.

So the results are the same as `Scanner.scan`, only faster. The environment variable
WAREGONE_WG selects the `wg` program; WAREGONE_WG=off always uses Python.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Iterator

from .scanner import SIG_DIR, Finding, Scanner

ENV = "WAREGONE_WG"
# `details.deep_analysis` value of wg for kinds that only Python analyses in depth.
NOT_IN_RUST = "not in the Rust scanner yet"


def find_rust_binary(name: str) -> Path | None:
    """A Rust program of this project: in the built app, the repository build,
    ~/.local/bin, or PATH.

    WireGuard also has a program with the name `wg`. Thus PATH is searched only for
    `waregone-wg` (the name that the Linux packages use), not for `wg`.
    """
    exe = ".exe" if sys.platform == "win32" and not name.endswith(".exe") else ""
    root = Path(__file__).resolve().parent.parent
    places = [root / "rust" / "target" / "release" / (name + exe), Path.home() / ".local" / "bin" / (name + exe)]
    if getattr(sys, "frozen", False):  # the app and its Rust programs have the same version
        places.insert(0, Path(sys.executable).resolve().parent / "bin" / (name + exe))
    for c in places:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    w = shutil.which(("waregone-wg" if name == "wg" else name) + exe)
    return Path(w) if w else None


def find_wg() -> Path | None:
    """The `wg` program, or None (not built, or WAREGONE_WG=off)."""
    env = os.environ.get(ENV, "").strip()
    if env.lower() in ("off", "0", "no", "python"):
        return None
    if env:
        p = Path(env)
        return p if p.is_file() and os.access(p, os.X_OK) else None
    return find_rust_binary("wg")


class HybridScan:
    """One scan with `wg` plus Python. Use :meth:`run`, then read the counters.

    `errors`: paths that could not be scanned. `deep`: files that Python rescanned.
    """

    def __init__(self, threshold: int = 50, exclude: tuple[Path, ...] = (), *,
                 wg: Path | None = None, scanner: Scanner | None = None, jobs: int = 0) -> None:
        self.wg = wg or find_wg()
        if self.wg is None:
            raise FileNotFoundError("the Rust scanner wg is not available")
        self.threshold = threshold
        self.jobs = jobs
        self.exclude = tuple(Path(e) for e in exclude)
        self.scanner = scanner or Scanner(threshold=threshold)
        self.errors: list[str] = []
        self.error_paths: list[str] = []
        self.rule_errors: list[str] = []
        self.deep = 0
        self.notes = ""

    def command(self, paths: list[Path]) -> list[str]:
        # ClamAV and VirusTotal run in Python on the results (see run()), so `wg` must not
        # use them too: --no-clamav (and no --vt).
        cmd = [str(self.wg), "scan", *map(str, paths), "--jsonl", "--no-clamav",
               "--threshold", str(self.threshold)]
        if self.jobs:
            cmd += ["--jobs", str(self.jobs)]
        for e in (SIG_DIR, *self.exclude):
            cmd += ["--exclude", str(e)]
        return cmd

    def run(self, paths: list[Path], cancelled: Callable[[], bool] = lambda: False,
            on_phase: Callable[[str], None] | None = None) -> Iterator[Finding]:
        """Yield one Finding for each file. Stops soon after ``cancelled()`` is true."""
        deep: list[str] = []
        done = False
        sc = self.scanner
        external = sc.clam is not None or sc.vt is not None
        with tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(self.command(paths), stdout=subprocess.PIPE, stderr=err,
                                    stdin=subprocess.DEVNULL)
            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    if cancelled():
                        return
                    msg = json.loads(line)
                    kind = msg.get("type")
                    if kind == "finding":
                        f = Finding(**msg["data"])
                        if f.verdict != "error" and \
                                str(f.details.get("deep_analysis", "")).startswith(NOT_IN_RUST):
                            deep.append(f.path)   # Python gives the full result later
                            continue
                        if external and f.verdict != "error":
                            sc._external_engines(f, Path(f.path))
                            sc._verdict(f)
                        yield f
                    elif kind == "error":
                        self.error_paths.append(msg["path"])
                        self.errors.append(f"{msg['path']}: {msg['message']}")
                    elif kind == "done":
                        self.rule_errors = msg.get("rule_errors", [])
                        done = True
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                err.seek(0)
                self.notes = err.read().decode(errors="replace").strip()
        if not done:
            self.errors.append(f"wg stopped early (exit code {proc.returncode}). {self.notes}".strip())
        if deep and on_phase:
            on_phase(f"Deep analysis of {len(deep)} file(s)")
        for p in deep:
            if cancelled():
                return
            self.deep += 1
            yield sc._safe_scan(Path(p))
