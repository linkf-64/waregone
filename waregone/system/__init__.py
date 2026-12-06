"""System checks: kernel integrity (rootkits), masquerading processes, anti-monitoring malware.

    from waregone.system import run_checks
    report = run_checks(kernel=True, processes=True, ports=False, probe=False)
    for f in report.flagged: print(f.severity, f.title)

The file scanner also uses `masquerade.file_hits` and `antimonitor.static_hits`.
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

from .report import SEVERITIES, SystemFinding, SystemReport

__all__ = ["run_checks", "SystemFinding", "SystemReport", "SEVERITIES"]


def _driver_hash_files() -> list[Path]:
    from ..detect import user_signature_dir
    from ..scanner import SIG_DIR
    return [SIG_DIR / "vulnerable_drivers.txt", user_signature_dir() / "vulnerable_drivers.txt"]


def run_checks(kernel: bool = True, processes: bool = True, ports: bool = False, probe: bool = False,
               probe_seconds: float = 5.0, probe_cycles: int = 2, probe_windows: bool = True,
               probe_visible_windows: bool = False, probe_split: bool = False,
               progress: Callable[[str], None] | None = None) -> SystemReport:
    """Run the selected checks on this computer and return a SystemReport."""
    say = progress or (lambda _m: None)
    rep = SystemReport()
    win = sys.platform == "win32"
    if kernel:
        say("kernel integrity checks")
        if win:
            from . import kernel_windows as kw
            rep.elevated = kw.is_admin()
            f, n = kw.run_all(_driver_hash_files())
        elif sys.platform.startswith("linux"):
            from . import kernel_linux as kl
            rep.elevated = kl.is_root()
            f, n = kl.run_all(ports=ports)
        else:
            f, n = [], [f"Kernel checks are not available on {sys.platform}."]
        rep.findings += f
        rep.notes += n
        rep.checks_run.append("kernel")
    if processes:
        say("masquerade checks on running processes")
        from . import masquerade
        rep.findings += masquerade.check_processes()
        rep.checks_run.append("processes")
        try:
            import psutil  # noqa: F401
        except ImportError:
            rep.notes.append("psutil is not installed: process names and paths come from /proc only.")
    if probe:
        say("decoy process-monitor test")
        from . import antimonitor
        res = antimonitor.probe(seconds=probe_seconds, cycles=probe_cycles, progress=say,
                                windows=probe_windows, visible_windows=probe_visible_windows,
                                split=probe_split)
        rep.findings += res.findings
        rep.notes += res.notes
        rep.checks_run.append("probe")
    order = {s: i for i, s in enumerate(SEVERITIES)}
    rep.findings.sort(key=lambda f: (-order.get(f.severity, 0), -f.score))
    return rep
