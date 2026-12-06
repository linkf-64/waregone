"""`waregone system`: kernel integrity, masquerading processes, anti-monitoring malware."""
from __future__ import annotations

import json
import sys

COLORS = {"malicious": "\033[91m", "suspicious": "\033[93m", "info": "\033[90m"}


def register(sub) -> None:
    p = sub.add_parser("system", help="check this computer for rootkits, programs that pose as other "
                                      "programs, and malware that hides from Task Manager")
    p.add_argument("--no-kernel", action="store_true", help="skip the kernel-integrity (rootkit) checks")
    p.add_argument("--no-processes", action="store_true", help="skip the masquerade checks on running processes")
    p.add_argument("--ports", action="store_true", help="also look for hidden TCP ports (Linux)")
    p.add_argument("--probe", action="store_true",
                   help="run the decoy test: start harmless processes named like Task Manager / htop "
                        "and find processes that hide while they run")
    p.add_argument("--probe-seconds", type=float, default=5.0, help="length of each probe phase (default 5)")
    p.add_argument("--probe-cycles", type=int, default=2, help="probe cycles (default 2)")
    p.add_argument("--no-decoy-windows", action="store_true",
                   help="probe: use process decoys only (no fake Task Manager windows)")
    p.add_argument("--visible-windows", action="store_true",
                   help="probe: show the decoy windows (minimized, off-screen) for malware that checks visibility")
    p.add_argument("--split", action="store_true",
                   help="probe: test process decoys and window decoys in separate phases, to tell which one "
                        "the malware reacts to (takes longer)")
    p.add_argument("--info", action="store_true", help="also show information-only results")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=run)


def run(a) -> int:
    from ..system import run_checks

    def say(msg: str) -> None:
        if not a.json:
            print(f"... {msg}", file=sys.stderr)

    rep = run_checks(kernel=not a.no_kernel, processes=not a.no_processes, ports=a.ports, probe=a.probe,
                     probe_seconds=a.probe_seconds, probe_cycles=a.probe_cycles,
                     probe_windows=not a.no_decoy_windows, probe_visible_windows=a.visible_windows,
                     probe_split=a.split, progress=say)
    if a.json:
        print(json.dumps(rep.to_dict(), indent=2))
        return 1 if rep.flagged else 0
    shown = rep.findings if a.info else rep.flagged
    for f in shown:
        c = COLORS.get(f.severity, "")
        print(f"{c}[{f.severity.upper():10}]\033[0m {f.category:12} {f.title}")
        if f.detail:
            print(f"               {f.detail}")
        if f.path and f.path not in f.title:
            print(f"               path: {f.path}")
    if not rep.flagged:
        print("No threats found by the system checks.")
    hidden = len(rep.findings) - len(shown)
    if hidden:
        print(f"({hidden} information-only result(s) hidden; use --info to show them)")
    for n in rep.notes:
        print(f"note: {n}")
    return 1 if rep.flagged else 0
