"""CLI: ``waregone watch PATH [PATH ...]`` - real-time protection."""
from __future__ import annotations

import json
import signal
import sys
import threading
from dataclasses import asdict
from pathlib import Path

COLORS = {"malware": "\033[91m", "mass_encryption": "\033[91m", "canary_touched": "\033[91m",
          "error": "\033[93m", "info": "\033[90m"}


def register(sub) -> None:
    p = sub.add_parser("watch", help="real-time protection: watch folders for malware and ransomware")
    p.add_argument("paths", nargs="*", help="folders to watch (recursive)")
    p.add_argument("--response", choices=["alert", "suspend", "kill"], default="alert",
                   help="what to do with the attributed process (default: alert only)")
    p.add_argument("--no-canaries", action="store_true", help="do not create decoy canary files")
    p.add_argument("--quarantine", action="store_true", help="quarantine malicious files")
    p.add_argument("--threshold", type=float, default=100.0,
                   help="mass-encryption score that triggers an alert (default: 100)")
    p.add_argument("--print-service", action="store_true",
                   help="print (do not install) a systemd user unit or Task Scheduler XML")
    p.add_argument("--service-format", choices=["auto", "systemd", "windows"], default="auto",
                   help="format for --print-service (default: by operating system)")
    p.set_defaults(fn=run)


def _service_args(a) -> list[str]:
    extra: list[str] = []
    if a.response != "alert":
        extra += ["--response", a.response]
    if a.no_canaries:
        extra.append("--no-canaries")
    if a.quarantine:
        extra.append("--quarantine")
    if a.threshold != 100.0:
        extra += ["--threshold", f"{a.threshold:g}"]
    return extra


def print_service(a) -> int:
    from ..realtime import service

    paths = [str(Path(p).expanduser().resolve()) for p in a.paths] or service.default_paths()
    fmt = a.service_format
    if fmt == "auto":
        fmt = "windows" if sys.platform.startswith("win") else "systemd"
    if fmt == "windows":
        print(service.task_scheduler_xml(paths, _service_args(a)), end="")
    else:
        print(service.systemd_unit(paths, _service_args(a)), end="")
    return 0


def run(a) -> int:
    if a.print_service:
        return print_service(a)
    if not a.paths:
        print("error: give at least one folder to watch", file=sys.stderr)
        return 2
    try:
        from ..realtime import Monitor, waregone_home
    except ImportError as e:
        print(f"error: realtime extras missing: {e}", file=sys.stderr)
        return 2
    from ..quarantine import Quarantine
    from ..realtime.events import console_setup
    from ..scanner import Scanner

    console_setup()
    paths = [Path(p).expanduser() for p in a.paths]
    for p in paths:
        if not p.is_dir():
            print(f"error: not a folder: {p}", file=sys.stderr)
            return 2
    home = waregone_home()
    try:
        home.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"error: cannot create {home}: {e}", file=sys.stderr)
        return 2
    log_path = home / "events.log"
    lock = threading.Lock()

    def on_event(ev) -> None:
        line = json.dumps(asdict(ev))
        with lock:
            c = COLORS.get(ev.kind, "")
            who = f" [{ev.process} pid {ev.pid}]" if ev.pid else ""
            print(f"{c}[{ev.kind.upper()}]\033[0m {ev.path}{who} ({ev.action})\n    {ev.detail}", flush=True)
            try:
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError as e:
                print(f"warning: cannot write {log_path}: {e}", file=sys.stderr)

    q = Quarantine(home / "quarantine") if a.quarantine else None
    mon = Monitor(paths, on_event, scanner=Scanner(), canaries=not a.no_canaries,
                  response=a.response, quarantine=q, threshold=a.threshold)
    stop = threading.Event()
    # SIGBREAK = Ctrl+Break and console close on Windows (SIGTERM is never sent there).
    for name in ("SIGTERM", "SIGBREAK"):
        try:
            signal.signal(getattr(signal, name), lambda *_: stop.set())
        except (AttributeError, ValueError, OSError):
            pass
    try:
        mon.start()
    except (ImportError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"Watching {len(paths)} folder(s). Response: {a.response}. Events log: {log_path}. "
          "Press Ctrl+C to stop.", flush=True)
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        mon.stop()
    print("Stopped.")
    return 0
