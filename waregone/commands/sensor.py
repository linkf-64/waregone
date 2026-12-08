"""`waregone sensor`: live kernel events (eBPF on Linux, ETW on Windows)."""
from __future__ import annotations

import json
import signal
import sys
import threading

COLORS = {"malicious": "\033[91m", "suspicious": "\033[93m", "info": "\033[90m"}


def register(sub) -> None:
    p = sub.add_parser("sensor", help="live kernel event sensor (eBPF on Linux, ETW on Windows; needs root/Administrator)")
    p.add_argument("--backend", default="auto", help="backend name (see --list)")
    p.add_argument("--list", action="store_true", help="show the backends and whether they can run here")
    p.add_argument("--all", action="store_true", help="print every raw event, not only findings")
    p.add_argument("--json", action="store_true", help="one JSON object per line")
    p.add_argument("--duration", type=float, default=0, help="stop after N seconds (default: run until Ctrl+C)")
    p.add_argument("--stop-on-stdin-close", action="store_true",
                   help="stop when standard input closes (the desktop app uses this: it cannot "
                        "send a signal to a root process)")
    p.set_defaults(fn=run)


def run(a) -> int:
    from ..sensor import SensorUnavailable, available_backends, open_sensor

    if a.list:
        for name, ok, why in available_backends():
            print(f"{name:10} {'yes' if ok else 'no ':3}  {why}")
        return 0
    try:
        sensor = open_sensor(a.backend)
    except SensorUnavailable as e:
        print(f"error: no kernel sensor can run here: {e}", file=sys.stderr)
        return 2
    done = threading.Event()
    flagged = [0]

    def on_event(ev) -> None:
        if not a.all and ev.severity == "info" and ev.kind not in ("error", "info"):
            return
        if ev.severity != "info":
            flagged[0] += 1
        if a.json:
            try:
                print(json.dumps(ev.to_dict()), flush=True)
            except (BrokenPipeError, ValueError):   # the reader (desktop app) went away
                done.set()
            return
        c = COLORS.get(ev.severity, "")
        who = f"{ev.name}[{ev.pid}]" if ev.pid is not None else ev.name
        print(f"{c}{ev.severity:10}\033[0m {ev.kind:16} {who} {ev.path} {ev.detail}".rstrip(), flush=True)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: done.set())
        except (ValueError, OSError):
            pass
    if getattr(a, "stop_on_stdin_close", False):
        def watch_stdin() -> None:
            try:
                while sys.stdin.buffer.read(4096):
                    pass
            except (OSError, ValueError):
                pass
            done.set()
        threading.Thread(target=watch_stdin, name="stdin-watch", daemon=True).start()
    sensor.start(on_event)
    if not a.json:
        print(f"Kernel sensor running ({sensor.name}). Press Ctrl+C to stop.", file=sys.stderr)
    try:
        done.wait(a.duration if a.duration > 0 else None)
    finally:
        sensor.stop()
    return 1 if flagged[0] else 0
