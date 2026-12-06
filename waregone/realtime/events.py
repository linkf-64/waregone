"""Event type and shared helpers for the realtime package."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Event:
    """One thing the monitor reports to ``on_event``.

    ``kind``: "malware" | "mass_encryption" | "canary_touched" | "error" | "info".
    ``action``: "alerted" | "quarantined" | "process_suspended" | "process_killed".
    """

    kind: str
    path: str
    detail: str
    time: float
    pid: int | None = None
    process: str | None = None
    action: str = "alerted"


def waregone_home() -> Path:
    """Return the Waregone data folder: $WAREGONE_HOME or ~/.waregone (not created)."""
    env = os.environ.get("WAREGONE_HOME")
    return Path(env) if env else Path.home() / ".waregone"


def console_setup() -> None:
    """Make console output safe on Windows. Does nothing elsewhere.

    * Turn on ANSI colour codes (legacy consoles print them as raw text).
    * Never raise UnicodeEncodeError for a file name the console code page cannot show:
      an exception inside ``on_event`` would lose the event.
    """
    import sys
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass
    if os.name != "nt":
        return
    try:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        for std in (-11, -12):                     # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            h = k32.GetStdHandle(std)
            mode = ctypes.c_uint32()
            if h and k32.GetConsoleMode(h, ctypes.byref(mode)):
                k32.SetConsoleMode(h, mode.value | 0x0004)   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass
