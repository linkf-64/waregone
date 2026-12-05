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
