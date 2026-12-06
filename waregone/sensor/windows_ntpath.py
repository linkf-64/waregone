"""NT device path to drive path conversion (\\Device\\HarddiskVolume3\\x -> C:\\x).

The table comes from QueryDosDeviceW on Windows. The conversion is a pure function, so it
is tested on Linux with a fake table.
"""
from __future__ import annotations

import os
import string
import sys
from collections.abc import Callable


def build_device_table(query: Callable[[str], str | None] | None = None) -> dict[str, str]:
    """{lowercase device path: "C:"}. `query("C:")` returns "\\Device\\HarddiskVolume3" or None."""
    query = query or _query_dos_device
    table: dict[str, str] = {}
    for letter in string.ascii_uppercase:
        drive = f"{letter}:"
        try:
            target = query(drive)
        except Exception:
            target = None
        if target:
            table[target.rstrip("\\").lower()] = drive
    return table


def _query_dos_device(drive: str) -> str | None:  # pragma: no cover - Windows only
    if sys.platform != "win32":
        return None
    import ctypes
    k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    buf = ctypes.create_unicode_buffer(1024)
    n = k32.QueryDosDeviceW(drive, buf, 1024)
    if not n:
        return None
    return buf.value          # first string of the multi-string result


def nt_to_dos(path: str, table: dict[str, str], system_root: str | None = None) -> str:
    """Convert an NT path. Unknown paths come back unchanged (never raises)."""
    if not path:
        return ""
    p = path.strip().strip("\x00")
    low = p.lower()
    if low.startswith("\\??\\") or low.startswith("\\\\?\\"):
        p, low = p[4:], low[4:]
        if low.startswith("unc\\"):
            return "\\\\" + p[4:]
        return p
    if low.startswith("\\systemroot"):
        root = system_root or os.environ.get("SystemRoot") or "C:\\Windows"
        return root.rstrip("\\") + p[len("\\SystemRoot"):]
    best = ""
    for dev in table:
        if (low == dev or low.startswith(dev + "\\")) and len(dev) > len(best):
            best = dev
    if best:
        return table[best] + p[len(best):]
    return p


class DeviceMap:
    """Cached device table; reloads once when a \\Device\\ path is not found (new volume)."""

    def __init__(self, query: Callable[[str], str | None] | None = None) -> None:
        self._query = query
        self.table = build_device_table(query)
        self._last_unknown: set[str] = set()

    def convert(self, path: str) -> str:
        out = nt_to_dos(path, self.table)
        if out.lower().startswith("\\device\\"):
            key = "\\".join(out.split("\\")[:3]).lower()
            if key not in self._last_unknown:
                self._last_unknown.add(key)
                self.table = build_device_table(self._query)
                out = nt_to_dos(path, self.table)
        return out
