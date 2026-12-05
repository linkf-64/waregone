"""User allowlist: SHA-256 hashes and path globs that the scanner must treat as clean.

File: $WAREGONE_HOME/allowlist.txt. One entry per line. A line that starts with 64 hex
digits (optionally followed by a comment) is a hash. Any other line is a path glob
(fnmatch; `*` also matches `/`). A glob with no `/` also matches the file name alone.
Lines that start with `#` and empty lines are ignored.
"""
from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

from . import waregone_home

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def default_allowlist_path() -> Path:
    return waregone_home() / "allowlist.txt"


class Allowlist:
    def __init__(self, hashes: set[str] | None = None, globs: list[str] | None = None):
        self.hashes: set[str] = {h.lower() for h in (hashes or set())}
        self.globs: list[str] = list(globs or [])

    @classmethod
    def load(cls, path: Path | None = None) -> "Allowlist":
        """Load the allowlist. A missing or unreadable file gives an empty list."""
        p = Path(path) if path else default_allowlist_path()
        al = cls()
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return al
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            first = line.split()[0]
            if _HEX64.match(first):
                al.hashes.add(first.lower())
            else:
                al.globs.append(os.path.expanduser(line))
        return al

    def path_allowed(self, path: Path | str) -> bool:
        s = str(path).replace("\\", "/")
        name = s.rsplit("/", 1)[-1]
        for g in self.globs:
            g = g.replace("\\", "/")
            if fnmatch.fnmatch(s, g) or ("/" not in g and fnmatch.fnmatch(name, g)):
                return True
        return False

    def hash_allowed(self, sha256: str) -> bool:
        return sha256.lower() in self.hashes

    def __bool__(self) -> bool:
        return bool(self.hashes or self.globs)
