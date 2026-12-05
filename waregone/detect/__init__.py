"""Detection helpers: file typing, allowlist, ELF/PE/archive analysis, engines, updates.

Every optional dependency is imported lazily or guarded, so this package imports
with no extras installed.
"""
from __future__ import annotations

import os
from pathlib import Path

ENV_HOME = "WAREGONE_HOME"


def waregone_home() -> Path:
    """Return the Waregone data folder: $WAREGONE_HOME or ~/.waregone (not created)."""
    env = os.environ.get(ENV_HOME)
    return Path(env).expanduser() if env else Path.home() / ".waregone"


def user_signature_dir() -> Path:
    """Folder for downloaded signatures: <home>/signatures (has rules/ and hashes.txt)."""
    return waregone_home() / "signatures"
