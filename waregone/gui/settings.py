"""Persistent GUI settings, stored as JSON in ``$WAREGONE_HOME/gui.json``."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any


def waregone_home() -> Path:
    """Return the Waregone data folder (env ``WAREGONE_HOME`` or ``~/.waregone``)."""
    env = os.environ.get("WAREGONE_HOME")
    return Path(env) if env else Path.home() / ".waregone"


class Settings:
    """Small JSON-backed key/value store. Every ``set`` is saved at once."""

    DEFAULTS: dict[str, Any] = {
        "vault": "",
        "threshold": 50,
        "scan_engine": "auto",
        "vt_api_key": "",
        "theme": "system",
        "watch_paths": [],
        "response": "alert",
        "canaries": True,
        "auto_quarantine": False,
        "minimize_to_tray": True,
        "last_scan": None,
    }

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else waregone_home() / "gui.json"
        self._data: dict[str, Any] = dict(self.DEFAULTS)
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(raw, dict):
            for key, value in raw.items():
                if key in self.DEFAULTS:
                    self._data[key] = value

    def get(self, key: str) -> Any:
        """Return the value for ``key`` (the default if unset)."""
        return self._data.get(key, self.DEFAULTS.get(key))

    def set(self, key: str, value: Any) -> None:
        """Set ``key`` and save the file."""
        if key not in self.DEFAULTS:
            raise KeyError(key)
        self._data[key] = value
        self.save()

    def save(self) -> None:
        """Write the file atomically. The file may hold an API key, so limit its mode."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
            if os.name != "nt":
                # On Windows chmod only toggles the read-only flag; the file is protected
                # by the NTFS permissions of the user profile folder instead.
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
            for i in range(5):                 # a virus scanner may hold the target for a moment
                try:
                    os.replace(tmp, self.path)
                    break
                except PermissionError:
                    if i == 4:
                        raise
                    time.sleep(0.05 * (i + 1))
        except OSError:
            pass  # settings are a convenience; never crash the UI for them

    @property
    def vault(self) -> Path:
        """Quarantine folder in use."""
        v = self.get("vault")
        return Path(v) if v else waregone_home() / "quarantine"
