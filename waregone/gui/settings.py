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


HISTORY_LIMIT = 20
HISTORY_FIELDS = ("started_at", "time", "result", "engine", "scanned", "threats",
                  "errors", "partial", "rule_errors")


class Settings:
    """Small JSON-backed key/value store. Every ``set`` is saved at once."""

    DEFAULTS: dict[str, Any] = {
        "vault": "",
        "threshold": 50,
        "scan_engine": "auto",
        "rust_jobs": 0,
        "vt_api_key": "",
        "theme": "system",
        "watch_paths": [],
        "response": "alert",
        "canaries": True,
        "auto_quarantine": False,
        "minimize_to_tray": True,
        "last_scan": None,
        "scan_history": [],
        "keep_history": True,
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
            if not isinstance(self._data["keep_history"], bool):
                self._data["keep_history"] = False
            if not isinstance(self._data["last_scan"], dict):
                self._data["last_scan"] = None
            if "scan_history" not in raw and isinstance(raw.get("last_scan"), dict):
                self._data["scan_history"] = [raw["last_scan"]]

    def get(self, key: str) -> Any:
        """Return the value for ``key`` (the default if unset)."""
        return self._data.get(key, self.DEFAULTS.get(key))

    def set(self, key: str, value: Any) -> None:
        """Set ``key`` and save the file."""
        if key not in self.DEFAULTS:
            raise KeyError(key)
        if key == "last_scan" and isinstance(value, dict) and self.get("keep_history"):
            # A retry updates the original scan instead of adding a second scan.
            entry = {name: value[name] for name in HISTORY_FIELDS if name in value}
            history = self.history()
            if entry.get("started_at"):
                history = [row for row in history if row.get("started_at") != entry["started_at"]]
            self._data["scan_history"] = [entry, *history][:HISTORY_LIMIT]
        self._data[key] = value
        self.save()

    @property
    def rust_jobs(self) -> int:
        jobs = self.get("rust_jobs")
        return jobs if type(jobs) is int and 0 <= jobs <= 64 else 0

    def history(self) -> list[dict]:
        """Return recent summaries newest first, including the old single-scan format."""
        rows = self.get("scan_history")
        if not isinstance(rows, list):
            rows = []
        return [row for row in rows[:HISTORY_LIMIT] if isinstance(row, dict)]

    def change_history(self, *, keep: bool | None = None) -> bool:
        """Clear the history or change retention, reverting if the write fails."""
        original = self._data
        if keep is None:
            self._data = {**original, "last_scan": None, "scan_history": []}
        else:
            self._data = {**original, "keep_history": keep}
        if self.save():
            return True
        self._data = original
        return False

    def save(self) -> bool:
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
                    return True
                except PermissionError:
                    if i == 4:
                        raise
                    time.sleep(0.05 * (i + 1))
        except OSError:
            return False

    @property
    def vault(self) -> Path:
        """Quarantine folder in use."""
        v = self.get("vault")
        return Path(v) if v else waregone_home() / "quarantine"
