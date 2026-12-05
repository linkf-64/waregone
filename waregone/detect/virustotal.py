"""Optional VirusTotal hash lookup. Opt-in: needs env WAREGONE_VT_API_KEY.

Privacy: only the SHA-256 goes to VirusTotal, in the URL. The file never leaves the machine.
Rate limit: default 4 requests per minute (the free public API limit is documented by
VirusTotal as 4/min and 500/day; unverified here, change with WAREGONE_VT_RATE).
Results are cached in $WAREGONE_HOME/vt_cache.json.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from . import waregone_home

ENV_KEY = "WAREGONE_VT_API_KEY"
ENV_RATE = "WAREGONE_VT_RATE"
API_URL = "https://www.virustotal.com/api/v3/files/"
CACHE_TTL_FOUND = 7 * 86400
CACHE_TTL_UNKNOWN = 86400


class VTError(RuntimeError):
    pass


class VirusTotal:
    def __init__(self, api_key: str | None = None, cache_path: Path | None = None,
                 per_minute: float | None = None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep):
        self.api_key = api_key or os.environ.get(ENV_KEY, "")
        if not self.api_key:
            raise VTError(f"{ENV_KEY} is not set")
        self.cache_path = Path(cache_path) if cache_path else waregone_home() / "vt_cache.json"
        rate = per_minute if per_minute is not None else float(os.environ.get(ENV_RATE, "4") or 4)
        self.min_interval = 60.0 / max(rate, 0.01)
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._last = 0.0
        self.disabled_reason: str | None = None
        self._cache: dict[str, dict] = {}
        try:
            self._cache = json.loads(self.cache_path.read_text())
        except (OSError, ValueError):
            self._cache = {}

    @staticmethod
    def available() -> bool:
        return bool(os.environ.get(ENV_KEY))

    def _fetch(self, sha256: str) -> dict | None:
        """GET the file report. Return parsed JSON, or None for 404 (unknown hash)."""
        req = urllib.request.Request(API_URL + sha256, headers={"x-apikey": self.api_key,
                                                                "User-Agent": "waregone"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code in (401, 403):
                raise VTError("VirusTotal rejected the API key") from e
            if e.code == 429:
                raise VTError("VirusTotal rate limit or daily quota reached") from e
            raise VTError(f"VirusTotal HTTP {e.code}") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise VTError(f"VirusTotal request failed: {e}") from e

    def lookup(self, sha256: str) -> dict | None:
        """Return {"malicious": n, "suspicious": n, "total": n} or None if unknown/unavailable.

        Errors disable further lookups for this run (see `disabled_reason`).
        """
        sha256 = sha256.lower()
        with self._lock:
            if self.disabled_reason:
                return None
            hit = self._cache.get(sha256)
            now = self._clock()
            if hit:
                ttl = CACHE_TTL_FOUND if hit.get("found") else CACHE_TTL_UNKNOWN
                if now - hit.get("time", 0) < ttl:
                    return hit if hit.get("found") else None
            wait = self.min_interval - (now - self._last)
            if wait > 0:
                self._sleep(wait)
            self._last = self._clock()
            try:
                doc = self._fetch(sha256)
            except VTError as e:
                self.disabled_reason = str(e)
                return None
            if doc is None:
                entry = {"found": False, "time": self._clock()}
            else:
                stats = (doc.get("data", {}).get("attributes", {}) or {}).get("last_analysis_stats", {}) or {}
                entry = {"found": True, "time": self._clock(),
                         "malicious": int(stats.get("malicious", 0)),
                         "suspicious": int(stats.get("suspicious", 0)),
                         "total": int(sum(v for v in stats.values() if isinstance(v, int)))}
            self._cache[sha256] = entry
            self._save()
            return entry if entry["found"] else None

    def _save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._cache))
            os.replace(tmp, self.cache_path)
        except OSError:
            pass
