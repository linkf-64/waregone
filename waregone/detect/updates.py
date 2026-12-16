"""Signature updates: download hash lists and YARA rules into $WAREGONE_HOME/signatures.

Layout of the destination folder:
    hashes.txt    one "sha256 name" per line (merged with older entries)
    rules/*.yar   rule files that compile on their own
    vulnerable_drivers.txt   "sha256 category: name" for known vulnerable/malicious Windows drivers

Sources are strings, one of:
    hashes:<url>     text or CSV with SHA-256 hashes (first 64-hex value on each line)
    yara-zip:<url>   zip with .yar/.yara files
    yara:<url>       one .yar file
    drivers:<url>    LOLDrivers JSON (list of entries with Category, Tags, KnownVulnerableSamples[].SHA256)
A source without prefix is typed by its URL: *.zip = yara-zip, *.yar/*.yara = yara, else hashes.
A URL may contain {ENV_NAME}; it is replaced with that environment variable. A source with
a missing variable is skipped (so API keys never live in config files or error messages).

You can override the default sources with $WAREGONE_HOME/sources.txt (one source per line).

UNVERIFIED: the default URLs and file formats below come from the project web pages, not from
a test download. abuse.ch states that MalwareBazaar exports need a free Auth-Key
(https://bazaar.abuse.ch/export/); the exact file layout is not confirmed. YARA Forge is
published under GPL-3.0 (its repository page); the licence of each included rule differs.
The asset name in the release URL is not confirmed. Check licences before you share rules.
Waregone never executes downloaded files; rules are only compiled by YARA.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from . import user_signature_dir, waregone_home

try:  # optional dependency
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    yara = None

DEFAULT_SOURCES = [
    # UNVERIFIED URL and format. Needs a free abuse.ch Auth-Key in env WAREGONE_ABUSECH_KEY.
    "hashes:https://mb-api.abuse.ch/v2/files/exports/{WAREGONE_ABUSECH_KEY}/recent.csv",
    # UNVERIFIED asset name.
    "yara-zip:https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
    # Checked 2026-12-05: JSON list, 713 entries, 2430 SHA-256 samples, about 36 MB.
    "drivers:https://www.loldrivers.io/api/drivers.json",
]
YARA_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
MAX_DOWNLOAD = 300 << 20
MAX_RULE_FILE = 64 << 20
MAX_RULE_FILES = 500
_HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_PREFIX = re.compile(r"^(hashes|yara-zip|yara|drivers):(?=https?://)")
_ENVVAR = re.compile(r"\{([A-Z0-9_]+)\}")


class UpdateError(RuntimeError):
    pass


def load_sources(sources: list[str] | None = None) -> list[str]:
    """Return the sources to use: argument, else $WAREGONE_HOME/sources.txt, else defaults."""
    if sources:
        return list(sources)
    p = waregone_home() / "sources.txt"
    try:
        lines = [ln.strip() for ln in p.read_text().splitlines()]
    except OSError:
        return list(DEFAULT_SOURCES)
    out = [ln for ln in lines if ln and not ln.startswith("#")]
    return out or list(DEFAULT_SOURCES)


def _parse_source(src: str) -> tuple[str, str]:
    m = _PREFIX.match(src)
    if m:
        return m.group(1), src[m.end():]
    path = urlparse(src).path.lower()
    if path.endswith(".zip"):
        return "yara-zip", src
    if path.endswith((".yar", ".yara")):
        return "yara", src
    return "hashes", src


def _expand_env(url: str) -> str:
    """Replace {NAME} with env values. Raise UpdateError naming the variable if missing."""
    def sub(m: re.Match) -> str:
        val = os.environ.get(m.group(1))
        if not val:
            raise UpdateError(f"environment variable {m.group(1)} is not set")
        return val
    return _ENVVAR.sub(sub, url)


def _download(url: str, max_bytes: int = MAX_DOWNLOAD, timeout: float = 60.0) -> bytes:
    """Download a URL (http or https only) with a size limit."""
    if urlparse(url).scheme not in ("http", "https"):
        raise UpdateError("only http and https sources are allowed")
    req = urllib.request.Request(url, headers={"User-Agent": "waregone-updater"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            buf = io.BytesIO()
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                buf.write(chunk)
                if buf.tell() > max_bytes:
                    raise UpdateError(f"download larger than {max_bytes >> 20} MB")
            return buf.getvalue()
    except urllib.error.HTTPError as e:
        raise UpdateError(f"HTTP {e.code}") from e
    except (urllib.error.URLError, OSError) as e:
        raise UpdateError(f"network error: {getattr(e, 'reason', e)}") from e


def parse_hashes(data: bytes) -> list[str]:
    """Extract SHA-256 hashes (lowercase, unique, in order) from text or CSV."""
    seen: dict[str, None] = {}
    for line in data.decode("utf-8", errors="replace").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _HEX64.search(line)
        if m:
            seen.setdefault(m.group(0).lower(), None)
    return list(seen)


def _read_hash_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for line in path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            h, _, name = line.partition(" ")
            out[h.lower()] = name.strip() or "known-malicious"
    except OSError:
        pass
    return out


def parse_loldrivers(data: bytes) -> dict[str, str]:
    """sha256 -> "category: name" from the LOLDrivers JSON. Raises UpdateError if the format is wrong."""
    try:
        entries = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError as e:
        raise UpdateError("not valid JSON") from e
    if not isinstance(entries, list):
        raise UpdateError("unexpected JSON layout (expected a list)")
    out: dict[str, str] = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        cat = str(e.get("Category") or "vulnerable driver").strip().lower()
        tags = e.get("Tags") or []
        name = str(tags[0]) if isinstance(tags, list) and tags else str(e.get("Id", "driver"))
        samples = e.get("KnownVulnerableSamples")
        if not isinstance(samples, list):
            continue
        for smp in samples:
            if not isinstance(smp, dict):
                continue
            h = str(smp.get("SHA256") or "").strip().lower()
            if _HEX64.fullmatch(h):
                out.setdefault(h, f"{cat}: {name}")
    return out


def _write_hash_file(path: Path, entries: dict[str, str], header: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(header)
        for h, name in entries.items():
            fh.write(f"{h} {name}\n")
    os.replace(tmp, path)


def check_rule_file(path: Path) -> str | None:
    """Compile one rule file on its own. Return None if OK, else the error text."""
    if yara is None:
        return "yara-python is not installed; rules cannot be checked"
    try:
        yara.compile(filepath=str(path), externals=dict(YARA_EXTERNALS))
    except Exception as e:  # yara.SyntaxError, yara.Error
        return str(e)[:200]
    return None


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", s)[:60] or "rules"


def update_status(dest: Path) -> dict:
    """Read the last update attempt, including the last complete success."""
    try:
        status = json.loads((dest / "update.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(status, dict) or not isinstance(status.get("errors"), list):
        return {}
    return status


def _save_status(dest: Path, errors: list[str], outcome: str) -> None:
    now = time.time()
    good = update_status(dest).get("success") if errors else now
    status = {"attempt": now, "success": good, "errors": errors, "outcome": outcome}
    with tempfile.NamedTemporaryFile(dir=dest, delete=False, mode="w", encoding="utf-8") as tmp:
        json.dump(status, tmp)
    try:
        os.replace(tmp.name, dest / "update.json")
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def update_signatures(dest: Path | None = None, sources: list[str] | None = None,
                      progress: Callable[[str], None] | None = None) -> dict:
    """Install signatures and remember the outcome for the dashboard."""
    dest = Path(dest) if dest else user_signature_dir()
    dest.mkdir(parents=True, exist_ok=True)
    try:
        result = _install_signatures(dest, sources, progress)
    except OSError as exc:
        _save_status(dest, [str(exc)], "failed")
        raise
    _save_status(dest, result["errors"], result["outcome"])
    return result


def _install_signatures(dest: Path, sources: list[str] | None,
                       progress: Callable[[str], None] | None = None) -> dict:
    """Download signatures and install them atomically.

    Returns {"rules": installed rule files, "hashes": total hashes, "errors": [...],
    "dropped": [rule files that failed to compile]}. A source that fails never removes
    the data of other sources. Nothing is deleted when every source fails.
    """
    say = progress or (lambda _m: None)
    errors: list[str] = []
    dropped: list[str] = []
    new_hashes: dict[str, str] = {}
    new_drivers: dict[str, str] = {}
    new_rules: dict[str, bytes] = {}      # file name -> content
    failed_prefixes: list[str] = []

    for src in load_sources(sources):
        kind, raw_url = _parse_source(src)
        shown = raw_url  # keep the {ENV} form in messages; never print secrets
        prefix = hashlib.sha1(raw_url.encode()).hexdigest()[:8]
        try:
            url = _expand_env(raw_url)
        except UpdateError as e:
            errors.append(f"{shown}: skipped, {e}")
            if kind != "hashes":
                failed_prefixes.append(prefix)
            continue
        say(f"Downloading {shown}")
        try:
            data = _download(url)
        except UpdateError as e:
            errors.append(f"{shown}: {e}")
            if kind != "hashes":
                failed_prefixes.append(prefix)
            continue
        if kind == "drivers":
            try:
                found = parse_loldrivers(data)
            except UpdateError as e:
                errors.append(f"{shown}: {e}")
                continue
            if not found:
                errors.append(f"{shown}: no valid driver hashes found")
                continue
            new_drivers.update(found)
            say(f"  {len(found)} driver hashes")
            continue
        if kind == "hashes":
            hs = parse_hashes(data)
            label = urlparse(url).hostname or "feed"
            label = "MalwareBazaar" if label.endswith("abuse.ch") else label
            for h in hs:
                new_hashes.setdefault(h, label)
            say(f"  {len(hs)} hashes")
            if not hs:
                errors.append(f"{shown}: no SHA-256 hashes found")
            continue
        errors_before = len(errors)
        files: dict[str, bytes] = {}
        if kind == "yara":
            files[Path(urlparse(url).path).name or "rules.yar"] = data
        else:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for info in zf.infolist():
                        if info.is_dir() or not info.filename.lower().endswith((".yar", ".yara")):
                            continue
                        if info.file_size > MAX_RULE_FILE or len(files) >= MAX_RULE_FILES:
                            errors.append(f"{shown}: skipped {info.filename} (too large or too many files)")
                            continue
                        files[Path(info.filename).name] = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
                errors.append(f"{shown}: unreadable rule archive")
                failed_prefixes.append(prefix)
                continue
        if not files:
            errors.append(f"{shown}: no rule files found")
            failed_prefixes.append(prefix)
            continue
        tmp_dir = dest / ".check"
        tmp_dir.mkdir(exist_ok=True)
        try:
            for name, content in files.items():
                final = f"{prefix}_{_safe_name(Path(name).stem)}.yar"
                tmp = tmp_dir / final
                tmp.write_bytes(content)
                err = check_rule_file(tmp)
                if err:
                    dropped.append(f"{name}: {err}")
                    errors.append(f"{shown}: dropped rule file {name}: {err}")
                else:
                    new_rules[final] = content
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        if len(errors) > errors_before:
            failed_prefixes.append(prefix)
        say(f"  {len(files)} rule files, {len(dropped)} dropped so far")

    # hashes: merge with the old list, then replace atomically
    hash_file = dest / "hashes.txt"
    merged = _read_hash_file(hash_file)
    if new_hashes:
        merged.update(new_hashes)
        _write_hash_file(hash_file, merged, "# Downloaded by waregone update. Format: sha256 name\n")
    n_hashes = len(merged)

    drv_file = dest / "vulnerable_drivers.txt"
    drv = _read_hash_file(drv_file)
    if new_drivers:
        drv.update(new_drivers)
        _write_hash_file(drv_file, drv, "# Downloaded by waregone update from LOLDrivers. Format: sha256 category: name\n")

    # rules: build a new folder, then swap
    rules_dir = dest / "rules"
    if new_rules:
        new_dir = dest / "rules.new"
        old_dir = dest / "rules.old"
        shutil.rmtree(new_dir, ignore_errors=True)
        shutil.rmtree(old_dir, ignore_errors=True)
        new_dir.mkdir()
        for name, content in new_rules.items():
            (new_dir / name).write_bytes(content)
        if rules_dir.is_dir():  # carry over files of sources that failed to download
            for p in rules_dir.glob("*.yar"):
                if p.name not in new_rules and any(p.name.startswith(pf + "_") for pf in failed_prefixes):
                    shutil.copy2(p, new_dir / p.name)
            os.replace(rules_dir, old_dir)
        try:
            os.replace(new_dir, rules_dir)
        except OSError:
            if old_dir.exists():
                os.replace(old_dir, rules_dir)
            raise
        shutil.rmtree(old_dir, ignore_errors=True)
    n_rules = len(list(rules_dir.glob("*.yar"))) if rules_dir.is_dir() else 0
    # Existing data can survive a failed update. Only this attempt counts here.
    outcome = "success"
    if errors:
        outcome = "partial" if new_hashes or new_drivers or new_rules else "failed"
    say(f"Update {outcome}: {n_rules} rule files, {n_hashes} hashes, {len(drv)} driver hashes, {len(errors)} problems")
    return {"outcome": outcome, "rules": n_rules, "hashes": n_hashes, "drivers": len(drv), "errors": errors, "dropped": dropped}
