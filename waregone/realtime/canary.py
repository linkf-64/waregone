"""Canary (decoy) files: any change to one is a strong sign of ransomware.

Two decoys are created in each watched folder. Their names sort first and last, so a
ransomware that walks files in name order touches them early:
``!000_waregone_canary.docx`` and ``~zzz_waregone_canary.pdf``.
Both have valid minimal headers. On Windows they get the hidden attribute (no admin
needed). On Linux/macOS no hidden attribute is set, because a dot prefix would change
the sort order. A manifest in $WAREGONE_HOME lets the next start remove stale canaries
left by a crash.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import threading
import time
import uuid
import zipfile
from pathlib import Path

from .events import waregone_home

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

CANARY_NAMES = ("!000_waregone_canary.docx", "~zzz_waregone_canary.pdf")


def _make_docx(token: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/'
                   'package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.'
                   'openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="'
                   'application/xml"/><Override PartName="/word/document.xml" ContentType="application/'
                   'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
                   'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://'
                   'schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
                   'Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml",
                   '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.'
                   'openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Waregone '
                   f'canary file. Do not edit. {token}</w:t></w:r></w:p></w:body></w:document>')
    return buf.getvalue()


def _make_pdf(token: str) -> bytes:
    return (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
            b"trailer<</Root 1 0 R/Size 4>>\n% Waregone canary file. Do not edit. "
            + token.encode() + b"\n%%EOF\n")


def _hide(path: Path) -> None:
    """Set the hidden attribute on Windows. No-op elsewhere."""
    if os.name != "nt":
        return
    try:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        k32.SetFileAttributesW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        k32.SetFileAttributesW.restype = ctypes.c_int
        k32.SetFileAttributesW(str(path), 0x2)   # FILE_ATTRIBUTE_HIDDEN
    except Exception:
        pass


def _pid_alive_windows(pid: int) -> bool:
    """Windows without psutil: OpenProcess + exit code. (os.kill(pid, 0) would send Ctrl+C here.)"""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k32.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ctypes.get_last_error() == 5           # access denied: the process exists
    try:
        code = wintypes.DWORD()
        return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259   # STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def _replace_retry(src, dst, tries: int = 5) -> None:
    """os.replace with a short retry: on Windows an antivirus or indexer may hold the target."""
    for i in range(tries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.05 * (i + 1))


def _pid_alive(pid: int) -> bool:
    if psutil is not None:
        return psutil.pid_exists(pid)
    if os.name == "nt":
        try:
            return _pid_alive_windows(pid)
        except Exception:
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


class CanaryManager:
    """Creates, tracks and removes canary files. Thread-safe."""

    def __init__(self, manifest: Path | None = None) -> None:
        self.manifest = Path(manifest) if manifest else waregone_home() / "canaries.json"
        self._lock = threading.Lock()
        self._expected: dict[str, bytes] = {}  # normalized path -> original bytes

    @staticmethod
    def _key(path: str | Path) -> str:
        return os.path.normcase(os.path.abspath(str(path)))

    # -- manifest ----------------------------------------------------------
    def _load(self) -> list[dict]:
        try:
            data = json.loads(self.manifest.read_text(encoding="utf-8"))
            return [e for e in data.get("entries", []) if isinstance(e, dict)]
        except (OSError, ValueError):
            return []

    def _save(self, entries: list[dict]) -> None:
        try:
            self.manifest.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.manifest.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps({"entries": entries}, indent=1), encoding="utf-8")
            _replace_retry(tmp, self.manifest)
        except OSError:
            pass

    def cleanup_stale(self) -> list[str]:
        """Remove canaries from the manifest whose owner process is gone. Return removed paths."""
        removed: list[str] = []
        with self._lock:
            keep = []
            for e in self._load():
                pid = int(e.get("pid", 0))
                if pid == os.getpid() or (pid and _pid_alive(pid)):
                    keep.append(e)
                    continue
                p = Path(e.get("path", ""))
                try:
                    # Only delete if the file is still our untouched decoy.
                    if p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == e.get("sha256"):
                        p.unlink()
                        removed.append(str(p))
                    elif p.is_file():
                        removed.append(f"{p} (kept: content changed)")
                except OSError:
                    pass
            self._save(keep)
        return removed

    # -- lifecycle ---------------------------------------------------------
    def create(self, roots: list[Path]) -> list[Path]:
        """Create both canaries in each root. Return the created paths."""
        token = uuid.uuid4().hex
        made: list[Path] = []
        with self._lock:
            entries = self._load()
            for root in roots:
                for name, maker in zip(CANARY_NAMES, (_make_docx, _make_pdf)):
                    p = Path(root) / name
                    if p.exists():
                        continue  # never overwrite a user file
                    data = maker(token)
                    try:
                        p.write_bytes(data)
                    except OSError:
                        continue
                    _hide(p)
                    self._expected[self._key(p)] = data
                    made.append(p)
                    entries.append({"path": str(p), "sha256": hashlib.sha256(data).hexdigest(),
                                    "pid": os.getpid(), "created": time.time()})
            self._save(entries)
        return made

    def is_canary(self, path: str | Path) -> bool:
        """True if ``path`` is one of the canaries this manager created."""
        return self._key(path) in self._expected

    def is_intact(self, path: str | Path) -> bool:
        """True if the canary exists with its original content."""
        exp = self._expected.get(self._key(path))
        try:
            return exp is not None and Path(path).read_bytes() == exp
        except OSError:
            return False

    def paths(self) -> list[str]:
        """Return the tracked canary paths."""
        with self._lock:
            return list(self._expected)

    def remove_all(self) -> None:
        """Delete every canary this manager created and drop them from the manifest."""
        with self._lock:
            mine = set(self._expected)
            for k in mine:
                try:
                    os.remove(k)
                except OSError:
                    pass
            self._expected.clear()
            entries = [e for e in self._load()
                       if not (e.get("pid") == os.getpid() and self._key(e.get("path", "")) in mine)]
            self._save(entries)
