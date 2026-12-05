"""Shared helpers for the recovery package (magic checks, safe paths, entropy)."""
from __future__ import annotations

import posixpath
import re
from pathlib import Path, PurePosixPath, PureWindowsPath

from ..util import shannon_entropy

# Extension -> tuple of acceptable leading byte strings.
MAGIC: dict[str, tuple[bytes, ...]] = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",),
    ".odt": (b"PK\x03\x04",),
    ".jar": (b"PK\x03\x04",),
    ".doc": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".xls": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".ppt": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".sqlite": (b"SQLite format 3\x00",),
    ".db": (b"SQLite format 3\x00",),
    ".sqlite3": (b"SQLite format 3\x00",),
    ".7z": (b"7z\xbc\xaf\x27\x1c",),
    ".rar": (b"Rar!\x1a\x07",),
    ".gz": (b"\x1f\x8b",),
    ".bmp": (b"BM",),
    ".exe": (b"MZ",),
    ".dll": (b"MZ",),
    ".rtf": (b"{\\rtf",),
    ".wav": (b"RIFF",),
}

TEXT_EXT = {".txt", ".csv", ".tsv", ".log", ".json", ".xml", ".html", ".htm", ".md", ".ini",
            ".cfg", ".conf", ".yaml", ".yml", ".py", ".js", ".sql", ".sh", ".bat", ".ps1",
            ".css", ".c", ".h", ".cpp", ".java", ".tex"}


def looks_like_text(data: bytes, min_ratio: float = 0.95) -> bool:
    """True if `data` is mostly printable text (UTF-8, or ASCII with common controls)."""
    if not data:
        return False
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        # A cut at the end of a sample may split one character: allow that.
        try:
            s = data[:-3].decode("utf-8")
        except UnicodeDecodeError:
            return False
    if not s:
        return False
    ok = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    return ok / len(s) >= min_ratio


def verify_magic(name: str, data: bytes) -> bool | None:
    """Check `data` against the file type implied by `name`.

    Returns True (matches), False (does not match) or None (type unknown, cannot tell).
    """
    ext = Path(name).suffix.lower()
    if ext == ".mp4":
        return data[4:8] == b"ftyp"
    sigs = MAGIC.get(ext)
    if sigs:
        return any(data.startswith(s) for s in sigs)
    if ext in TEXT_EXT:
        return looks_like_text(data[:65536])
    return None


def looks_random(block: bytes) -> bool:
    """Heuristic: True if `block` has the byte statistics of encrypted or compressed data.

    Needs at least 1 KiB to be meaningful. Compressed data also returns True, so a caller
    must add format knowledge before it says "this block is encrypted".
    """
    n = len(block)
    if n < 1024:
        return False
    return shannon_entropy(block) >= (7.5 if n >= 2048 else 7.2)


def safe_relative(name: str) -> Path | None:
    """Turn an archive member name into a safe relative path, or None if it is unsafe.

    Blocks absolute paths, drive letters, and any '..' part (zip-slip).
    """
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return None
    parts = [p for p in posixpath.normpath(n).split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    if PureWindowsPath(n).drive or PurePosixPath(n).is_absolute():
        return None
    return Path(*parts)


def ensure_separate_output(src: Path, out_dir: Path) -> None:
    """Refuse an output folder that is the folder of the source file."""
    src_parent = Path(src).resolve().parent
    out = Path(out_dir).resolve()
    if out == src_parent:
        raise ValueError("The output folder must not be the folder of the encrypted file.")
