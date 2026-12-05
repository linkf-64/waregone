"""Entropy and magic-byte helpers used by the mass-encryption detector."""
from __future__ import annotations

import math
from collections import Counter

# extension -> tuple of accepted magic prefixes
MAGIC: dict[str, tuple[bytes, ...]] = {
    ".docx": (b"PK\x03\x04",), ".xlsx": (b"PK\x03\x04",), ".pptx": (b"PK\x03\x04",),
    ".odt": (b"PK\x03\x04",), ".ods": (b"PK\x03\x04",), ".odp": (b"PK\x03\x04",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"), ".jar": (b"PK\x03\x04",), ".apk": (b"PK\x03\x04",),
    ".epub": (b"PK\x03\x04",),
    ".doc": (b"\xd0\xcf\x11\xe0",), ".xls": (b"\xd0\xcf\x11\xe0",), ".ppt": (b"\xd0\xcf\x11\xe0",),
    ".pdf": (b"%PDF",),
    ".png": (b"\x89PNG",),
    ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF8",),
    ".bmp": (b"BM",),
    ".gz": (b"\x1f\x8b",), ".7z": (b"7z\xbc\xaf",), ".rar": (b"Rar!",),
    ".bz2": (b"BZh",), ".xz": (b"\xfd7zXZ",),
    ".sqlite": (b"SQLite format 3",), ".db": (b"SQLite format 3",),
    ".exe": (b"MZ",), ".dll": (b"MZ",),
}

# Text-like extensions: legitimate content has low entropy.
TEXT_EXTS = frozenset({
    ".txt", ".csv", ".log", ".md", ".json", ".xml", ".html", ".htm", ".css", ".js",
    ".py", ".c", ".h", ".cpp", ".java", ".sh", ".ini", ".cfg", ".conf", ".yaml", ".yml",
    ".rtf", ".tex", ".sql", ".bat", ".ps1", ".toml", ".svg",
})

# Extensions that are normal rename targets (editors, downloads, backups).
BENIGN_RENAME_EXTS = frozenset({
    ".tmp", ".temp", ".part", ".crdownload", ".download", ".partial", ".bak", ".swp",
    ".swx", ".old", ".orig", ".lock", ".new", ".save", ".sav", ".bk", ".~",
})

SAMPLE_SIZE = 64 * 1024
MIN_SAMPLE = 1024


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def magic_matches(ext: str, head: bytes) -> bool | None:
    """True/False if ``ext`` has known magic bytes; None if the extension is not known."""
    sigs = MAGIC.get(ext.lower())
    if sigs is None:
        return None
    return any(head.startswith(s) for s in sigs)


def is_known_extension(ext: str) -> bool:
    """True for extensions we know (magic table, text, benign rename targets)."""
    e = ext.lower()
    return e in MAGIC or e in TEXT_EXTS or e in BENIGN_RENAME_EXTS
