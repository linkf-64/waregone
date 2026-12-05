"""Classify a file into a coarse kind, so heuristics apply only where they make sense.

Kinds: pe, elf, ole, zip, pdf, script, text, source, skip, binary.
"""
from __future__ import annotations

import re
from pathlib import Path

_SHELL_SHEBANG = re.compile(rb"#!\s*\S*/(env\s+(-S\s+)?)?(ba|z|da|k|a|fi)?sh\b|#!\s*\S*/(env\s+)?(pwsh|powershell)\b")

SCRIPT_EXTS = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
               ".hta", ".sh", ".bash", ".zsh", ".bas", ".vba"}
SOURCE_EXTS = {".py", ".pyi", ".md", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini",
               ".cfg", ".yar", ".yara", ".c", ".h", ".cpp", ".hpp", ".cs", ".java", ".go",
               ".rs", ".rb", ".pl", ".php", ".ts", ".css", ".html", ".htm", ".xml", ".tex",
               ".csv", ".lock", ".in", ".sql", ".patch", ".diff"}
SKIP_EXTS = {".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp",
             ".mp3", ".mp4", ".mkv", ".avi", ".wav", ".flac", ".ogg", ".ttf", ".otf",
             ".woff", ".woff2"}


def looks_like_text(head: bytes) -> bool:
    sample = head[:8192]
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    printable = sum(32 <= b < 127 or b in (9, 10, 13) or b >= 128 for b in sample)
    return printable / len(sample) > 0.95


def classify(name: str, head: bytes) -> str:
    """Return the kind for a file name and its first bytes."""
    ext = Path(name).suffix.lower()
    if head[:2] == b"MZ" and len(head) >= 64:
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[:5] == b"%PDF-":
        return "pdf"
    if ext in SKIP_EXTS:
        return "skip"
    if ext in SCRIPT_EXTS:
        return "script"
    if head[:2] == b"#!" and _SHELL_SHEBANG.match(head[:128]):
        return "script"
    if ext in SOURCE_EXTS:
        return "source"
    if looks_like_text(head):
        return "text"
    return "binary"
