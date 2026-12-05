"""Static ELF analysis (optional dependency: pyelftools) and Linux shell heuristics.

Nothing here executes the file. Every function returns a list of (points, reason).
"""
from __future__ import annotations

import io
import re
from typing import BinaryIO

from ..util import shannon_entropy

try:  # optional dependency
    from elftools.elf.elffile import ELFFile  # type: ignore
    from elftools.elf.sections import SymbolTableSection  # type: ignore
except ImportError:  # pragma: no cover
    ELFFile = None  # type: ignore
    SymbolTableSection = None  # type: ignore

Hit = tuple[int, str]

# Strings that point to malicious behaviour in a binary. (regex, points, reason)
ELF_STRING_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(rb"/etc/ld\.so\.preload"), 35, "References /etc/ld.so.preload (rootkit persistence)"),
    (re.compile(rb"stratum\+(tcp|ssl)://"), 40, "Cryptominer pool URL (stratum)"),
    (re.compile(rb"xmrig|cryptonight|randomx", re.I), 20, "Cryptominer keyword"),
    (re.compile(rb"/dev/tcp/"), 30, "Reverse shell string (/dev/tcp/)"),
    (re.compile(rb"bash\s+-i\s*>&|sh\s+-i\s*<&"), 35, "Interactive reverse shell command"),
    (re.compile(rb"authorized_keys"), 15, "References ssh authorized_keys"),
    (re.compile(rb"TracerPid"), 10, "Reads TracerPid (debugger check)"),
]
# Persistence writes: each counts 10, total capped at 25.
ELF_PERSIST_PATTERNS = [
    rb"/etc/cron\.(d|daily|hourly)", rb"/var/spool/cron", rb"/etc/crontab",
    rb"/etc/systemd/system/", rb"systemctl\s+enable", rb"/etc/rc\.local", rb"/etc/init\.d/",
]
HOOK_SYMBOLS = {"readdir", "readdir64", "fopen", "fopen64", "getdents", "getdents64",
                "accept", "pam_authenticate", "pam_get_authtok", "unlink", "stat"}

HIGH_ENTROPY = 7.2


def _symbols(elf) -> tuple[set[str], set[str]]:
    """Return (imported, defined) dynamic symbol names."""
    imported: set[str] = set()
    defined: set[str] = set()
    sec = elf.get_section_by_name(".dynsym")
    if sec is None or SymbolTableSection is None or not isinstance(sec, SymbolTableSection):
        return imported, defined
    for sym in sec.iter_symbols():
        if not sym.name:
            continue
        if sym["st_shndx"] == "SHN_UNDEF":
            imported.add(sym.name)
        else:
            defined.add(sym.name)
    return imported, defined


def analyze_elf(data: bytes | None = None, fileobj: BinaryIO | None = None,
                head: bytes = b"") -> tuple[list[Hit], dict]:
    """Analyse an ELF. Give `data` (whole file) or an open `fileobj`; `head` is searched
    for strings (first bytes, or the whole file when `data` is given).
    Returns (hits, details). Needs pyelftools for structure checks; the string checks
    and the UPX check work without it.
    """
    hits: list[Hit] = []
    details: dict = {}
    blob = data if data is not None else head

    if b"UPX!" in blob[:4096] or b"$Info: This file is packed with the UPX" in blob[:4096]:
        hits.append((20, "Packed with UPX (ELF)"))
        details["upx"] = True

    for rx, pts, why in ELF_STRING_PATTERNS:
        if rx.search(blob):
            hits.append((pts, why))
    persist = [p for p in ELF_PERSIST_PATTERNS if re.search(p, blob)]
    if persist:
        hits.append((min(25, 10 * len(persist)), f"Persistence paths in binary ({len(persist)}): cron/systemd/rc"))

    if ELFFile is None:
        details["pyelftools"] = "not installed"
        return hits, details

    try:
        src = fileobj if fileobj is not None else io.BytesIO(data or b"")
        src.seek(0)
        elf = ELFFile(src)
        etype = elf.header["e_type"]
        details["elf_type"] = etype
        imported, defined = _symbols(elf)
        no_sections = elf.header["e_shnum"] == 0
        if no_sections:
            hits.append((10, "ELF has no section headers (stripped or packed)"))

        # high-entropy sections (skip debug/compressed-by-design sections)
        n_high = 0
        for sec in elf.iter_sections():
            if sec["sh_type"] in ("SHT_NOBITS", "SHT_NULL") or sec["sh_size"] < 4096:
                continue
            if sec.name.startswith(".debug") or sec.name.startswith(".zdebug"):
                continue
            if sec["sh_size"] > 32 << 20:
                continue
            ent = shannon_entropy(sec.data())
            if ent > HIGH_ENTROPY:
                n_high += 1
                if n_high <= 2:
                    hits.append((15, f"High-entropy ELF section {sec.name or '?'} ({ent:.2f})"))
        details["high_entropy_sections"] = n_high

        has_interp = any(seg["p_type"] == "PT_INTERP" for seg in elf.iter_segments())
        has_symtab = elf.get_section_by_name(".symtab") is not None
        if etype in ("ET_EXEC", "ET_DYN") and not has_interp and not imported \
                and not has_symtab and not no_sections:
            hits.append((10, "Statically linked and stripped"))
            details["static_stripped"] = True

        if "ptrace" in imported:
            if b"TracerPid" in blob:
                hits.append((10, "Anti-debug: imports ptrace and reads TracerPid"))
            else:
                hits.append((5, "Imports ptrace"))
        hooks = sorted(defined & HOOK_SYMBOLS)
        if etype == "ET_DYN" and "dlsym" in imported and hooks:
            hits.append((20, "Possible LD_PRELOAD hook library: exports " + ", ".join(hooks[:5])))
        if {"socket", "connect", "dup2", "execve"} <= imported:
            hits.append((20, "Reverse shell pattern (imports socket, connect, dup2, execve)"))
    except Exception as e:  # malformed ELF, truncated file
        hits.append((10, "Malformed ELF"))
        details["elf_error"] = str(e)[:100]
    return hits, details


# --- shell heuristics -------------------------------------------------------------------

SHELL_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(rb"(curl|wget)\b[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I), 35,
     "Download piped to shell (curl|sh dropper)"),
    (re.compile(rb"chmod\s+(\+x|[0-7]?[0-7]*7[0-7]*)\s+[^\n]{0,40}/(tmp|dev/shm|var/tmp)/"), 25,
     "Makes a file in /tmp executable"),
    (re.compile(rb"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+(-\w+\s+)*\S*\.bash_history"), 25,
     "Wipes shell history"),
    (re.compile(rb">>?\s*\S*authorized_keys"), 30, "Writes to ssh authorized_keys"),
    (re.compile(rb"/dev/tcp/"), 40, "Reverse shell via /dev/tcp"),
    (re.compile(rb"bash\s+-i\s*>&|\bnc(at)?\b[^\n]{0,40}\s-e\s*/bin/(ba)?sh"), 40, "Reverse shell command"),
    (re.compile(rb"stratum\+(tcp|ssl)://"), 40, "Cryptominer pool URL (stratum)"),
    (re.compile(rb"/etc/ld\.so\.preload"), 40, "Writes /etc/ld.so.preload (rootkit)"),
    (re.compile(rb"(crontab\s+-|>>?\s*/etc/cron|/var/spool/cron)"), 20, "Installs a cron job"),
    (re.compile(rb"systemctl\s+enable|>\s*/etc/systemd/system/"), 15, "Installs a systemd service"),
]
