"""Scan inside ZIP and OOXML files, and detect macros in OLE files.

Members are read into memory and never written to disk. Limits protect against zip bombs.
"""
from __future__ import annotations

import io
import logging
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable

_olevba_mod = None
_olevba_tried = False


def get_olevba():
    """Import oletools.olevba on first use (it is slow and noisy). None if not installed."""
    global _olevba_mod, _olevba_tried
    if not _olevba_tried:
        _olevba_tried = True
        try:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                from oletools import olevba  # type: ignore
            _olevba_mod = olevba
        except ImportError:
            _olevba_mod = None
    return _olevba_mod

Hit = tuple[int, str]

OOXML_MACRO_FREE = {".docx", ".xlsx", ".pptx", ".dotx", ".xltx", ".potx"}
OOXML_EXTS = OOXML_MACRO_FREE | {".docm", ".xlsm", ".pptm", ".dotm", ".xlsb", ".xltm"}
_TEMPLATE_RX = re.compile(rb'Type="[^"]*attachedTemplate"[^>]*Target="(https?://[^"]+)"', re.I)
_TEMPLATE_RX2 = re.compile(rb'Target="(https?://[^"]+)"[^>]*Type="[^"]*attachedTemplate"', re.I)


@dataclass
class ArchiveLimits:
    """Limits for archive scanning. All values are upper bounds."""
    max_depth: int = 3                      # nested archives
    max_members: int = 1000                 # members read per archive
    max_total_size: int = 256 << 20         # uncompressed bytes read per top-level archive
    max_member_size: int = 64 << 20         # one member
    max_ratio: int = 200                    # uncompressed / compressed

    def copy(self) -> "ArchiveLimits":
        return ArchiveLimits(self.max_depth, self.max_members, self.max_total_size,
                             self.max_member_size, self.max_ratio)


# Callback type: (display name, data, depth) -> Finding-like object with .score, .reasons
MemberScanner = Callable[[str, bytes, int], object]


def scan_zip(src: Path | bytes, display: str, limits: ArchiveLimits, depth: int,
             member_scanner: MemberScanner, budget: list[int] | None = None
             ) -> tuple[list[Hit], list, dict]:
    """Scan a ZIP. Return (container hits, member findings, details).

    `display` is the name used as prefix for members (`docs.zip!invoice.docm`).
    `budget` is a one-item list with the remaining uncompressed bytes (shared by
    nested archives).
    """
    hits: list[Hit] = []
    members: list = []
    details: dict = {}
    if budget is None:
        budget = [limits.max_total_size]
    try:
        fobj: BinaryIO = io.BytesIO(src) if isinstance(src, (bytes, bytearray)) else open(src, "rb")
    except OSError as e:
        return hits, members, {"zip_error": str(e)}
    try:
        with fobj, zipfile.ZipFile(fobj) as zf:
            infos = zf.infolist()
            details["members"] = len(infos)
            names = [i.filename for i in infos]
            ext = Path(display.split("!")[-1]).suffix.lower()
            hits.extend(_ooxml_hits(zf, names, ext, details))
            if len(infos) > limits.max_members:
                hits.append((10, f"Archive has {len(infos)} members (limit {limits.max_members}); not all scanned"))
            encrypted = 0
            traversal = 0
            for info in infos[: limits.max_members]:
                if info.is_dir():
                    continue
                n = info.filename
                if n.startswith("/") or ".." in n.replace("\\", "/").split("/"):
                    traversal += 1
                if info.flag_bits & 0x1:
                    encrypted += 1
                    continue
                ratio = info.file_size / max(1, info.compress_size)
                if info.file_size > (1 << 20) and ratio > limits.max_ratio:
                    hits.append((30, f"Possible zip bomb: member {n} ratio {ratio:.0f}:1; skipped"))
                    continue
                if info.file_size > limits.max_member_size or info.file_size > budget[0]:
                    details["skipped_large"] = details.get("skipped_large", 0) + 1
                    continue
                data = _read_member(zf, info, min(limits.max_member_size, budget[0]))
                if data is None:
                    hits.append((30, f"Possible zip bomb: member {n} larger than its declared size; skipped"))
                    continue
                budget[0] -= len(data)
                inner = f"{display}!{n}"
                if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    if depth + 1 > limits.max_depth:
                        hits.append((10, f"Nested archive too deep: {inner}"))
                        continue
                members.append(member_scanner(inner, data, depth + 1))
            if encrypted:
                details["encrypted"] = encrypted
                hits.append((10, f"{encrypted} encrypted member(s) cannot be inspected"))
            if traversal:
                hits.append((15, f"{traversal} member(s) with path traversal names"))
    except zipfile.BadZipFile:
        details["zip_error"] = "bad zip"
    except Exception as e:
        details["zip_error"] = str(e)[:100]
    return hits, members, details


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes | None:
    """Read at most the declared size. Return None if the data is larger (lying header)."""
    try:
        with zf.open(info) as fh:
            data = fh.read(info.file_size + 1)
    except Exception:
        return b""
    if len(data) > info.file_size or len(data) > limit:
        return None
    return data


def _ooxml_hits(zf: zipfile.ZipFile, names: list[str], ext: str, details: dict) -> list[Hit]:
    hits: list[Hit] = []
    if "[Content_Types].xml" not in names:
        return hits
    details["ooxml"] = True
    vba = [n for n in names if n.lower().endswith("vbaproject.bin")]
    if vba:
        hits.append((40, f"Office document contains a VBA macro project ({vba[0]})"))
        if ext in OOXML_MACRO_FREE:
            hits.append((20, f"Macro project inside a macro-free extension ({ext})"))
        details["vba_macros"] = True
    if any(n.lower().startswith(("xl/macrosheets/", "xl/externallinks/")) for n in names):
        hits.append((10, "Excel 4.0 macro sheet or external links"))
    for n in names:
        if not n.endswith(".rels"):
            continue
        try:
            raw = zf.read(n) if zf.getinfo(n).file_size < (1 << 20) else b""
        except Exception:
            continue
        m = _TEMPLATE_RX.search(raw) or _TEMPLATE_RX2.search(raw)
        if m:
            hits.append((30, "Remote template injection: " + m.group(1).decode(errors="replace")[:100]))
            break
    return hits


def ole_macro_hits(data: bytes, filename: str) -> list[Hit]:
    """Detect VBA macros in an OLE (or any Office) file. Uses oletools when installed."""
    olevba = get_olevba()
    if olevba is None:
        if b"V\x00B\x00A\x00" in data[:1 << 20] or b"_VBA_PROJECT" in data[:1 << 20] \
                or b"VBA\x00" in data[:1 << 20]:
            return [(20, "Possible VBA macros (install oletools for a full check)")]
        return []
    hits: list[Hit] = []
    logging.getLogger("olevba").setLevel(logging.CRITICAL)
    try:
        vp = olevba.VBA_Parser(filename, data=data)
    except Exception:
        return hits
    try:
        if not vp.detect_vba_macros():
            return hits
        hits.append((25, "Contains VBA macros"))
        results = vp.analyze_macros(show_decoded_strings=False) or []
        kinds: dict[str, list[str]] = {}
        for typ, kw, _desc in results:
            kinds.setdefault(typ, []).append(kw)
        if kinds.get("AutoExec"):
            hits.append((15, "Macro runs automatically: " + ", ".join(sorted(set(kinds["AutoExec"]))[:4])))
        if kinds.get("Suspicious"):
            kw = sorted(set(kinds["Suspicious"]))
            hits.append((min(30, 8 * len(kw)), "Suspicious macro keywords: " + ", ".join(kw[:6])))
        if kinds.get("IOC"):
            hits.append((10, "Macro contains URL/IP/executable name"))
    except Exception:
        pass
    finally:
        try:
            vp.close()
        except Exception:
            pass
    return hits
