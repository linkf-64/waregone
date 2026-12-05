"""Static PE analysis (optional dependency: pefile). Never executes the file."""
from __future__ import annotations

from pathlib import Path

from ..util import shannon_entropy

try:  # optional dependency
    import pefile  # type: ignore
except ImportError:  # pragma: no cover
    pefile = None

Hit = tuple[int, str]

# Imports commonly abused for injection, keylogging or anti-analysis.
SUSPICIOUS_IMPORTS = {
    b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread",
    b"NtUnmapViewOfSection", b"SetWindowsHookExA", b"SetWindowsHookExW",
    b"GetAsyncKeyState", b"IsDebuggerPresent", b"CryptEncrypt",
    b"QueueUserAPC", b"URLDownloadToFileA", b"URLDownloadToFileW",
}

STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".tls",
    ".pdata", ".xdata", ".crt", ".didat", ".gfids", ".00cfg", ".debug", ".sdata", ".itext",
    ".code", ".init", ".fini", ".orpc", ".retplne", ".voltbl", ".rodata", ".ndata",
    "code", "data", "bss", ".detourc", ".detourd", ".text0", ".textbss", ".sxdata",
}
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000
HIGH_ENTROPY = 7.2
MAX_RESOURCES = 300


def _is_pe(buf: bytes) -> bool:
    """True if buf starts with a plausible PE image (MZ header and PE signature)."""
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return False
    off = int.from_bytes(buf[0x3C:0x40], "little")
    return off < len(buf) - 4 and buf[off:off + 4] == b"PE\0\0"


def _embedded_pe(blob: bytes) -> int:
    """Return the offset of an embedded PE image inside blob, or -1."""
    pos = 0
    while True:
        pos = blob.find(b"MZ", pos)
        if pos < 0:
            return -1
        if _is_pe(blob[pos:pos + 4096]):
            return pos
        pos += 2


def analyze_pe(path: Path | None, data: bytes | None, head: bytes,
               size: int) -> tuple[list[Hit], dict]:
    """Analyse a PE. Give `data` (whole file) or `path` (large file, memory mapped).

    Returns (hits, details). `details` has `imphash` and `authenticode`
    ("present (not verified)" or "absent"). Without pefile, only simple checks run.
    """
    hits: list[Hit] = []
    details: dict = {}
    if b"UPX0" in head and b"UPX1" in head:
        hits.append((15, "Packed with UPX"))
    if pefile is None:
        if shannon_entropy(head) > HIGH_ENTROPY:
            hits.append((15, "High overall entropy (packed or encrypted)"))
        names = sorted(i.decode() for i in SUSPICIOUS_IMPORTS if i in head)
        if names:
            hits.append((min(40, 10 * len(names)), "Suspicious API names: " + ", ".join(names)))
        return hits, details
    try:
        pe = pefile.PE(data=data) if data is not None else pefile.PE(str(path), fast_load=False)
    except Exception:
        hits.append((10, "Malformed PE header"))
        return hits, details
    try:
        _pe_checks(pe, hits, details, size)
    except Exception as e:  # damaged structures must not stop the scan
        details["pe_error"] = str(e)[:100]
    finally:
        try:
            pe.close()
        except Exception:
            pass
    return hits, details


def _pe_checks(pe, hits: list[Hit], details: dict, size: int) -> None:
    data = pe.__data__
    high_entropy = False
    n_wx = 0
    odd_names: list[str] = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode(errors="replace")
        ent = s.get_entropy()
        if ent > HIGH_ENTROPY and s.SizeOfRawData > 1024:
            high_entropy = True
            hits.append((15, f"High-entropy section {name} ({ent:.2f})"))
        ch = s.Characteristics
        if ch & IMAGE_SCN_MEM_EXECUTE and ch & IMAGE_SCN_MEM_WRITE:
            n_wx += 1
            hits.append((15, f"Section {name} is writable and executable"))
        low = name.lower()
        if low not in STANDARD_SECTIONS and not low.startswith((".text", ".data", ".rdata")):
            odd_names.append(name)
    if odd_names:
        hits.append((min(15, 5 * len(odd_names)), "Non-standard section names: " + ", ".join(odd_names[:5])))

    # imports
    n_imports = 0
    dlls: set[str] = set()
    bad = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dlls.add(entry.dll.decode(errors="replace").lower() if entry.dll else "")
        for imp in entry.imports:
            n_imports += 1
            if imp.name in SUSPICIOUS_IMPORTS:
                bad.add(imp.name.decode())
    if bad:
        hits.append((min(40, 10 * len(bad)), "Suspicious imports: " + ", ".join(sorted(bad))))
    details["import_count"] = n_imports
    dotnet = "mscoree.dll" in dlls
    if n_imports <= 5 and (high_entropy or shannon_entropy(data[:1 << 20]) > HIGH_ENTROPY) and not dotnet:
        hits.append((20, f"Very few imports ({n_imports}) with high entropy (packed)"))

    try:
        details["imphash"] = pe.get_imphash() or ""
    except Exception:
        details["imphash"] = ""

    # Authenticode: only checks that a certificate table exists. It does NOT verify it.
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = sec_dir.VirtualAddress != 0 and sec_dir.Size != 0
    except Exception:
        signed = False
    details["authenticode"] = "present (not verified)" if signed else "absent"

    # overlay
    try:
        ov_off = pe.get_overlay_data_start_offset()
    except Exception:
        ov_off = None
    if ov_off is not None and ov_off < len(data):
        overlay = data[ov_off: ov_off + (8 << 20)]
        if signed:  # the certificate table sits in the overlay; exclude it
            overlay = overlay[: max(0, sec_dir.VirtualAddress - ov_off)]
        details["overlay_size"] = max(0, len(data) - ov_off)
        if len(overlay) > 4096 and shannon_entropy(overlay) > HIGH_ENTROPY:
            hits.append((15, f"High-entropy overlay ({len(overlay)} bytes)"))
        pos = _embedded_pe(overlay)
        if pos >= 0:
            hits.append((25, f"Embedded PE file in overlay (offset {ov_off + pos})"))

    # resources
    try:
        if _resource_has_pe(pe):
            hits.append((25, "Embedded PE file in resources"))
    except Exception:
        pass

    # Version information (CompanyName, OriginalFilename ...). Used by the masquerade check.
    try:
        vi = _version_info(pe)
        if vi:
            details["version_info"] = vi
    except Exception:
        pass

    # TLS callbacks
    try:
        tls = pe.DIRECTORY_ENTRY_TLS.struct
        cb = tls.AddressOfCallBacks
        if cb:
            rva = cb - pe.OPTIONAL_HEADER.ImageBase
            ptr = pe.get_qword_at_rva(rva) if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS \
                else pe.get_dword_at_rva(rva)
            if ptr:
                hits.append((10, "TLS callbacks present (run before the entry point)"))
                details["tls_callbacks"] = True
    except Exception:
        pass

    # Unsigned + otherwise suspicious: small extra weight.
    if not signed and hits and any(p >= 15 for p, _ in hits):
        hits.append((5, "No Authenticode signature"))


VERSION_KEYS = ("CompanyName", "OriginalFilename", "InternalName", "ProductName", "FileDescription")


def _version_info(pe) -> dict[str, str]:
    """Return the main StringFileInfo fields of a PE (empty dict if none)."""
    out: dict[str, str] = {}
    for fi in getattr(pe, "FileInfo", None) or []:
        for entry in fi if isinstance(fi, list) else [fi]:
            if getattr(entry, "Key", b"") != b"StringFileInfo":
                continue
            for st in getattr(entry, "StringTable", []):
                for k, v in st.entries.items():
                    key = k.decode(errors="replace") if isinstance(k, bytes) else str(k)
                    if key in VERSION_KEYS and key not in out:
                        val = v.decode(errors="replace") if isinstance(v, bytes) else str(v)
                        out[key] = val.strip("\x00 ")[:200]
    return out


def _resource_has_pe(pe) -> bool:
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return False
    seen = 0
    stack = [root]
    while stack:
        node = stack.pop()
        for entry in getattr(node, "entries", []):
            if hasattr(entry, "directory"):
                stack.append(entry.directory)
                continue
            seen += 1
            if seen > MAX_RESOURCES:
                return False
            d = entry.data.struct
            if d.Size < 64 or d.Size > 32 << 20:
                continue
            blob = pe.get_data(d.OffsetToData, min(d.Size, 1 << 20))
            if _is_pe(blob):
                return True
    return False
