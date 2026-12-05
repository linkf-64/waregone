"""Salvage the intact parts of partly encrypted files.

Many modern ransomware families encrypt only the start of a file, or only some blocks
of a large file, to work faster. The rest of the file is still the original. This
module finds the intact parts and copies out what can be used.

What it does NOT do: it cannot decrypt the encrypted blocks. Those bytes are lost
unless you have the key.

How `recovered_bytes` is counted: it is the number of bytes of the INPUT file that
were rescued (for ZIP: the compressed size of the members that pass their CRC-32
check; for a carved image: the size of the image; for text: the size of the text
regions; for the generic report: the size of the intact ranges).

Reading is streamed or capped. Files larger than `MAX_FORMAT_BYTES` get the generic
range report only. For huge files the block size grows so the scan stays fast; each
block is judged from its first 4 KiB sample.
"""
from __future__ import annotations

import bz2
import json
import struct
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import BinaryIO

from ..util import shannon_entropy
from ._common import TEXT_EXT, ensure_separate_output, safe_relative

BLOCK = 4096
MAX_BLOCKS = 16384
PLAIN_ENTROPY = 7.0            # below this a block cannot be encrypted or compressed data
MAX_FORMAT_BYTES = 256 << 20   # format handlers read at most this much into memory
MAX_TEXT_BYTES = 64 << 20

ZIP_EXT = {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".apk", ".epub",
           ".docm", ".xlsm", ".pptm", ".vsdx"}
JPEG_EXT = {".jpg", ".jpeg", ".jpe"}
SQLITE_EXT = {".db", ".sqlite", ".sqlite3", ".db3", ".sdb"}
CONTAINER_EXT = {".vmdk", ".vhd", ".vhdx", ".qcow2", ".vdi", ".img", ".iso", ".raw", ".bak",
                 ".vmem", ".ova", ".vmsn", ".vmss", ".nvram", ".bin", ".dat", ".mdf", ".ldf"}


@dataclass
class Region:
    offset: int
    length: int
    state: str  # "plain" | "zero" | "high"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SalvageResult:
    """Outcome of `salvage_file`. `method` is "none" when nothing could be recovered."""

    recovered_bytes: int
    total_bytes: int
    output: str | None
    method: str
    notes: list[str] = field(default_factory=list)
    regions: list[Region] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    format: str = "unknown"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["regions"] = [r.to_dict() for r in self.regions]
        return d


# ---------------------------------------------------------------------------
# Block classification
# ---------------------------------------------------------------------------

def classify_regions(path: Path) -> tuple[list[Region], int]:
    """Split a file into regions: "zero", "plain" (low entropy) or "high" (random-like).

    "high" means encrypted OR compressed. The caller needs format knowledge to tell
    them apart. Returns (regions, block_size).
    """
    path = Path(path)
    size = path.stat().st_size
    if size == 0:
        return [], BLOCK
    bs = BLOCK
    if size > BLOCK * MAX_BLOCKS:
        bs = -(-size // MAX_BLOCKS // BLOCK) * BLOCK
    regions: list[Region] = []
    prev = "plain"
    with open(path, "rb") as f:
        off = 0
        while off < size:
            f.seek(off)
            sample = f.read(min(BLOCK, bs))
            blen = min(bs, size - off)
            if len(sample) < 1024 and regions:
                state = prev            # a short tail is judged like the block before it
            elif not sample.strip(b"\x00"):
                state = "zero"
            elif len(sample) >= 1024 and shannon_entropy(sample) >= PLAIN_ENTROPY:
                state = "high"
            else:
                state = "plain"
            if regions and regions[-1].state == state:
                regions[-1].length += blen
            else:
                regions.append(Region(off, blen, state))
            prev = state
            off += blen
    return regions, bs


def _total(regions: list[Region], state: str) -> int:
    return sum(r.length for r in regions if r.state == state)


# ---------------------------------------------------------------------------
# Output helper (None out_dir = dry run: nothing is written)
# ---------------------------------------------------------------------------

class _Out:
    def __init__(self, out_dir: Path | None, stem: str):
        self.dir = out_dir
        self.stem = stem
        self.written: list[str] = []

    @property
    def dry(self) -> bool:
        return self.dir is None

    def path(self, suffix: str) -> Path | None:
        if self.dir is None:
            return None
        p = self.dir / f"{self.stem}{suffix}"
        i = 1
        while p.exists():                      # never overwrite an earlier output
            p = self.dir / f"{self.stem}.{i}{suffix}"
            i += 1
        return p

    def write(self, suffix: str, data: bytes) -> str | None:
        p = self.path(suffix)
        if p is None:
            return None
        p.write_bytes(data)
        self.written.append(str(p))
        return str(p)


def _original_name(enc: Path) -> tuple[str, str]:
    """Guess (original_file_name, kind_extension) from names like 'a.docx.locked'."""
    known = (ZIP_EXT | JPEG_EXT | SQLITE_EXT | CONTAINER_EXT | TEXT_EXT | {".png", ".pdf", ".gif"})
    parts = enc.name.split(".")
    for i in range(len(parts) - 1, 0, -1):
        ext = "." + parts[i].lower()
        if ext in known:
            return ".".join(parts[: i + 1]), ext
    return enc.name, enc.suffix.lower()


# ---------------------------------------------------------------------------
# ZIP / OOXML
# ---------------------------------------------------------------------------

@dataclass
class _ZipEntry:
    name: str
    method: int
    flags: int
    crc: int
    csize: int
    usize: int
    lho: int


def _find_eocd(f: BinaryIO, size: int) -> tuple[int, int, int] | None:
    """Return (cd_size, cd_offset, anchor) where anchor is the file offset the CD offset
    is relative to (the EOCD or ZIP64 record position). Data may follow the EOCD."""
    tail_len = min(size, (2 << 20))
    f.seek(size - tail_len)
    tail = f.read(tail_len)
    base = size - tail_len
    pos = len(tail)
    while True:
        pos = tail.rfind(b"PK\x05\x06", 0, pos)
        if pos < 0:
            return None
        rec = tail[pos:pos + 22]
        if len(rec) < 22:
            continue
        _, _, _, _, total, cd_size, cd_off, clen = struct.unpack("<4sHHHHIIH", rec)
        anchor = base + pos
        if cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF or total == 0xFFFF:
            loc = tail[max(0, pos - 20):pos]
            if len(loc) == 20 and loc[:4] == b"PK\x06\x07":
                rec64_off = struct.unpack("<Q", loc[8:16])[0]
                # The ZIP64 record is normally right before the locator.
                for cand in (anchor - 20 - 56, rec64_off):
                    if 0 <= cand < size:
                        f.seek(cand)
                        r64 = f.read(56)
                        if r64[:4] == b"PK\x06\x06" and len(r64) == 56:
                            cd_size, cd_off = struct.unpack("<QQ", r64[40:56])
                            return cd_size, cd_off, cand
            continue
        if cd_size <= anchor and 0 <= anchor - cd_size - cd_off <= size:
            return cd_size, cd_off, anchor


def _parse_cd(cd: bytes) -> list[_ZipEntry]:
    out: list[_ZipEntry] = []
    p = 0
    while p + 46 <= len(cd) and cd[p:p + 4] == b"PK\x01\x02":
        (_, _, _, flags, method, _, _, crc, csize, usize, nlen, elen, clen, _, _, _,
         lho) = struct.unpack("<4sHHHHHHIIIHHHHHII", cd[p:p + 46])
        name_b = cd[p + 46:p + 46 + nlen]
        extra = cd[p + 46 + nlen:p + 46 + nlen + elen]
        q = 0
        while q + 4 <= len(extra):
            hid, hl = struct.unpack("<HH", extra[q:q + 4])
            if hid == 1:                                  # ZIP64 extended information
                z = extra[q + 4:q + 4 + hl]
                zi = 0
                if usize == 0xFFFFFFFF and zi + 8 <= len(z):
                    usize = struct.unpack("<Q", z[zi:zi + 8])[0]; zi += 8
                if csize == 0xFFFFFFFF and zi + 8 <= len(z):
                    csize = struct.unpack("<Q", z[zi:zi + 8])[0]; zi += 8
                if lho == 0xFFFFFFFF and zi + 8 <= len(z):
                    lho = struct.unpack("<Q", z[zi:zi + 8])[0]
            q += 4 + hl
        name = name_b.decode("utf-8" if flags & 0x800 else "cp437", errors="replace")
        out.append(_ZipEntry(name, method, flags, crc, csize, usize, lho))
        p += 46 + nlen + elen + clen
    return out


def _decomp_check(f: BinaryIO, start: int, e: _ZipEntry, sink) -> bool:
    """Decompress a member from `start`, check its CRC-32 and size. Stream to `sink`
    (a binary file or None). Return True only if the CRC matches."""
    if e.method == 0:
        dec = None
    elif e.method == 8:
        dec = zlib.decompressobj(-15)
    elif e.method == 12:
        dec = bz2.BZ2Decompressor()
    else:
        return False
    f.seek(start)
    remaining = e.csize
    state = {"crc": 0, "n": 0}

    def emit(b: bytes) -> bool:
        state["n"] += len(b)
        if state["n"] > e.usize:
            return False                       # more data than declared: bomb or garbage
        state["crc"] = zlib.crc32(b, state["crc"])
        if sink is not None:
            sink.write(b)
        return True

    try:
        while remaining > 0:
            chunk = f.read(min(1 << 20, remaining))
            if not chunk:
                return False
            remaining -= len(chunk)
            if dec is None:
                if not emit(chunk):
                    return False
                continue
            data = chunk
            while True:
                if not emit(dec.decompress(data, 1 << 20)):
                    return False
                if isinstance(dec, bz2.BZ2Decompressor):
                    if dec.eof or dec.needs_input:
                        break
                    data = b""
                else:
                    data = dec.unconsumed_tail
                    if not data:
                        break
        if e.method == 8 and not emit(dec.flush()):
            return False
    except (zlib.error, OSError, ValueError, EOFError):
        return False
    return state["n"] == e.usize and state["crc"] & 0xFFFFFFFF == e.crc


def _salvage_zip(f: BinaryIO, size: int, out: _Out, res: SalvageResult) -> bool:
    found = _find_eocd(f, size)
    if found is None:
        return False
    cd_size, cd_off, anchor = found
    delta = anchor - cd_size - cd_off
    if cd_size > (64 << 20):
        return False
    f.seek(cd_off + delta)
    entries = _parse_cd(f.read(cd_size))
    if not entries:
        return False
    res.format = "zip"
    if delta:
        res.notes.append(f"Data was added before the ZIP data ({delta} bytes). Offsets were shifted.")
    members_dir = out.path(".members") if not out.dry else None
    good: list[tuple[_ZipEntry, Path | None]] = []
    bad: list[str] = []
    for e in entries:
        if e.name.endswith("/"):
            continue
        rel = safe_relative(e.name)
        if e.flags & 1 or rel is None or e.csize > size:
            bad.append(e.name)
            continue
        base = e.lho + delta
        f.seek(base)
        lh = f.read(30)
        starts: list[int] = []
        if lh[:4] == b"PK\x03\x04" and len(lh) == 30:
            nlen, elen = struct.unpack("<HH", lh[26:30])
            starts.append(base + 30 + nlen + elen)
        else:                                   # local header is encrypted: guess the extra size
            nb = len(e.name.encode("utf-8" if e.flags & 0x800 else "cp437", errors="replace"))
            starts.extend(base + 30 + nb + x for x in range(0, 65))
        ok = False
        dest = members_dir / rel if members_dir is not None else None
        for st in starts:
            if st + e.csize > size:
                continue
            if e.method == 8:                   # cheap pre-check before a full pass
                f.seek(st)
                probe = f.read(256)
                try:
                    zlib.decompressobj(-15).decompress(probe, 4096)
                except zlib.error:
                    continue
            if dest is not None:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with open(dest, "wb") as sink:
                    ok = _decomp_check(f, st, e, sink)
                if not ok:
                    dest.unlink(missing_ok=True)
            else:
                ok = _decomp_check(f, st, e, None)
            if ok:
                break
        if ok:
            good.append((e, dest))
        else:
            bad.append(e.name)
    if not good:
        res.notes.append("The ZIP central directory is intact, but no member passed its CRC-32 check.")
        return False
    res.recovered_bytes = sum(e.csize for e, _ in good)
    res.method = "zip_members"
    res.output = str(members_dir) if members_dir is not None else None
    if members_dir is not None:
        out.written.append(str(members_dir))
        import zipfile
        zpath = out.path(".salvaged.zip")
        assert zpath is not None
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            for e, dest in good:
                if dest is not None and dest.exists():
                    zf.write(dest, e.name.replace("\\", "/"))
        out.written.append(str(zpath))
    res.notes.append(f"Recovered {len(good)} of {len(good) + len(bad)} members; each passed its CRC-32 check.")
    if bad:
        shown = ", ".join(bad[:10]) + (" ..." if len(bad) > 10 else "")
        res.notes.append(f"Lost members (data in encrypted area): {shown}")
    lowered = {e.name.lower() for e, _ in good}
    if "[content_types].xml" not in lowered and any(e.name.lower() == "[content_types].xml" for e in entries):
        res.notes.append("The member [Content_Types].xml is lost, so the rebuilt ZIP will not open "
                         "as a document. Read the XML or media files in the members folder.")
    return True


# ---------------------------------------------------------------------------
# JPEG
# ---------------------------------------------------------------------------

_SCAN_OK_MARKERS = {0xC4, 0xDA, 0xDC, 0xDD, 0xD9, 0xFE}


def _jpeg_walk(data: bytes, start: int = 0) -> tuple[int, bool, bool]:
    """Walk JPEG structure from `start`. Return (valid_end, complete, saw_scan).

    `valid_end` is the offset up to which the structure is consistent. Random bytes
    break the rules fast: in valid scan data every 0xFF is followed by 0x00, an RST
    marker or a known marker.
    """
    n = len(data)
    if data[start:start + 3] != b"\xff\xd8\xff":
        return start, False, False
    pos = start + 2
    saw_scan = False
    while pos + 4 <= n:
        if data[pos] != 0xFF:
            return pos, False, saw_scan
        while pos + 1 < n and data[pos + 1] == 0xFF:
            pos += 1
        m = data[pos + 1]
        if m == 0xD9:
            return pos + 2, True, saw_scan
        if m == 0x00 or m == 0x01 or 0xD0 <= m <= 0xD8:
            return pos, False, saw_scan
        if not (0xC0 <= m <= 0xFE):
            return pos, False, saw_scan
        seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if seg_len < 2 or pos + 2 + seg_len > n:
            return pos, False, saw_scan
        seg_start = pos
        pos += 2 + seg_len
        if m != 0xDA:
            continue
        saw_scan = True
        i = pos
        while True:                                 # entropy-coded data
            j = data.find(b"\xff", i)
            if j < 0 or j + 1 >= n:
                return (n if j < 0 else j), False, saw_scan
            b = data[j + 1]
            if b == 0x00 or 0xD0 <= b <= 0xD7:
                i = j + 2
            elif b == 0xFF:
                i = j + 1
            elif b in _SCAN_OK_MARKERS:
                pos = j
                break
            else:
                return j, False, saw_scan
        if pos == seg_start:
            return pos, False, saw_scan
    return pos, False, saw_scan


def _salvage_jpeg(data: bytes, out: _Out, res: SalvageResult) -> bool:
    end, complete, saw_scan = _jpeg_walk(data, 0)
    if complete:
        res.format, res.method, res.recovered_bytes = "jpeg", "jpeg_intact", end
        res.output = out.write(".salvaged.jpg", data[:end])
        res.notes.append("The JPEG is complete. Only data after it was added or changed.")
        return True
    if saw_scan and end > 600:
        res.format, res.method, res.recovered_bytes = "jpeg", "jpeg_partial", end
        res.output = out.write(".salvaged.jpg", data[:end] + b"\xff\xd9")
        res.notes.append(f"The first {end} bytes form valid JPEG data. The rest is encrypted or lost. "
                         "The saved image shows only the top part. The last rows can show noise.")
        return True
    # Header encrypted: look for complete embedded JPEGs (for example EXIF thumbnails).
    found: list[bytes] = []
    pos = 1
    while len(found) < 50:
        pos = data.find(b"\xff\xd8\xff", pos)
        if pos < 0:
            break
        e, comp, _ = _jpeg_walk(data, pos)
        if comp and e - pos >= 1024:
            found.append(data[pos:e])
            pos = e
        else:
            pos += 3
    if not found:
        return False
    res.format, res.method = "jpeg", "jpeg_embedded"
    res.recovered_bytes = sum(len(x) for x in found)
    for i, blob in enumerate(found, 1):
        p = out.write(f".embedded{i}.jpg", blob)
        if i == 1:
            res.output = p
    res.notes.append(f"Carved {len(found)} complete embedded JPEG image(s), usually small thumbnails. "
                     "The main image is lost: its header tables are encrypted.")
    return True


# ---------------------------------------------------------------------------
# PNG
# ---------------------------------------------------------------------------

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _png_walk(data: bytes, start: int) -> tuple[list[tuple[int, int]], bool]:
    """Return (list of (offset, end) of valid chunks, complete)."""
    chunks: list[tuple[int, int]] = []
    pos = start + 8
    n = len(data)
    first = True
    while pos + 12 <= n:
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        end = pos + 12 + ln
        if end > n or not typ.isalpha():
            break
        if zlib.crc32(data[pos + 4:pos + 8 + ln]) & 0xFFFFFFFF != struct.unpack(">I", data[end - 4:end])[0]:
            break
        if first and (typ != b"IHDR" or ln != 13):
            break
        first = False
        chunks.append((pos, end))
        pos = end
        if typ == b"IEND":
            return chunks, True
    return chunks, False


def _salvage_png(data: bytes, out: _Out, res: SalvageResult) -> bool:
    if data.startswith(PNG_SIG):
        chunks, complete = _png_walk(data, 0)
        if chunks and complete:
            res.format, res.method, res.recovered_bytes = "png", "png_intact", chunks[-1][1]
            res.output = out.write(".salvaged.png", data[:chunks[-1][1]])
            res.notes.append("The PNG is complete. Every chunk passed its CRC-32 check.")
            return True
        idat = [c for c in chunks if data[c[0] + 4:c[0] + 8] == b"IDAT"]
        if idat:
            iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
            res.format, res.method, res.recovered_bytes = "png", "png_partial", chunks[-1][1]
            res.output = out.write(".salvaged.png", data[:chunks[-1][1]] + iend)
            res.notes.append("The PNG is cut: the image data after the intact part is encrypted. "
                             "Some viewers show the top rows; others reject the file.")
            return True
    found = 0
    pos = 1
    while found < 50:
        pos = data.find(PNG_SIG, pos)
        if pos < 0:
            break
        chunks, complete = _png_walk(data, pos)
        if chunks and complete:
            found += 1
            end = chunks[-1][1]
            p = out.write(f".embedded{found}.png", data[pos:end])
            if found == 1:
                res.output = p
            res.recovered_bytes += end - pos
            pos = end
        else:
            pos += 8
    if found:
        res.format, res.method = "png", "png_embedded"
        res.notes.append(f"Carved {found} complete embedded PNG image(s). The main image is lost.")
        return True
    return False


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------

def _sqlite_page_ok(page: bytes, page_no: int, ps: int) -> bool:
    off = 100 if page_no == 1 else 0
    if len(page) < ps or len(page) < off + 12:
        return False
    t = page[off]
    if t not in (2, 5, 10, 13):
        return False
    first_free, ncell, content, frag = struct.unpack(">HHHB", page[off + 1:off + 8])
    content = content or 65536
    hdr = off + (12 if t in (2, 5) else 8)
    if ncell == 0 or frag > 60 or first_free >= ps or content > ps:
        return False
    if hdr + 2 * ncell > content:
        return False
    for i in range(ncell):
        ptr = struct.unpack(">H", page[hdr + 2 * i:hdr + 2 * i + 2])[0]
        if not (content <= ptr < ps):
            return False
    return True


def _sqlite_header(ps: int, pages: int) -> bytes:
    h = bytearray(100)
    h[0:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", h, 16, 1 if ps == 65536 else ps)
    h[18] = h[19] = 1
    h[21], h[22], h[23] = 64, 32, 32
    struct.pack_into(">I", h, 24, 1)
    struct.pack_into(">I", h, 28, pages)
    struct.pack_into(">I", h, 40, 1)
    struct.pack_into(">I", h, 44, 4)
    struct.pack_into(">I", h, 56, 1)
    struct.pack_into(">I", h, 92, 1)
    return bytes(h)


def _salvage_sqlite(data: bytes, out: _Out, res: SalvageResult) -> bool:
    sizes = [4096, 1024, 2048, 8192, 16384, 32768, 65536]
    if data.startswith(b"SQLite format 3\x00") and len(data) >= 100:
        ps = struct.unpack(">H", data[16:18])[0]
        ps = 65536 if ps == 1 else ps
        if ps in sizes:
            sizes = [ps]
    best: tuple[int, int, list[int]] | None = None
    for ps in sizes:
        npages = len(data) // ps
        if npages < 1:
            continue
        ok = [i + 1 for i in range(npages) if _sqlite_page_ok(data[i * ps:(i + 1) * ps], i + 1, ps)]
        if ok and (best is None or len(ok) > len(best[2])):
            best = (ps, npages, ok)
    if best is None:
        return False
    ps, npages, ok = best
    if len(ok) < 1 or (len(ok) < 2 and npages > 4):
        return False
    res.format = "sqlite"
    page1_ok = 1 in ok
    img = bytearray(npages * ps)
    for pn in ok:
        img[(pn - 1) * ps:pn * ps] = data[(pn - 1) * ps:pn * ps]
    if not page1_ok:
        img[0:100] = _sqlite_header(ps, npages)
        img[100] = 0x0D                                    # empty leaf table page
        struct.pack_into(">HHHB", img, 101, 0, 0, ps % 65536, 0)
    elif not data.startswith(b"SQLite format 3\x00"):
        img[0:100] = _sqlite_header(ps, npages)
    res.method = "sqlite_pages"
    res.recovered_bytes = len(ok) * ps
    res.output = out.write(".salvaged.sqlite", bytes(img))
    res.notes.append(f"Page size {ps}. {len(ok)} of {npages} pages are intact B-tree pages; "
                     "the other pages are zero-filled in the output.")
    res.notes.append("The schema page is lost or unchecked, so normal queries will not show tables. "
                     "Run 'sqlite3 FILE .recover' on the output to read rows from intact leaf pages.")
    res.notes.append("Overflow and free-list pages cannot be recognised and are not counted.")
    return True


# ---------------------------------------------------------------------------
# Plain text
# ---------------------------------------------------------------------------

_TEXT_WIN = 256


def _is_text_window(w: bytes) -> bool:
    if len(w) < 32:
        return False
    good = sum(1 for b in w if 32 <= b < 127 or b in (9, 10, 13))
    hi = sum(1 for b in w if b >= 128)
    # ASCII text, or UTF-8 text with a few non-ASCII letters. Random bytes have ~37% printable.
    return good / len(w) >= 0.95 and hi / len(w) <= 0.25 and 0 not in w


def _salvage_text(data: bytes, out: _Out, res: SalvageResult) -> bool:
    spans: list[list[int]] = []
    for off in range(0, len(data), _TEXT_WIN):
        if _is_text_window(data[off:off + _TEXT_WIN]):
            if spans and spans[-1][1] == off:
                spans[-1][1] = off + min(_TEXT_WIN, len(data) - off)
            else:
                spans.append([off, off + min(_TEXT_WIN, len(data) - off)])
    pieces: list[bytes] = []
    regions: list[Region] = []
    for a, b in spans:
        if a > 0:                                    # start after the first line break
            nl = data.find(b"\n", a, b)
            a = nl + 1 if nl >= 0 else b
        if b < len(data):
            nl = data.rfind(b"\n", a, b)
            b = nl + 1 if nl >= 0 else a
        if b - a >= 64:
            pieces.append(data[a:b])
            regions.append(Region(a, b - a, "plain"))
    total = sum(len(x) for x in pieces)
    if total < 64 or total < len(data) * 0.01:
        return False
    res.format, res.method, res.recovered_bytes = "text", "text_regions", total
    res.regions = regions
    sep = b"\n"
    res.output = out.write(".salvaged.txt", sep.join(p.rstrip(b"\n") + b"\n" for p in pieces))
    res.notes.append(f"Recovered {len(pieces)} text region(s), {total} bytes. Text between the regions "
                     "is lost. The offsets are in the result 'regions' list.")
    res.notes.append("Only ASCII and UTF-8 text is found. UTF-16 text is not detected.")
    return True


# ---------------------------------------------------------------------------
# Generic: intact ranges and optional sparse image
# ---------------------------------------------------------------------------

def _generic_ranges(enc: Path, regions: list[Region], out: _Out, res: SalvageResult,
                    extract: bool) -> bool:
    plain = _total(regions, "plain")
    zero = _total(regions, "zero")
    high = _total(regions, "high")
    res.format = res.format if res.format != "unknown" else "container/other"
    if plain + zero == 0:
        return False
    res.method = "intact_ranges"
    res.recovered_bytes = plain
    report = {"file": enc.name, "total_bytes": res.total_bytes,
              "plain_bytes": plain, "zero_bytes": zero, "high_entropy_bytes": high,
              "regions": [r.to_dict() for r in regions]}
    p = out.write(".ranges.json", json.dumps(report, indent=2).encode())
    res.output = p
    res.notes.append(f"{plain} bytes are low-entropy (plain), {zero} bytes are zero, "
                     f"{high} bytes are high-entropy (encrypted or compressed).")
    res.notes.append("This is a range report only. Other tools can use the offsets "
                     "(for example to mount a disk image read-only or to carve files). "
                     "High-entropy ranges can be normal compressed data; they are not all encrypted.")
    if extract and not out.dry:
        sp = out.path(".salvaged.img")
        assert sp is not None
        with open(enc, "rb") as src, open(sp, "wb") as dst:
            for r in regions:
                if r.state == "high":
                    continue
                src.seek(r.offset)
                dst.seek(r.offset)
                left = r.length
                while left:
                    chunk = src.read(min(1 << 20, left))
                    if not chunk:
                        break
                    dst.write(chunk)
                    left -= len(chunk)
            dst.truncate(res.total_bytes)
        out.written.append(str(sp))
        res.notes.append("A sparse image was written: the high-entropy ranges are holes (zeros). "
                         "Do not trust it as a whole; use it only with tools that accept damaged images.")
    return True


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def salvage_file(enc: Path, out_dir: Path | None, extract_ranges: bool = False) -> SalvageResult:
    """Recover the intact parts of one partly encrypted file.

    `out_dir=None` is a dry run: the file is analysed and the result says what could
    be recovered, but nothing is written. The input file is only ever read.
    `extract_ranges=True` also writes a sparse image of the non-encrypted ranges
    (useful for large disk images; it can use much disk space on some file systems).
    """
    enc = Path(enc)
    size = enc.stat().st_size
    res = SalvageResult(0, size, None, "none")
    if size == 0:
        res.notes.append("The file is empty. Nothing to recover.")
        return res
    if out_dir is not None:
        out_dir = Path(out_dir)
        ensure_separate_output(enc, out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    orig_name, kind_ext = _original_name(enc)
    out = _Out(out_dir, orig_name)

    regions, bs = classify_regions(enc)
    res.regions = regions
    high, plain, zero = (_total(regions, s) for s in ("high", "plain", "zero"))
    res.notes.append(f"Block scan ({bs} bytes per block): {high} bytes high-entropy, "
                     f"{plain} plain, {zero} zero.")
    if regions and regions[0].state == "high" and len(regions) > 1 and regions[0].length <= size // 2:
        res.notes.append(f"The first {regions[0].length} bytes look encrypted or compressed; "
                         "the rest does not. This pattern is typical for header-only encryption.")

    handlers: list[str] = []
    if kind_ext in ZIP_EXT:
        handlers.append("zip")
    elif kind_ext in JPEG_EXT:
        handlers.append("jpeg")
    elif kind_ext == ".png":
        handlers.append("png")
    elif kind_ext in SQLITE_EXT:
        handlers.append("sqlite")
    elif kind_ext in TEXT_EXT:
        handlers.append("text")
    if kind_ext not in CONTAINER_EXT:
        for k in ("zip", "png", "jpeg", "sqlite", "text"):
            if k not in handlers:
                handlers.append(k)

    if size <= MAX_FORMAT_BYTES:
        data: bytes | None = None
        for h in handlers:
            try:
                if h == "zip":
                    with open(enc, "rb") as f:
                        done = _salvage_zip(f, size, out, res)
                else:
                    if h == "text" and size > MAX_TEXT_BYTES:
                        continue
                    if data is None:
                        data = enc.read_bytes()
                    done = {"jpeg": _salvage_jpeg, "png": _salvage_png,
                            "sqlite": _salvage_sqlite, "text": _salvage_text}[h](data, out, res)
            except (OSError, struct.error, ValueError) as exc:
                res.notes.append(f"{h} handler failed: {exc}")
                done = False
            if done:
                res.outputs = list(out.written)
                return res
    else:
        res.notes.append(f"The file is larger than {MAX_FORMAT_BYTES >> 20} MiB: "
                         "only the range report is made.")

    if _generic_ranges(enc, regions, out, res, extract_ranges):
        res.outputs = list(out.written)
        return res
    res.notes.append("Nothing is recoverable from this file: it looks fully encrypted "
                     "(or fully compressed). Check snapshots, backups and No More Ransom.")
    return res


def salvage_path(src: Path, out_dir: Path, extract_ranges: bool = False) -> list[tuple[str, SalvageResult]]:
    """Salvage one file, or every file under a folder. Output goes to `out_dir`."""
    from ..util import iter_files
    out_dir = Path(out_dir)
    src = Path(src)
    results: list[tuple[str, SalvageResult]] = []
    for p in iter_files(src):
        if src.is_dir():
            rel = p.relative_to(src).parent
            target = out_dir / rel
            try:
                if target.resolve() == p.parent.resolve():
                    raise ValueError("The output folder must not be the encrypted folder.")
            except OSError:
                pass
        else:
            target = out_dir
        try:
            results.append((str(p), salvage_file(p, target, extract_ranges)))
        except (OSError, ValueError) as exc:
            r = SalvageResult(0, 0, None, "none", [f"error: {exc}"])
            results.append((str(p), r))
    return results
