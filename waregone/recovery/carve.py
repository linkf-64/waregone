"""Carve deleted files out of a disk image or device. Read-only.

Ransomware often writes an encrypted copy of a file and deletes the original. The old
data can stay in unallocated space until the disk reuses it. This module scans a raw
image (or a device that you can read) for file headers and cuts out whole files.

Limits (be honest about these):
  * Only files stored in ONE piece are found. Fragmented files are cut short or missed.
  * Only JPEG, PNG, GIF, PDF and ZIP/OOXML. No file names or folders come back.
  * SSDs with TRIM can erase deleted data quickly. Then nothing is left.
  * Files are checked for structure, not for content. Open each file to see if it is whole.

Safety: the image is opened read-only. The output folder must not be on the disk that
you read. Make an image of the disk first and carve from the image.
"""
from __future__ import annotations

import io
import os
import struct
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from .salvage import PNG_SIG, _jpeg_walk, _png_walk

CHUNK = 8 << 20
DEFAULT_ALIGN = 512

#: Default maximum size per type, in bytes.
MAX_SIZE = {"jpg": 40 << 20, "png": 40 << 20, "gif": 40 << 20, "pdf": 200 << 20, "zip": 200 << 20}

SIGNATURES: dict[str, bytes] = {
    "jpg": b"\xff\xd8\xff",
    "png": PNG_SIG,
    "gif": b"GIF8",
    "pdf": b"%PDF-",
    "zip": b"PK\x03\x04",
}


@dataclass
class CarvedFile:
    offset: int
    size: int
    type: str
    path: str | None


@dataclass
class CarveResult:
    files: list[CarvedFile] = field(default_factory=list)
    scanned_bytes: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# --- format end finders: each gets bytes starting at the header, returns (length, ext) or None

def _end_jpeg(buf: bytes) -> tuple[int, str] | None:
    end, complete, _ = _jpeg_walk(buf, 0)
    return (end, "jpg") if complete and end >= 1024 else None


def _end_png(buf: bytes) -> tuple[int, str] | None:
    chunks, complete = _png_walk(buf, 0)
    return (chunks[-1][1], "png") if chunks and complete else None


def _skip_sub_blocks(buf: bytes, pos: int) -> int:
    while True:
        if pos >= len(buf):
            return -1
        n = buf[pos]
        pos += 1 + n
        if n == 0:
            return pos


def _end_gif(buf: bytes) -> tuple[int, str] | None:
    if buf[:6] not in (b"GIF87a", b"GIF89a") or len(buf) < 13:
        return None
    flags = buf[10]
    pos = 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
    frames = 0
    while pos < len(buf):
        b = buf[pos]
        if b == 0x3B:
            return (pos + 1, "gif") if frames else None
        if b == 0x21:
            pos = _skip_sub_blocks(buf, pos + 2)
        elif b == 0x2C:
            if pos + 10 > len(buf):
                return None
            f = buf[pos + 9]
            pos += 10 + (3 * (2 << (f & 7)) if f & 0x80 else 0) + 1
            pos = _skip_sub_blocks(buf, pos)
            frames += 1
        else:
            return None
        if pos < 0:
            return None
    return None


def _end_pdf(buf: bytes) -> tuple[int, str] | None:
    nxt = buf.find(b"%PDF-", 5)
    window = buf if nxt < 0 else buf[:nxt]
    i = window.rfind(b"%%EOF")
    if i < 0:
        return None
    end = i + 5
    while end < len(window) and window[end:end + 1] in (b"\r", b"\n"):
        end += 1
    return end, "pdf"


def _end_zip(buf: bytes) -> tuple[int, str] | None:
    pos = 0
    while True:
        pos = buf.find(b"PK\x05\x06", pos)
        if pos < 0 or pos + 22 > len(buf):
            return None
        _, _, _, _, total, cd_size, cd_off, clen = struct.unpack("<4sHHHHIIH", buf[pos:pos + 22])
        # The central directory must end exactly at the EOCD, with the file starting at 0.
        if cd_off + cd_size == pos and buf[cd_off:cd_off + 4] == b"PK\x01\x02" and total:
            end = pos + 22 + clen
            if end <= len(buf):
                return end, _zip_ext(buf[:end])
        pos += 4


def _zip_ext(blob: bytes) -> str:
    import zipfile
    try:
        names = zipfile.ZipFile(io.BytesIO(blob)).namelist()
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return "zip"
    if "word/document.xml" in names:
        return "docx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "ppt/presentation.xml" in names:
        return "pptx"
    return "zip"


_ENDERS: dict[str, Callable[[bytes], tuple[int, str] | None]] = {
    "jpg": _end_jpeg, "png": _end_png, "gif": _end_gif, "pdf": _end_pdf, "zip": _end_zip,
}


def _image_size(f) -> int:
    f.seek(0, os.SEEK_END)
    return f.tell()


def _check_output_location(image: Path, out_dir: Path) -> None:
    """Refuse an output folder on the disk that is being read."""
    st = image.stat()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dev = out_dir.stat().st_dev
    import stat as _st
    if _st.S_ISBLK(st.st_mode):
        if st.st_rdev == out_dev:
            raise ValueError("The output folder is on the disk you are reading. "
                             "Use a different disk.")
    if out_dir.resolve() == image.resolve().parent:
        raise ValueError("The output folder must not be the folder of the image.")


def carve_image(image: Path, out_dir: Path, types: list[str] | None = None,
                max_files: int = 10000, align: int = DEFAULT_ALIGN,
                max_sizes: dict[str, int] | None = None,
                progress: Callable[[int, int], None] | None = None) -> CarveResult:
    """Carve whole files out of `image` into `out_dir`.

    types      subset of "jpg", "png", "gif", "pdf", "zip" (default all)
    align      only look at headers at multiples of this many bytes (disk sectors);
               use 1 to find unaligned data (slow, more false hits)
    progress   callback(bytes_scanned, total)
    """
    image, out_dir = Path(image), Path(out_dir)
    want = [t for t in (types or list(SIGNATURES)) if t in SIGNATURES]
    if not want:
        raise ValueError(f"types must be a subset of {sorted(SIGNATURES)}")
    sizes = {**MAX_SIZE, **(max_sizes or {})}
    align = max(1, int(align))
    _check_output_location(image, out_dir)
    result = CarveResult()
    counter = 0
    with open(image, "rb") as f:                       # read-only
        total = _image_size(f)
        result.scanned_bytes = total
        skip_until = 0
        pos = 0
        overlap = max(len(s) for s in SIGNATURES.values())
        while pos < total and len(result.files) < max_files:
            f.seek(pos)
            chunk = f.read(CHUNK + overlap)
            if not chunk:
                break
            hits: list[tuple[int, str]] = []
            for t in want:
                sig = SIGNATURES[t]
                i = chunk.find(sig)
                while 0 <= i < CHUNK:
                    if (pos + i) % align == 0:
                        hits.append((pos + i, t))
                    i = chunk.find(sig, i + 1)
            for off, t in sorted(hits):
                if off < skip_until or len(result.files) >= max_files:
                    continue
                f.seek(off)
                buf = f.read(sizes[t])
                found = _ENDERS[t](buf)
                if found is None:
                    continue
                length, ext = found
                counter += 1
                dest = out_dir / f"carved_{counter:06d}_{off:012x}.{ext}"
                dest.write_bytes(buf[:length])
                result.files.append(CarvedFile(off, length, ext, str(dest)))
                skip_until = off + length
            pos += CHUNK
            if progress:
                progress(min(pos, total), total)
    if not result.files:
        result.notes.append("No whole files found. The data may be overwritten, fragmented, "
                            "or erased by TRIM on an SSD.")
    result.notes.append("Carved files have no names or folders. Open each file to check it.")
    return result
