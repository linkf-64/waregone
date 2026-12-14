"""Synthetic sample builders shared by the recovery tests (no real malware)."""
from __future__ import annotations

import io
import random
import sqlite3
import struct
import zipfile
import zlib


def make_png(width: int = 64, height: int = 64) -> bytes:
    def chunk(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + random.randbytes(width * 3) for _ in range(height))
    idat = zlib.compress(raw, 0)           # stored blocks keep the size large and splittable
    parts = [chunk(b"IDAT", idat[i:i + 2000]) for i in range(0, len(idat), 2000)]
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + b"".join(parts) + chunk(b"IEND", b""))


def make_jpeg(scan_len: int = 20000) -> bytes:
    def seg(m: int, body: bytes) -> bytes:
        return b"\xff" + bytes([m]) + struct.pack(">H", len(body) + 2) + body

    scan = random.randbytes(scan_len).replace(b"\xff", b"\xfe")
    # insert valid byte stuffing (FF 00) so the scan data has real 0xFF bytes
    scan = b"".join(scan[i:i + 50] + b"\xff\x00" for i in range(0, len(scan), 50))
    return (b"\xff\xd8" + seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
            + seg(0xDB, b"\x00" + bytes(range(64))) + seg(0xC0, b"\x08\x00\x40\x00\x40\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01")
            + seg(0xDA, b"\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00") + scan + b"\xff\xd9")


def make_zip(files: dict[str, bytes], deflate: bool = True) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


def make_sqlite(path, rows: int = 3000) -> None:
    con = sqlite3.connect(path)
    con.execute("PRAGMA page_size=4096")
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, val TEXT)")
    con.executemany("INSERT INTO t (name, val) VALUES (?, ?)",
                    [(f"name-{i}", "value " * 8 + str(i)) for i in range(rows)])
    con.commit()
    con.close()


PLAIN_TEXT = ("The quick brown fox jumps over the lazy dog. Invoice 2024-%d, total 100 EUR.\n" * 1).encode()
