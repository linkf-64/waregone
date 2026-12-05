"""Safe static unpacking/deobfuscation for analysts. Never executes the sample."""
from __future__ import annotations

import base64
import re
import shutil
import subprocess
from pathlib import Path

URL_RX = re.compile(rb"https?://[\x21-\x7e]{4,200}")
B64_RX = re.compile(rb"(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
ASCII_RX = re.compile(rb"[\x20-\x7e]{6,}")
INDICATORS = (b"http", b"MZ", b"This program", b"powershell", b"cmd.exe", b".exe", b"HKEY_")


def strings(data: bytes, limit: int = 500) -> list[str]:
    return [m.group().decode() for m in ASCII_RX.finditer(data)][:limit]


def iocs(data: bytes) -> dict:
    return {
        "urls": sorted({u.decode(errors="replace") for u in URL_RX.findall(data)}),
        "ips": sorted({m.decode() for m in re.findall(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b", data)}),
        "registry": sorted({m.decode(errors="replace") for m in re.findall(rb"HKEY_[A-Z_]+\\[\x20-\x7e]{3,120}", data)}),
    }


def decode_base64_blobs(data: bytes) -> list[dict]:
    out = []
    for m in B64_RX.finditer(data):
        try:
            dec = base64.b64decode(m.group(), validate=True)
        except Exception:
            continue
        # PowerShell -enc uses UTF-16LE
        if len(dec) > 4 and dec[1::2].count(0) > len(dec) // 3:
            dec = dec.decode("utf-16le", errors="replace").encode()
        if sum(32 <= b < 127 for b in dec) / max(1, len(dec)) > 0.8 or dec[:2] == b"MZ":
            out.append({"offset": m.start(), "decoded": dec[:2000].decode(errors="replace")})
    return out


def brute_single_byte_xor(data: bytes, window: int = 1 << 16) -> list[dict]:
    """Try every 1-byte XOR key and report those revealing known indicators."""
    sample = data[:window]
    hits = []
    for k in range(1, 256):
        dec = bytes(b ^ k for b in sample)
        found = [i.decode() for i in INDICATORS if i in dec]
        if len(found) >= 2:
            hits.append({"key": f"0x{k:02x}", "indicators": found})
    return hits


def upx_unpack(path: Path, out: Path) -> tuple[bool, str]:
    exe = shutil.which("upx")
    if not exe:
        return False, "upx not installed (https://upx.github.io/)"
    shutil.copyfile(path, out)
    r = subprocess.run([exe, "-d", "-q", str(out)], capture_output=True, text=True, timeout=120)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def analyze(path: Path, out_dir: Path | None = None) -> dict:
    data = Path(path).read_bytes()
    report = {"file": str(path), "size": len(data), "iocs": iocs(data),
              "base64": decode_base64_blobs(data), "xor_candidates": brute_single_byte_xor(data)}
    if (data[:2] == b"MZ" or data[:4] == b"\x7fELF") and b"UPX!" in data[:4096] and out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        ok, msg = upx_unpack(path, out_dir / (Path(path).name + ".unpacked"))
        report["upx"] = {"unpacked": ok, "message": msg}
    return report
