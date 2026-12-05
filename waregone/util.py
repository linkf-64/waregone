import hashlib
import math
from collections import Counter
from pathlib import Path

CHUNK = 1 << 20


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0.0 (uniform) to 8.0 (random/encrypted/compressed)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def read_head(path: Path, size: int = 4 * CHUNK) -> bytes:
    with open(path, "rb") as f:
        return f.read(size)


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            yield p
