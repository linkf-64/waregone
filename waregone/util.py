from __future__ import annotations

import hashlib
import math
import os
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


def hash_and_head(path: Path, head_size: int = 4 * CHUNK) -> tuple[str, bytes, int]:
    """Read a file once. Return (sha256 hex, first head_size bytes, total size)."""
    h = hashlib.sha256()
    head = bytearray()
    total = 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            if len(head) < head_size:
                head += block[: head_size - len(head)]
            h.update(block)
            total += len(block)
    return h.hexdigest(), bytes(head), total


def iter_files(root: Path, exclude: tuple[Path, ...] = ()):
    """Yield regular files under root (or root itself). Symlinks are not followed.

    Raises FileNotFoundError when root does not exist, so a typo in a path is
    never reported as a clean result. Paths under any `exclude` path are skipped,
    and excluded folders are not entered.
    """
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"No such file or folder: {root}")
    if root.is_file():
        yield root
        return
    excl = {os.path.realpath(e) for e in exclude}

    def excluded(p: str) -> bool:
        rp = os.path.realpath(p)
        return any(rp == e or rp.startswith(e + os.sep) for e in excl)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if excl:
            dirnames[:] = [d for d in dirnames if not excluded(os.path.join(dirpath, d))]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            if excl and excluded(p):
                continue
            yield Path(p)
