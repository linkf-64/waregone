from __future__ import annotations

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


def iter_files(root: Path, exclude: tuple[Path, ...] = ()):
    """Yield regular files under root (or root itself). Symlinks are not followed.

    Raises FileNotFoundError when root does not exist, so a typo in a path is
    never reported as a clean result. Paths under any `exclude` folder are skipped.
    """
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"No such file or folder: {root}")
    if root.is_file():
        yield root
        return
    excl = tuple(Path(e).resolve() for e in exclude)
    for p in root.rglob("*"):
        if not p.is_file() or p.is_symlink():
            continue
        if excl:
            rp = p.resolve()
            if any(rp == e or e in rp.parents for e in excl):
                continue
        yield p
