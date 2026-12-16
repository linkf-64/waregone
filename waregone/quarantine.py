"""Quarantine: move a file out of reach and defang it so it can't run or be re-scanned.

Files are XOR-encoded with a fixed key (the same trick commercial AVs use) so the
stored copy is not a working executable. Metadata lets the user restore it.

Same rules as `rust/crates/wg-core/src/quarantine.rs`: files have mode 0600, a failed
`add` leaves nothing in the vault, and `restore` checks the SHA-256 before it removes
the vault copy.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from pathlib import Path

KEY = 0xA5
DEFAULT_VAULT = Path.home() / ".waregone" / "quarantine"


_TABLE = bytes(b ^ KEY for b in range(256))
_CHUNK = 1 << 20
_HEX = set("0123456789abcdef")


class DamagedItem(OSError):
    """The vault copy does not match the SHA-256 of the original file."""


def _create_new(path: Path):
    """Open a new file for writing (mode 0600). Never overwrites a file."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def _xor_copy(src: Path, dst: Path) -> tuple[str, str]:
    """Copy ``src`` to the new file ``dst``, XOR-encoded. Return the SHA-256 of what was
    read and of what was written. Removes ``dst`` after an error."""
    read, written = hashlib.sha256(), hashlib.sha256()
    with open(src, "rb") as inp:
        out = _create_new(dst)
        try:
            with out:
                while block := inp.read(_CHUNK):
                    read.update(block)
                    block = block.translate(_TABLE)
                    written.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            Path(dst).unlink(missing_ok=True)
            raise
    return read.hexdigest(), written.hexdigest()


class Quarantine:
    def __init__(self, vault: Path = DEFAULT_VAULT):
        self.vault = Path(vault)
        if not self.vault.is_dir():
            self.vault.mkdir(parents=True, exist_ok=True)
            os.chmod(self.vault, 0o700)

    def add(self, path: Path, reasons: list[str] | None = None, sha256: str = "") -> str:
        """Move ``path`` into the vault and return the new ID. After an error the vault
        copy is removed again, so the original file is the only copy.

        The metadata gets the SHA-256 of the bytes in the vault, not the ``sha256`` of the
        caller: the file can change between the scan and this call.
        """
        path = Path(path).resolve()
        qid = uuid.uuid4().hex[:12]
        bin_, meta_file = self.vault / f"{qid}.bin", self.vault / f"{qid}.json"
        try:
            sha256, _ = _xor_copy(path, bin_)
            meta = {"id": qid, "original_path": str(path), "sha256": sha256,
                    "reasons": reasons or [], "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
            with _create_new(meta_file) as fh:
                fh.write(json.dumps(meta, indent=2).encode())
            os.remove(path)
        except BaseException:
            bin_.unlink(missing_ok=True)
            meta_file.unlink(missing_ok=True)
            raise
        return qid

    @staticmethod
    def _valid(qid: str | None) -> bool:
        return bool(qid) and len(qid) == 12 and all(c in "0123456789abcdef" for c in qid)

    def exists(self, qid: str | None) -> bool:
        return self._valid(qid) and (self.vault / f"{qid}.json").exists()

    def list(self):
        for m in sorted(self.vault.glob("*.json")):
            yield json.loads(m.read_bytes())

    def restore(self, qid: str, dest: Path | None = None) -> Path:
        """Restore an item. Raises DamagedItem, and keeps the item, if the vault copy
        changed. Items without a SHA-256 (from old versions) are not checked."""
        if not self.exists(qid):
            raise KeyError(f"no quarantined item with ID {qid}")
        meta = json.loads((self.vault / f"{qid}.json").read_bytes())
        dest = Path(dest or meta["original_path"])
        if dest.exists():
            raise FileExistsError(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        _, got = _xor_copy(self.vault / f"{qid}.bin", dest)
        want = str(meta.get("sha256") or "").lower()
        if len(want) == 64 and set(want) <= _HEX and got != want:
            dest.unlink(missing_ok=True)
            raise DamagedItem(f"the quarantined copy of {meta['original_path']} is damaged "
                              "(SHA-256 does not match); it stays in quarantine")
        (self.vault / f"{qid}.bin").unlink()
        (self.vault / f"{qid}.json").unlink()
        return dest

    def delete(self, qid: str):
        if not self._valid(qid):
            raise KeyError(f"invalid quarantine ID {qid}")
        for ext in (".bin", ".json"):
            (self.vault / f"{qid}{ext}").unlink(missing_ok=True)
