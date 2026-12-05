"""Quarantine: move a file out of reach and defang it so it can't run or be re-scanned.

Files are XOR-encoded with a fixed key (the same trick commercial AVs use) so the
stored copy is not a working executable. Metadata lets the user restore it.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

KEY = 0xA5
DEFAULT_VAULT = Path.home() / ".waregone" / "quarantine"


def _xor(data: bytes) -> bytes:
    return bytes(b ^ KEY for b in data)


class Quarantine:
    def __init__(self, vault: Path = DEFAULT_VAULT):
        self.vault = Path(vault)
        self.vault.mkdir(parents=True, exist_ok=True)

    def add(self, path: Path, reasons: list[str] | None = None, sha256: str = "") -> str:
        path = Path(path).resolve()
        qid = uuid.uuid4().hex[:12]
        (self.vault / f"{qid}.bin").write_bytes(_xor(path.read_bytes()))
        meta = {"id": qid, "original_path": str(path), "sha256": sha256,
                "reasons": reasons or [], "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
        (self.vault / f"{qid}.json").write_text(json.dumps(meta, indent=2))
        os.remove(path)
        return qid

    def list(self):
        for m in sorted(self.vault.glob("*.json")):
            yield json.loads(m.read_text())

    def restore(self, qid: str, dest: Path | None = None) -> Path:
        meta = json.loads((self.vault / f"{qid}.json").read_text())
        dest = Path(dest or meta["original_path"])
        if dest.exists():
            raise FileExistsError(dest)
        dest.write_bytes(_xor((self.vault / f"{qid}.bin").read_bytes()))
        (self.vault / f"{qid}.bin").unlink()
        (self.vault / f"{qid}.json").unlink()
        return dest

    def delete(self, qid: str):
        for ext in (".bin", ".json"):
            (self.vault / f"{qid}{ext}").unlink(missing_ok=True)
