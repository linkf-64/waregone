"""Ransomware recovery: use every real recovery path that exists.

Strong modern ransomware (correct AES, RSA, ChaCha, Curve25519) cannot be decrypted
without the key. This package does not claim otherwise. It helps you find the paths
that can work:

* snapshots and backups   (`snapshots`)
* weak or misused crypto  (`breakers`)
* partly encrypted files  (`salvage`)
* deleted originals       (`carve`)
* public decryptors       (`decryptors`)

`plan(enc_dir)` combines them into ordered steps. Nothing here changes the encrypted
files or the source disk. All output goes to a separate folder.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

from .. import ransomware
from ..util import iter_files
from . import breakers, carve, decryptors, salvage, snapshots
from .decryptors import DecryptorInfo, recommend
from .snapshots import Snapshot

__all__ = ["plan", "RecoveryPlan", "breakers", "carve", "decryptors", "salvage", "snapshots"]

MAX_SAMPLE_FILES = 20
MAX_SAMPLE_BYTES = 256 << 20

# Known leading bytes per original extension, for the keystream hint.
_HINT_MAGIC = {k: v[0] for k, v in {
    ".pdf": (b"%PDF-1.",), ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff\xe0",),
    ".jpeg": (b"\xff\xd8\xff\xe0",), ".zip": (b"PK\x03\x04",), ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",), ".pptx": (b"PK\x03\x04",), ".gif": (b"GIF89a",),
    ".sqlite": (b"SQLite format 3\x00",), ".db": (b"SQLite format 3\x00",),
}.items()}


@dataclass
class RecoveryPlan:
    family_candidates: list[dict] = field(default_factory=list)
    snapshots: list[Snapshot] = field(default_factory=list)
    salvageable: list[str] = field(default_factory=list)
    breakable: bool | None = None   # True: evidence of weak crypto. False: none found. None: not testable.
    decryptors: list[DecryptorInfo] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["snapshots"] = [s.to_dict() for s in self.snapshots]
        d["decryptors"] = [x.to_dict() for x in self.decryptors]
        return d


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def hint_breakable(files: list[Path]) -> bool | None:
    """Look for evidence of weak crypto WITHOUT an original file.

    For files whose type is known from the name, the first bytes of the original are
    known (the magic). `magic XOR encrypted` is then a keystream sample. If two files
    of the same type give the same sample, one keystream was reused (weak). If the
    sample is one repeated byte, single-byte XOR was used.

    Returns True (evidence found), False (tested, no evidence) or None (nothing testable).
    False does NOT prove strong crypto; it means no weakness was visible from the magic.
    """
    by_ext: dict[str, set[bytes]] = {}
    count: dict[str, int] = {}
    tested = 0
    for p in files:
        _, ext = salvage._original_name(p)
        magic = _HINT_MAGIC.get(ext)
        if magic is None:
            continue
        try:
            with open(p, "rb") as f:
                head = f.read(len(magic))
        except OSError:
            continue
        if len(head) < len(magic) or head == magic:
            continue                       # too short, or not encrypted at the start
        ks = _xor(magic, head)
        if ks.count(0) * 2 >= len(ks):
            continue                       # mostly equal to the guess: the start is not encrypted
        tested += 1
        if len(ks) >= 4 and len(set(ks)) == 1:
            return True
        by_ext.setdefault(ext, set())
        count[ext] = count.get(ext, 0) + 1
        if ks in by_ext[ext]:
            return True
        by_ext[ext].add(ks)
    return False if tested >= 2 else None


def plan(enc_dir: Path) -> RecoveryPlan:
    """Build an honest recovery plan for a folder of encrypted files."""
    enc_dir = Path(enc_dir)
    rp = RecoveryPlan()
    ident = ransomware.identify(enc_dir)          # raises FileNotFoundError for a bad path
    rp.family_candidates = ident["candidates"]
    note_set = set(ident.get("ransom_notes", []))

    snaps, snote = snapshots.list_snapshots_with_notes(enc_dir)
    rp.snapshots = snaps
    rp.notes.extend(snote)

    sample: list[Path] = []
    for p in iter_files(enc_dir):
        if str(p) in note_set:
            continue
        try:
            if p.stat().st_size > MAX_SAMPLE_BYTES or p.stat().st_size == 0:
                continue
        except OSError:
            continue
        sample.append(p)
        if len(sample) >= MAX_SAMPLE_FILES:
            break
    for p in sample:
        try:
            r = salvage.salvage_file(p, None)
        except (OSError, ValueError) as e:
            rp.notes.append(f"salvage check failed for {p}: {e}")
            continue
        if r.recovered_bytes > 0:
            rp.salvageable.append(str(p))
    rp.breakable = hint_breakable(sample)

    seen: set[str] = set()
    for c in rp.family_candidates[:3]:
        for d in recommend(c["family"]):
            if d.url + d.name not in seen:
                seen.add(d.url + d.name)
                rp.decryptors.append(d)
    if not rp.family_candidates:
        rp.decryptors = recommend("")

    steps = [
        "Isolate the machine from the network now. Do not shut it down if it may hold keys in "
        "memory; do not reboot it.",
        "Do not pay. Payment does not guarantee a working decryptor.",
        "Keep every encrypted file and every ransom note. A decryptor can appear later.",
        "Make a full disk image to a different disk. Do all later work on the image or on copies. "
        "Do not write to the affected disk.",
    ]
    if rp.snapshots:
        steps.append(f"Restore from a snapshot: {len(rp.snapshots)} found. "
                     "Run 'waregone recover snapshots PATH', then 'waregone recover restore'.")
    else:
        steps.append("Check backups outside this machine: offline disks, NAS, cloud version history. "
                     "No local snapshot was found.")
    if rp.family_candidates:
        top = rp.family_candidates[0]
        steps.append(f"Likely family: {top['family']}"
                     + ("" if top.get("verified", True) else " (weak match: the marker is not confirmed)")
                     + f". Confirm with ID Ransomware: {ransomware.ID_RANSOMWARE}")
        steps.append("Look for a free decryptor: " + ransomware.NO_MORE_RANSOM
                     + ". A decryptor exists only for some families and versions.")
    else:
        steps.append(f"The family is unknown. Upload a ransom note and one encrypted file to "
                     f"{ransomware.ID_RANSOMWARE} and search {ransomware.NO_MORE_RANSOM}.")
    if rp.breakable is True:
        steps.append("The files show a reused keystream or a weak XOR pattern. Run 'waregone recover "
                     "break ORIGINAL ENCRYPTED' with one original file (from email, backup or a download).")
    elif rp.breakable is False:
        steps.append("No weak-crypto pattern was visible from the file headers. If you have an original "
                     "copy of one file, 'waregone recover break ORIGINAL ENCRYPTED' still tests for it.")
    else:
        steps.append("If you have an original copy of one encrypted file, run 'waregone recover break "
                     "ORIGINAL ENCRYPTED' to test for weak crypto.")
    if rp.salvageable:
        steps.append(f"Salvage the intact parts: {len(rp.salvageable)} of {len(sample)} sampled files "
                     "have recoverable data. Run 'waregone recover salvage DIR --out OUTDIR'. "
                     "Expect partial files, not full decryption.")
    else:
        steps.append("The sampled files show no intact parts. Salvage is unlikely to help.")
    steps.append("Try to find deleted originals: run 'waregone recover carve IMAGE --out OUTDIR' on the "
                 "disk image. It works only if the old data is not overwritten (and not erased by TRIM).")
    steps.append("Clean the system and rebuild from known-good media before you restore anything.")
    rp.steps = steps
    return rp
