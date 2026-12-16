"""Ransomware identification and recovery of encrypted files.

Modern ransomware (AES/RSA, ChaCha/Curve25519) cannot be broken by brute force.
Files are only recoverable when:
  * the family has a weakness or its keys were leaked/seized and a free decryptor exists
    (we identify the family and point you to it), or
  * the malware used weak crypto such as repeating-key XOR, which we can break with a
    known-plaintext attack using one original file you still have (e.g. from email or backup).

Recovered files are always written to a separate output folder. Encrypted originals are never modified.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .util import iter_files

NO_MORE_RANSOM = "https://www.nomoreransom.org/en/decryption-tools.html"
ID_RANSOMWARE = "https://id-ransomware.malwarehunterteam.com/"


@dataclass
class Family:
    name: str
    extensions: tuple[str, ...]
    note_names: tuple[str, ...]
    note_markers: tuple[bytes, ...]
    decryptor: str  # where to get a free decryptor, or why there isn't one
    # False = some detail (extension or note name) is from memory and not confirmed.
    # Treat a match for such a family as a weak hint only.
    verified: bool = True
    platforms: tuple[str, ...] = ("windows",)  # where the family is known to run


FAMILIES = [
    Family("STOP/Djvu", (), ("_readme.txt",), (b"support@", b"_readme"),
           "Emsisoft STOP/Djvu decryptor (works for offline-key victims only). See No More Ransom."),
    Family("GandCrab", (".gdcb", ".crab", ".krab"), ("GDCB-DECRYPT.txt", "KRAB-DECRYPT.txt"), (b"GANDCRAB",),
           "Bitdefender GandCrab decryptor (most versions). See No More Ransom."),
    # ".mp3" is a real TeslaCrypt extension, but it is in AMBIGUOUS_EXT: it only counts
    # on a double extension such as "photo.jpg.mp3", never on a normal music file.
    Family("TeslaCrypt", (".vvv", ".ccc", ".micro", ".xxx", ".ttt", ".mp3"), ("help_recover_instructions",),
           (b"TeslaCrypt",), "Master key was released; ESET TeslaCrypt decryptor."),
    Family("Shade/Troldesh", (".xtbl", ".ytbl", ".breaking_bad", ".heisenberg", ".better_call_saul", ".no_more_ransom"),
           ("README1.txt",), (), "Keys were released; Kaspersky RakhniDecryptor / ShadeDecryptor."),
    Family("Jigsaw", (".fun", ".kkk", ".btc", ".gws", ".porno"), (), (b"Jigsaw",),
           "Free Jigsaw decryptors exist (Emsisoft / Check Point). See No More Ransom."),
    Family("WannaCry", (".wncry", ".wnry", ".wcry"), ("@Please_Read_Me@.txt",), (b"Wana Decrypt0r", b"WanaCrypt0r"),
           "No general decryptor. WanaKiwi may recover keys only if the PC has NOT been rebooted."),
    Family("Locky", (".locky", ".zepto", ".odin", ".thor", ".aesir", ".osiris"), ("_HELP_instructions.html",),
           (b"Locky",), "No public decryptor. Restore from backups."),
    Family("Ryuk", (".ryk",), ("RyukReadMe.txt", "RyukReadMe.html"), (b"Ryuk",),
           "No public decryptor. Restore from backups."),
    Family("LockBit", (".lockbit",), ("Restore-My-Files.txt",), (b"LockBit",),
           "Some LockBit 3.0 keys were seized in 2024; check No More Ransom for the current tool.",
           platforms=("windows", "linux", "esxi")),
    # --- Added in v0.2. These are commonly reported extensions and note names.
    # Variants and affiliates change names: always confirm with ID Ransomware and
    # No More Ransom before you act on a match. Generic note names (readme.txt,
    # info.txt) are left out on purpose: they would match normal files.
    Family("Akira", (".akira",), ("akira_readme.txt",), (b"akira",),
           "A free decryptor for some Akira versions was published by Avast. "
           "Check No More Ransom for the current state.",
           platforms=("windows", "linux", "esxi")),
    Family("Royal", (".royal",), (), (),
           "No public decryptor known. Restore from backups.",
           platforms=("windows", "linux", "esxi")),
    Family("BlackSuit", (".blacksuit",), ("README.BlackSuit.txt",), (b"blacksuit",),
           "No public decryptor known. Restore from backups.",
           platforms=("windows", "linux", "esxi")),
    Family("Black Basta", (".basta",), (), (b"black basta",),
           "A research tool for some versions was reported. Check No More Ransom.",
           verified=False, platforms=("windows", "linux", "esxi")),
    Family("Play", (".play",), (), (),
           "No public decryptor known. Restore from backups.",
           verified=False, platforms=("windows", "linux", "esxi")),
    Family("Hive", (".hive",), ("HOW_TO_DECRYPT.txt",), (),
           "Law enforcement took down Hive in 2023 and gave keys to victims. "
           "Check No More Ransom.", platforms=("windows", "linux", "esxi")),
    Family("Cl0p", (".clop", ".cl0p"), ("ClopReadMe.txt",), (),
           "No public decryptor known. Restore from backups.",
           platforms=("windows", "linux")),
    Family("Cuba", (".cuba",), ("!!FAQ for Decryption!!.txt",), (),
           "No public decryptor known. Restore from backups."),
    Family("Phobos", (".phobos",), (), (b"phobos",),
           "Free decryptors exist for some Phobos variants. Check No More Ransom.",
           verified=False),
    Family("Dharma/CrySiS", (".dharma", ".wallet", ".arrow"), (), (),
           "Some old Dharma keys were published. Check No More Ransom.",
           verified=False),
    Family("Cerber", (".cerber", ".cerber2", ".cerber3"), (), (b"cerber",),
           "No public decryptor known for later versions. Check No More Ransom.",
           verified=False),
    Family("BianLian", (".bianlian",), ("Look at this instruction.txt",), (b"bianlian",),
           "Avast published a decryptor for BianLian in 2023. It may not work for newer versions."),
    Family("Rhysida", (".rhysida",), ("CriticalBreachDetected.pdf",), (b"rhysida",),
           "No public decryptor known. Restore from backups.", verified=False),
    Family("Babuk", (".babyk", ".babuk"), (), (b"babuk", b"babyk"),
           "Some Babuk victims could use a published decryptor. Check No More Ransom.",
           verified=False, platforms=("windows", "linux", "esxi")),
    Family("ESXiArgs", (".args",), ("How to Restore Your Files.html",), (),
           "ESXi only. CISA published a recovery script that rebuilds VMs from the "
           "unencrypted flat disk files. Read the script before you use it. "
           "See https://github.com/cisagov/ESXiArgs-Recover",
           platforms=("esxi",)),
]

# Extensions that normal files also use. They count only on a double extension.
AMBIGUOUS_EXT = {".mp3"}
# STOP/Djvu appends a random 4-letter extension (e.g. "photo.jpg.qwer").
DJVU_EXT = re.compile(r"\.[a-z0-9]{2,5}\.[a-z]{4}$")


def identify(root: Path) -> dict:
    """Look at extensions and ransom notes under root and rank likely families."""
    ext_counts: dict[str, int] = {}
    notes: list[Path] = []
    scores: dict[str, int] = {}
    errors: list[str] = []
    djvu_like = 0
    for p in iter_files(Path(root)):
        ext = p.suffix.lower()
        ext_counts[ext] = ext_counts.get(ext, 0) + 1
        lname = p.name.lower()
        double_ext = len(p.suffixes) >= 2
        if DJVU_EXT.search(lname):
            djvu_like += 1
        for fam in FAMILIES:
            if ext and ext in fam.extensions and (ext not in AMBIGUOUS_EXT or double_ext):
                scores[fam.name] = scores.get(fam.name, 0) + 1
            if any(lname == n.lower() or lname.startswith(n.lower()) for n in fam.note_names):
                notes.append(p)
                scores[fam.name] = scores.get(fam.name, 0) + 25
        if lname.endswith((".txt", ".html", ".hta")):
            try:
                if p.stat().st_size >= 200_000:
                    continue
                text = p.read_bytes().lower()
            except OSError as e:
                errors.append(f"{p}: {e}")
                continue
            for fam in FAMILIES:
                if any(m.lower() in text for m in fam.note_markers):
                    scores[fam.name] = scores.get(fam.name, 0) + 10
    # STOP/Djvu: a "_readme.txt" note plus many files with an added 4-letter extension.
    if "STOP/Djvu" in scores and djvu_like:
        scores["STOP/Djvu"] += djvu_like
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    by_name = {f.name: f for f in FAMILIES}
    return {
        "candidates": [{"family": n, "score": s, "decryptor": by_name[n].decryptor,
                        "verified": by_name[n].verified} for n, s in ranked],
        "ransom_notes": sorted({str(n) for n in notes}),
        "top_extensions": sorted(ext_counts.items(), key=lambda kv: -kv[1])[:5],
        "errors": errors,
        "next_steps": [
            f"Upload a ransom note and one encrypted file to ID Ransomware: {ID_RANSOMWARE}",
            f"Search for a free decryptor: {NO_MORE_RANSOM}",
            "Do not pay, do not delete encrypted files (a decryptor may appear later), and isolate the machine.",
        ],
    }


# ---------------------------------------------------------------------------
# Known-plaintext recovery for weak (repeating-key XOR) ransomware
# ---------------------------------------------------------------------------

MAGIC = {
    ".pdf": b"%PDF-", ".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff",
    ".zip": b"PK\x03\x04", ".docx": b"PK\x03\x04", ".xlsx": b"PK\x03\x04", ".pptx": b"PK\x03\x04",
    ".gif": b"GIF8", ".doc": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ".xls": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
}


def recover_xor_key(original: bytes, encrypted: bytes, max_key: int = 4096) -> bytes | None:
    """Return the repeating XOR key if `encrypted` is `original` XOR a periodic key."""
    n = min(len(original), len(encrypted))
    if n == 0:
        return None
    stream = bytes(a ^ b for a, b in zip(original[:n], encrypted[:n]))
    for period in range(1, min(max_key, n) + 1):
        key = stream[:period]
        if all(stream[i] == key[i % period] for i in range(n)):
            # require the key to repeat at least twice so we're not just echoing the stream
            return key if n >= 2 * period else None
    return None


def xor_decrypt(data: bytes, key: bytes) -> bytes:
    k = len(key)
    return bytes(b ^ key[i % k] for i, b in enumerate(data))


def original_name(enc: Path, appended_ext: str | None) -> str:
    if appended_ext and enc.name.lower().endswith(appended_ext.lower()):
        return enc.name[: -len(appended_ext)]
    return enc.name


def decrypt_folder(key: bytes, enc_dir: Path, out_dir: Path, appended_ext: str | None = None, *,
                  cancelled: Callable[[], bool] = lambda: False) -> list[dict]:
    """Decrypt every file under enc_dir with the key; verify by file magic where possible."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    results = []
    enc_dir = Path(enc_dir)
    for p in iter_files(enc_dir):
        if cancelled():
            break
        if appended_ext and not p.name.lower().endswith(appended_ext.lower()):
            continue
        name = original_name(p, appended_ext)
        rel = p.relative_to(enc_dir).parent if enc_dir.is_dir() else Path()
        dest = out_dir / rel / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        plain = xor_decrypt(p.read_bytes(), key)
        magic = MAGIC.get(Path(name).suffix.lower())
        status = "unverified" if magic is None else ("ok" if plain.startswith(magic) else "mismatch")
        if status != "mismatch":
            dest.write_bytes(plain)
        results.append({"file": str(p), "output": str(dest) if status != "mismatch" else None, "status": status})
    return results
