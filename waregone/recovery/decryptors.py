"""Catalog of public decryptors. Waregone never downloads or runs them.

Only tools the authors are confident exist are listed. Free decryptors work only for
specific families, versions or key sets. A match here is NOT a promise that your files
can be decrypted. Always check the tool page for the supported versions, and test on a
copy of your files. Entries with ``verified=False`` come from memory; check them.

The authority for current tools is No More Ransom (`waregone.ransomware.NO_MORE_RANSOM`).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from ..ransomware import ID_RANSOMWARE, NO_MORE_RANSOM

_AVAST = "https://www.avast.com/ransomware-decryption-tools"
_KASPERSKY = "https://noransom.kaspersky.com/"


@dataclass
class DecryptorInfo:
    name: str
    vendor: str
    url: str
    notes: str = ""
    verified: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


_GENERIC = [
    DecryptorInfo("No More Ransom decryption tools", "No More Ransom project", NO_MORE_RANSOM,
                  "Index of free decryptors from security vendors and police. Check here first."),
    DecryptorInfo("ID Ransomware", "MalwareHunterTeam", ID_RANSOMWARE,
                  "Upload a ransom note and one encrypted file to identify the family. "
                  "Online service: do not upload private files."),
]

_BY_FAMILY: dict[str, list[DecryptorInfo]] = {
    "stop/djvu": [DecryptorInfo(
        "Emsisoft Decryptor for STOP Djvu", "Emsisoft", NO_MORE_RANSOM,
        "Works only for files encrypted with an OFFLINE key. Files with an online key "
        "cannot be decrypted. The tool tells you which case you have.")],
    "gandcrab": [DecryptorInfo(
        "Bitdefender GandCrab Decryptor", "Bitdefender", NO_MORE_RANSOM,
        "Covers most GandCrab versions. See the tool page for the exact versions.")],
    "teslacrypt": [DecryptorInfo(
        "TeslaCrypt decryptor", "ESET", NO_MORE_RANSOM,
        "The master key was released by the authors. Applies to TeslaCrypt only.")],
    "shade/troldesh": [DecryptorInfo(
        "Kaspersky ShadeDecryptor / RakhniDecryptor", "Kaspersky", _KASPERSKY,
        "Keys were released. Check which tool matches your extension.")],
    "jigsaw": [DecryptorInfo(
        "Jigsaw decryptor", "Emsisoft / Check Point (see No More Ransom)", NO_MORE_RANSOM,
        "Free decryptors exist for Jigsaw. Check the tool page for your variant.")],
    "wannacry": [DecryptorInfo(
        "WanaKiwi", "Benjamin Delpy and others", "https://github.com/gentilkiwi/wanakiwi",
        "Recovers the key from memory only if the PC was NOT rebooted and the memory "
        "was not overwritten. Works on Windows XP to 7 as reported. Do not shut the PC down.")],
    "akira": [DecryptorInfo(
        "Akira decryptor", "Avast", _AVAST,
        "Covers some Akira versions only. Newer versions changed. Read the tool notes.")],
    "bianlian": [DecryptorInfo(
        "BianLian decryptor", "Avast", _AVAST,
        "Published in 2023. It may not work for newer BianLian versions.")],
    "babuk": [DecryptorInfo(
        "Babuk decryptor", "Avast", _AVAST,
        "Works for some Babuk victims only. Check the tool page.")],
    "esxiargs": [DecryptorInfo(
        "ESXiArgs-Recover script", "CISA", "https://github.com/cisagov/ESXiArgs-Recover",
        "A script, not a decryptor. It rebuilds VM configuration from the unencrypted "
        "flat disk files. Read it before you run it, and work on a copy.")],
    "lockbit": [DecryptorInfo(
        "LockBit 3.0 decryptor", "Law enforcement (see No More Ransom)", NO_MORE_RANSOM,
        "Keys were seized in 2024. It may not match your key. Check the tool page.",
        verified=False)],
    "black basta": [DecryptorInfo(
        "Black Basta Buster", "SRLabs", "https://github.com/srlabs/black-basta-buster",
        "Research tool for some versions only. Check the project page.", verified=False)],
}


def recommend(family: str) -> list[DecryptorInfo]:
    """Return decryptors for a family name (as in `ransomware.FAMILIES`).

    The generic entries (No More Ransom, ID Ransomware) are always at the end, so the
    result is never empty. A family without a known free decryptor gets only those.
    """
    key = (family or "").strip().casefold()
    found: list[DecryptorInfo] = []
    if key:
        for name, infos in _BY_FAMILY.items():
            if key == name or key in name or name in key:
                found.extend(infos)
    return found + [g for g in _GENERIC if g not in found]
