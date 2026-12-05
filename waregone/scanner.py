"""Static detection: hash reputation, YARA rules and heuristics."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .util import iter_files, read_head, sha256_file, shannon_entropy

try:  # optional dependency
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    yara = None

try:  # optional dependency
    import pefile  # type: ignore
except ImportError:  # pragma: no cover
    pefile = None

SIG_DIR = Path(__file__).resolve().parent / "signatures"
DEFAULT_HASHES = SIG_DIR / "hashes.txt"
DEFAULT_RULES = SIG_DIR / "rules"

# Full 68-byte EICAR test string, built in two parts so this source file does not match.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Imports commonly abused for injection, keylogging or anti-analysis.
SUSPICIOUS_IMPORTS = {
    b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread",
    b"NtUnmapViewOfSection", b"SetWindowsHookExA", b"SetWindowsHookExW",
    b"GetAsyncKeyState", b"IsDebuggerPresent", b"CryptEncrypt",
    b"QueueUserAPC", b"URLDownloadToFileA", b"URLDownloadToFileW",
}

SCRIPT_PATTERNS = [
    (re.compile(rb"powershell[^\n]{0,80}-e(nc(odedcommand)?)?\s", re.I), 30, "PowerShell encoded command"),
    (re.compile(rb"FromBase64String", re.I), 10, "Base64 decoding in script"),
    (re.compile(rb"Invoke-Expression|\bIEX\b", re.I), 20, "Dynamic code execution (IEX)"),
    (re.compile(rb"vssadmin(\.exe)?\s+delete\s+shadows", re.I), 50, "Deletes shadow copies (ransomware behaviour)"),
    (re.compile(rb"wbadmin\s+delete\s+catalog", re.I), 40, "Deletes backup catalog"),
    (re.compile(rb"bcdedit[^\n]{0,40}recoveryenabled\s+no", re.I), 40, "Disables Windows recovery"),
    (re.compile(rb"AutoOpen|Document_Open|Workbook_Open", re.I), 15, "Office macro auto-run"),
]

DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|js|vbs|bat|cmd|ps1|hta)$", re.I)


@dataclass
class Finding:
    path: str
    sha256: str
    score: int = 0
    verdict: str = "clean"
    reasons: list[str] = field(default_factory=list)

    def add(self, points: int, reason: str):
        self.score += points
        self.reasons.append(reason)

    def to_dict(self):
        return asdict(self)


class Scanner:
    def __init__(self, hash_db: Path | None = DEFAULT_HASHES, rules_dir: Path | None = DEFAULT_RULES,
                 threshold: int = 50):
        self.threshold = threshold
        self.bad_hashes: dict[str, str] = {}
        if hash_db and Path(hash_db).exists():
            for line in Path(hash_db).read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                h, _, name = line.partition(" ")
                self.bad_hashes[h.lower()] = name.strip() or "known-malicious"
        self.rules = None
        if yara and rules_dir and Path(rules_dir).is_dir():
            files = {p.stem: str(p) for p in Path(rules_dir).glob("*.yar")}
            if files:
                self.rules = yara.compile(filepaths=files)

    def scan_file(self, path: Path) -> Finding:
        f = Finding(path=str(path), sha256=sha256_file(path))

        if f.sha256 in self.bad_hashes:
            f.add(100, f"Known-bad hash: {self.bad_hashes[f.sha256]}")

        head = read_head(path)

        if self.rules is not None:
            try:
                matches = self.rules.match(data=head, timeout=60)
            except Exception as e:  # yara.Error, yara.TimeoutError
                f.reasons.append(f"YARA scan failed: {e}")
                matches = []
            for m in matches:
                sev = int(m.meta.get("score", 60))
                f.add(sev, f"YARA: {m.rule}")
        else:
            self._builtin_signatures(head, f)

        if DOUBLE_EXT.search(path.name):
            f.add(40, "Deceptive double extension")

        for rx, pts, why in SCRIPT_PATTERNS:
            if rx.search(head):
                f.add(pts, why)

        if head[:2] == b"MZ":
            self._pe_heuristics(path, head, f)

        if f.score >= self.threshold:
            f.verdict = "malicious"
        elif f.score >= self.threshold // 2:
            f.verdict = "suspicious"
        return f

    def _builtin_signatures(self, head: bytes, f: Finding):
        # Fallback when yara-python is not installed: EICAR test signature.
        if head.startswith(EICAR) and len(head) <= 128:
            f.add(100, "Signature: EICAR test file")

    def _pe_heuristics(self, path: Path, head: bytes, f: Finding):
        if b"UPX0" in head and b"UPX1" in head:
            f.add(15, "Packed with UPX")
        if pefile is not None:
            try:
                pe = pefile.PE(str(path), fast_load=False)
            except Exception:
                f.add(10, "Malformed PE header")
                return
            for s in pe.sections:
                ent = s.get_entropy()
                if ent > 7.2 and s.SizeOfRawData > 1024:
                    name = s.Name.rstrip(b"\0").decode(errors="replace")
                    f.add(15, f"High-entropy section {name} ({ent:.2f})")
            hits = set()
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in entry.imports:
                    if imp.name in SUSPICIOUS_IMPORTS:
                        hits.add(imp.name.decode())
            if hits:
                f.add(min(40, 10 * len(hits)), "Suspicious imports: " + ", ".join(sorted(hits)))
        else:
            if shannon_entropy(head) > 7.2:
                f.add(15, "High overall entropy (packed or encrypted)")
            hits = sorted(i.decode() for i in SUSPICIOUS_IMPORTS if i in head)
            if hits:
                f.add(min(40, 10 * len(hits)), "Suspicious API names: " + ", ".join(hits))

    def scan(self, root: Path, exclude: tuple[Path, ...] = ()):
        """Scan a file or folder. Waregone's own signature folder is always skipped.

        Raises FileNotFoundError if root does not exist.
        """
        for p in iter_files(Path(root), exclude=(SIG_DIR, *exclude)):
            try:
                yield self.scan_file(p)
            except (PermissionError, OSError) as e:
                fd = Finding(path=str(p), sha256="", verdict="error")
                fd.reasons.append(str(e))
                yield fd
