"""Static detection: hash reputation, YARA rules, heuristics, ELF/PE/archive analysis,
and optional ClamAV and VirusTotal engines. Nothing here executes a file."""
from __future__ import annotations

import hashlib
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterator

from .detect import archives, elfscan, pescan, user_signature_dir
from .detect.allowlist import Allowlist
from .detect.clamav import ClamAV
from .detect.filetype import classify
from .detect.virustotal import VirusTotal, VTError
from .util import hash_and_head, iter_files
from .system import antimonitor, masquerade

try:  # optional dependency
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    yara = None

try:  # optional dependency (kept as module attribute for compatibility)
    import pefile  # type: ignore
except ImportError:  # pragma: no cover
    pefile = None

SIG_DIR = Path(__file__).resolve().parent / "signatures"
DEFAULT_HASHES = SIG_DIR / "hashes.txt"
DEFAULT_RULES = SIG_DIR / "rules"

# Full 68-byte EICAR test string, built in two parts so this source file does not match.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

SUSPICIOUS_IMPORTS = pescan.SUSPICIOUS_IMPORTS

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

# How much a heuristic counts in each file kind (0 = not applied). Script content
# is where script patterns are meaningful; in source code and docs they mostly
# describe or test malware, so they count much less.
PATTERN_WEIGHT = {"script": 1.0, "text": 0.5, "pe": 0.5, "source": 0.2}
SHELL_WEIGHT = {"script": 1.0, "text": 0.5, "source": 0.2}
YARA_WEIGHT = {"text": 0.5, "source": 0.2, "skip": 0.2}   # other kinds: 1.0
# Reduced points never reach "suspicious" alone in source, skip and plain-text kinds.
# Hash hits, strong YARA rules and EICAR are not capped.
CAP_KINDS = {"source": "half", "skip": "half", "text": "half"}

HEAD_SIZE = 4 << 20
DEFAULT_MAX_DEEP = 64 << 20   # also the limit for YARA rules and text patterns
# Text patterns run on blocks of HEAD_SIZE. The overlap finds a match on a block border.
BLOCK_OVERLAP = 4 << 10
YARA_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


@dataclass
class Finding:
    path: str
    sha256: str
    score: int = 0
    verdict: str = "clean"
    reasons: list[str] = field(default_factory=list)
    engine_hits: dict = field(default_factory=dict)   # engine name -> list of hit names
    details: dict = field(default_factory=dict)       # kind, imphash, members, ...

    def add(self, points: int, reason: str):
        self.score += points
        self.reasons.append(reason)

    def not_checked(self, why: str) -> None:
        """Record a check that did not run. ``details["partial"]`` lists them."""
        notes = self.details.setdefault("partial", [])
        if why not in notes:
            notes.append(why)

    @property
    def partial(self) -> list[str]:
        """The checks that did not run (empty: the file was checked in full)."""
        return list(self.details.get("partial", []))

    def to_dict(self):
        return asdict(self)


def _search_blocks(rx: re.Pattern, data: bytes) -> bool:
    """True if ``rx`` matches in ``data``. Blocks keep slow patterns fast on large files."""
    return any(rx.search(data, pos, pos + HEAD_SIZE + BLOCK_OVERLAP)
               for pos in range(0, len(data) or 1, HEAD_SIZE))


def _read_hashes(path: Path, into: dict[str, str]) -> None:
    try:
        text = Path(path).read_text(errors="replace")
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        h, _, name = line.partition(" ")
        into[h.lower()] = name.strip() or "known-malicious"


class Scanner:
    """Scan files. Keyword options (all optional):

    user_signatures: True (default) also loads $WAREGONE_HOME/signatures; False skips it.
    allowlist: an Allowlist, or None to load $WAREGONE_HOME/allowlist.txt.
    max_deep_size: bytes. Larger files get no deep analysis, and YARA rules and text
        patterns read only this many bytes (at least 4 MB). `details["partial"]` says so.
    archive_limits: ArchiveLimits for ZIP/OOXML scanning.
    clamav: None = use a ClamAV daemon if one exists; True = also allow `clamscan`;
        False = off; or a ClamAV instance.
    vt: None/False = off; True = VirusTotal hash lookup (needs WAREGONE_VT_API_KEY);
        or a VirusTotal instance.
    """

    def __init__(self, hash_db: Path | None = DEFAULT_HASHES, rules_dir: Path | None = DEFAULT_RULES,
                 threshold: int = 50, *, user_signatures: bool = True,
                 allowlist: Allowlist | None = None, max_deep_size: int = DEFAULT_MAX_DEEP,
                 archive_limits: archives.ArchiveLimits | None = None,
                 clamav: "bool | ClamAV | None" = None, vt: "bool | VirusTotal | None" = None):
        self.threshold = threshold
        self.max_deep_size = max_deep_size
        self.limits = archive_limits or archives.ArchiveLimits()
        self.allowlist = allowlist if allowlist is not None else Allowlist.load()
        self.warnings: list[str] = []
        self.rule_errors: list[str] = []
        self.bad_hashes: dict[str, str] = {}
        user_dir = user_signature_dir() if user_signatures else None
        if hash_db:
            _read_hashes(Path(hash_db), self.bad_hashes)
            if user_dir:
                _read_hashes(user_dir / "hashes.txt", self.bad_hashes)
        # Known vulnerable / malicious Windows drivers (LOLDrivers, via `waregone update`).
        self.driver_hashes: dict[str, str] = {}
        if hash_db:
            _read_hashes(SIG_DIR / "vulnerable_drivers.txt", self.driver_hashes)
            if user_dir:
                _read_hashes(user_dir / "vulnerable_drivers.txt", self.driver_hashes)
        self.rules = None
        if yara and rules_dir:
            self.rules = self._compile_rules(Path(rules_dir), user_dir / "rules" if user_dir else None)
        self.clam = self._init_clamav(clamav)
        self.vt = self._init_vt(vt)

    # --- setup ------------------------------------------------------------------------

    def _compile_rules(self, bundled: Path, user_rules: Path | None):
        """Compile bundled rules and user rules. A user rule file that fails is dropped."""
        files: dict[str, str] = {}
        if bundled.is_dir():
            files.update({"b_" + p.stem: str(p) for p in sorted(bundled.glob("*.yar"))})
        if user_rules and user_rules.is_dir():
            for p in sorted(user_rules.glob("*.yar")):
                try:
                    yara.compile(filepath=str(p), externals=dict(YARA_EXTERNALS))
                except Exception as e:
                    self.rule_errors.append(f"{p.name}: {str(e)[:150]}")
                    continue
                files["u_" + p.stem] = str(p)
        if not files:
            return None
        try:
            return yara.compile(filepaths=files, externals=dict(YARA_EXTERNALS))
        except Exception as e:  # for example a duplicate identifier across files
            self.rule_errors.append(f"combined compile failed: {str(e)[:150]}")
            bundled_only = {k: v for k, v in files.items() if k.startswith("b_")}
            return yara.compile(filepaths=bundled_only, externals=dict(YARA_EXTERNALS)) if bundled_only else None

    def _init_clamav(self, opt) -> ClamAV | None:
        if opt is False:
            return None
        if isinstance(opt, ClamAV):
            return opt
        eng = ClamAV.detect(allow_clamscan=opt is True)
        if eng is None and opt is True:
            self.warnings.append("ClamAV requested but no clamd socket, clamdscan or clamscan was found")
        return eng

    def _init_vt(self, opt) -> VirusTotal | None:
        if not opt:
            return None
        if isinstance(opt, VirusTotal):
            return opt
        try:
            return VirusTotal()
        except VTError as e:
            self.warnings.append(f"VirusTotal lookup is off: {e}")
            return None

    # --- public API -------------------------------------------------------------------

    def scan_file(self, path: Path) -> Finding:
        path = Path(path)
        if self.allowlist.path_allowed(path):
            f = Finding(path=str(path), sha256="")
            f.details["allowlisted"] = "path"
            f.reasons.append("Allowlisted by path")
            return f
        sha, body, size = hash_and_head(path, max(HEAD_SIZE, self.max_deep_size))
        head = body[:HEAD_SIZE]
        f = Finding(path=str(path), sha256=sha)
        if self.allowlist.hash_allowed(sha):
            f.details["allowlisted"] = "sha256"
            f.reasons.append("Allowlisted by SHA-256")
            return f
        data = head if size == len(head) else None
        f.details["size"] = size
        if size > len(body):
            f.not_checked(f"rules and patterns read only the first {len(body) >> 20} MB")
        self._analyze(f, path.name, head, size, path, data, depth=0, budget=None, body=body)
        self._external_engines(f, path)
        self._verdict(f)
        if f.details.get("imphash") and f.score > 0:
            f.reasons.append(f"PE imphash: {f.details['imphash']}")
        return f

    def scan(self, root: Path, exclude: tuple[Path, ...] = (), jobs: int = 1) -> Iterator[Finding]:
        """Scan a file or folder. Waregone's own signature folders are always skipped.

        `jobs` > 1 scans files in parallel threads (results keep file order).
        Raises FileNotFoundError if root does not exist.
        """
        files = iter_files(Path(root), exclude=(SIG_DIR, user_signature_dir(), *exclude))
        if jobs <= 1:
            for p in files:
                yield self._safe_scan(p)
            return
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            window: list = []
            for p in files:
                window.append(pool.submit(self._safe_scan, p))
                if len(window) >= jobs * 4:
                    yield window.pop(0).result()
            for fut in window:
                yield fut.result()

    def _safe_scan(self, p: Path) -> Finding:
        try:
            return self.scan_file(p)
        except (PermissionError, OSError) as e:
            fd = Finding(path=str(p), sha256="", verdict="error")
            fd.reasons.append(str(e))
            return fd

    # --- analysis ---------------------------------------------------------------------

    def _verdict(self, f: Finding) -> None:
        if f.score >= self.threshold:
            f.verdict = "malicious"
        elif f.score >= self.threshold // 2:
            f.verdict = "suspicious"
        else:
            f.verdict = "clean"

    def _analyze(self, f: Finding, name: str, head: bytes, size: int, path: Path | None,
                 data: bytes | None, depth: int, budget: list[int] | None, body: bytes) -> None:
        """Run all checks on one file (or archive member). Reads nothing a second time
        for files up to 4 MB; larger PE/ELF/ZIP files are parsed from disk.

        `head` is the first 4 MB. `body` is the content up to the size limit, for YARA
        rules and text patterns."""
        kind = classify(name, head)
        f.details["kind"] = kind
        weak = 0

        if f.sha256 in self.bad_hashes:
            f.add(100, f"Known-bad hash: {self.bad_hashes[f.sha256]}")
        if f.sha256 in self.driver_hashes:
            label = self.driver_hashes[f.sha256]
            # A vulnerable (but genuine) driver is a risk, not proof of an attack.
            f.add(100 if label.startswith("malicious") else 40, f"LOLDrivers: {label}")

        # YARA (or the built-in EICAR check)
        if self.rules is not None:
            weight = YARA_WEIGHT.get(kind, 1.0)
            try:
                ext = {"filename": name, "filepath": str(path or name), "extension": Path(name).suffix.lower(),
                       "filetype": kind, "owner": ""}
                matches = self.rules.match(data=body, timeout=60, externals=ext)
            except Exception as e:  # yara.Error, yara.TimeoutError
                f.reasons.append(f"YARA scan failed: {e}")
                f.not_checked("YARA scan failed")
                matches = []
            for m in matches:
                default = 40 if m.namespace.startswith("u_") else 60
                try:
                    sev = int(m.meta.get("score", default))
                except (TypeError, ValueError):
                    sev = default
                ctx = {c.strip() for c in str(m.meta.get("full_context", "")).split(",")}
                w = 1.0 if ("any" in ctx or kind in ctx) else weight
                pts = int(round(sev * w))
                f.engine_hits.setdefault("yara", []).append(m.rule)
                if pts <= 0:
                    continue
                note = "" if w >= 1.0 else f" (reduced: {kind} file)"
                if w >= 1.0:
                    f.add(pts, f"YARA: {m.rule}")
                else:
                    weak += pts
                    f.reasons.append(f"YARA: {m.rule}{note}")
        else:
            self._builtin_signatures(head, f)

        if DOUBLE_EXT.search(name.rsplit("!", 1)[-1]):
            f.add(40, "Deceptive double extension")

        # Script and shell patterns only where they make sense. In a large program, short
        # patterns such as "IEX" match random bytes, so programs use only the first 4 MB.
        text = head if kind == "pe" else body
        for table, wmap in ((SCRIPT_PATTERNS, PATTERN_WEIGHT), (elfscan.SHELL_PATTERNS, SHELL_WEIGHT)):
            w = wmap.get(kind, 0.0)
            if not w:
                continue
            for rx, pts, why in table:
                if _search_blocks(rx, text):
                    p = int(round(pts * w))
                    if p <= 0:
                        continue
                    if w >= 1.0:
                        f.add(p, why)
                    else:
                        weak += p
                        f.reasons.append(f"{why} (reduced: {kind} file)")

        # Deep, format-specific analysis (size limited)
        deep_ok = size <= self.max_deep_size
        if kind in ("pe", "elf", "zip", "ole") and not deep_ok:
            f.details["deep_analysis"] = f"skipped: file larger than {self.max_deep_size >> 20} MB"
            f.not_checked(f"no deep analysis: file larger than {self.max_deep_size >> 20} MB")
        if deep_ok:
            if kind == "pe":
                hits, det = pescan.analyze_pe(path if data is None else None, data, head, size)
                self._merge(f, hits, det)
            elif kind == "elf":
                if data is not None:
                    hits, det = elfscan.analyze_elf(data=data, head=head)
                    self._merge(f, hits, det)
                elif path is not None:
                    with open(path, "rb") as fh:
                        hits, det = elfscan.analyze_elf(fileobj=fh, head=head)
                    self._merge(f, hits, det)
            elif kind == "zip":
                self._scan_zip(f, name, path, data, depth, budget)
            elif kind == "ole":
                blob = data if data is not None else self._read_all(path)
                if blob:
                    self._merge(f, archives.ole_macro_hits(blob, name), {})

        # Masquerading (poses as another program) and anti-monitoring (hides from Task Manager)
        for pts, why in masquerade.file_hits(name, str(path or name), kind, f.details):
            f.add(pts, why)
        for pts, why in antimonitor.static_hits(body if kind == "script" else head, kind):
            f.add(pts, why)

        cap = CAP_KINDS.get(kind)
        if cap:
            limit = self.threshold // 2 - 1 if cap == "half" else self.threshold - 1
            weak = min(weak, max(0, limit))
        f.score += weak

    @staticmethod
    def _merge(f: Finding, hits: list, details: dict) -> None:
        for pts, why in hits:
            f.add(pts, why)
        f.details.update(details)

    @staticmethod
    def _read_all(path: Path | None) -> bytes | None:
        if path is None:
            return None
        try:
            return Path(path).read_bytes()
        except OSError:
            return None

    def _builtin_signatures(self, head: bytes, f: Finding):
        # Fallback when yara-python is not installed: EICAR test signature.
        if head.startswith(EICAR) and len(head) <= 128:
            f.add(100, "Signature: EICAR test file")

    def _scan_zip(self, f: Finding, name: str, path: Path | None, data: bytes | None,
                  depth: int, budget: list[int] | None) -> None:
        src = data if data is not None else path
        if src is None:
            return
        if budget is None:
            budget = [self.limits.max_total_size]
        hits, members, det = archives.scan_zip(
            src, f.path, self.limits, depth,
            lambda disp, blob, dep: self._scan_member(disp, blob, dep, budget), budget)
        self._merge(f, hits, det)
        if det.get("skipped_large"):
            f.not_checked(f"{det['skipped_large']} archive member(s) too large")
        if det.get("encrypted"):
            f.not_checked(f"{det['encrypted']} encrypted archive member(s)")
        for m in members:
            for why in m.partial:
                f.not_checked(f"archive member: {why}")
        flagged = [m for m in members if m.score > 0]
        if f.details.get("vba_macros") and archives.get_olevba() is not None:
            blob = data if data is not None else self._read_all(path)
            if blob:
                extra = [h for h in archives.ole_macro_hits(blob, name) if h[1] != "Contains VBA macros"]
                self._merge(f, extra, {})
        if flagged:
            top = max(flagged, key=lambda m: m.score)
            f.add(top.score, f"Member {top.path}: " + "; ".join(top.reasons[:4]))
            f.details["members_flagged"] = [m.to_dict() for m in flagged]
            for m in flagged:
                if m is not top:
                    f.reasons.append(f"Member {m.path} ({m.verdict}, score {m.score})")

    def _scan_member(self, display: str, data: bytes, depth: int, budget: list[int] | None = None) -> Finding:
        sha = hashlib.sha256(data).hexdigest()
        m = Finding(path=display, sha256=sha)
        if self.allowlist.hash_allowed(sha):
            m.details["allowlisted"] = "sha256"
            return m
        self._analyze(m, display.rsplit("!", 1)[-1], data[:HEAD_SIZE], len(data), None, data,
                      depth, budget, body=data)
        self._verdict(m)
        return m

    def _external_engines(self, f: Finding, path: Path) -> None:
        if self.clam is not None:
            try:
                names = self.clam.scan(path)
            except RuntimeError as e:
                f.details["clamav_error"] = str(e)
                f.not_checked("ClamAV failed")
                names = []
            if names:
                f.engine_hits["clamav"] = names
                f.add(80, "ClamAV: " + ", ".join(names[:3]))
        if self.vt is not None and f.sha256 and f.score >= self.threshold // 2:
            res = self.vt.lookup(f.sha256)
            if res:
                f.engine_hits["virustotal"] = [f"{res['malicious']}/{res['total']}"]
                f.details["virustotal"] = {k: res[k] for k in ("malicious", "suspicious", "total")}
                if res["malicious"] >= 3:
                    f.add(80, f"VirusTotal: {res['malicious']}/{res['total']} engines flag this hash")
                elif res["malicious"] >= 1:
                    f.add(25, f"VirusTotal: {res['malicious']}/{res['total']} engines flag this hash")
            elif self.vt.disabled_reason:
                f.details["virustotal_error"] = self.vt.disabled_reason
