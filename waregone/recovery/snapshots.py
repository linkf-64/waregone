"""Find and read snapshots and shadow copies. Read-only.

Sources:
  vss        Windows Volume Shadow Copies (``vssadmin list shadows`` / PowerShell CIM)
  btrfs      Btrfs snapshots (``btrfs subvolume list -s``)
  snapper    Snapper snapshots (``.snapshots/N/snapshot`` folders)
  timeshift  Timeshift snapshot folders
  zfs        ZFS snapshots (``.zfs/snapshot`` folders)
  lvm        LVM snapshot volumes (``lvs``)

Only list and inspect commands run. Nothing is mounted, created, rolled back or deleted.
A missing tool or a missing permission gives an empty result and a note, never a crash.
A ransomware attack that ran with admin rights often deletes shadow copies
(``vssadmin delete shadows``), so an empty list is common on Windows.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

RUN_TIMEOUT = 30


class SnapshotError(RuntimeError):
    """A snapshot cannot be read (for example an LVM snapshot that is not mounted)."""


@dataclass
class Snapshot:
    id: str          # "<source>:<native id>", for example "snapper:12"
    source: str      # "vss" | "btrfs" | "zfs" | "lvm" | "timeshift" | "snapper"
    created: str     # text from the source, ISO 8601 when the source gives a time
    root: str        # folder that holds the files of the snapshot (or the device for LVM)
    description: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Helpers (small functions so tests can replace them)
# ---------------------------------------------------------------------------

def _platform() -> str:
    return sys.platform


def _run(cmd: list[str]) -> tuple[int, str, str]:
    """Run a read-only command without a shell. Returns (rc, stdout, stderr).

    rc 127 = tool not found, rc 126 = no permission, rc 124 = timeout.
    """
    # Windows tools print in the OEM code page (cp850, cp437 ...). A strict UTF-8 or ANSI
    # decode could raise UnicodeDecodeError, so decode as UTF-8 with replacement. Hide the
    # console window when Waregone runs from the GUI (pythonw).
    kw: dict = {}
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=RUN_TIMEOUT, shell=False, check=False, **kw)
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except PermissionError as e:
        return 126, "", str(e)
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timeout"
    except OSError as e:
        return 126, "", str(e)
    return p.returncode, p.stdout or "", p.stderr or ""


def _proc_mounts() -> list[tuple[str, str]]:
    """Return [(device, mountpoint)] from /proc/mounts (empty if unreadable)."""
    out: list[tuple[str, str]] = []
    try:
        with open("/proc/mounts", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    out.append((parts[0], parts[1].replace("\\040", " ")))
    except OSError:
        pass
    return out


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ancestors(path: Path) -> list[Path]:
    p = Path(path)
    try:
        p = p.resolve()
    except OSError:
        pass
    return [p, *p.parents]


# ---------------------------------------------------------------------------
# VSS (Windows)
# ---------------------------------------------------------------------------

_VSS_ROOT_RE = re.compile(r"GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+", re.I)


def parse_vssadmin(text: str) -> list[dict]:
    """Parse the English output of ``vssadmin list shadows``.

    Returns dicts with: guid, created, volume (like "C:" or ""), device.
    Other languages are not parsed; the PowerShell path is used first for that reason.
    """
    out: list[dict] = []
    created = ""
    cur: dict | None = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.search(r"at creation time:\s*(.+)$", line, re.I)
        if m:
            created = m.group(1).strip()
        m = re.match(r"Shadow Copy ID:\s*(\{[0-9A-Fa-f-]+\})", line)
        if m:
            cur = {"guid": m.group(1), "created": created, "volume": "", "device": ""}
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"Original Volume:\s*\(([A-Za-z]:)\)", line)
        if m:
            cur["volume"] = m.group(1).upper()
        m = re.match(r"Shadow Copy Volume:\s*(\\\\\?\\GLOBALROOT\\Device\\\S+)", line, re.I)
        if m:
            cur["device"] = m.group(1)
    rows = [d for d in out if d["device"]]
    return rows or _parse_vssadmin_any_language(text)


_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{27}\}")
_DEVICE_RE = re.compile(r"(\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+)", re.I)
_DATE_RE = re.compile(r"(\d{1,4}[./-]\d{1,2}[./-]\d{1,4}[ ,T]+\d{1,2}[:.]\d{2}.*)$")


def _parse_vssadmin_any_language(text: str) -> list[dict]:
    """Parse ``vssadmin list shadows`` without the English labels (German, French ...).

    Uses only the parts that do not change with the language: GUIDs in braces, the
    ``GLOBALROOT\\Device\\HarddiskVolumeShadowCopyN`` device, ``(C:)`` and a date.
    The last GUID before a device line is the shadow copy ID.
    """
    out: list[dict] = []
    guid = created = volume = ""
    for raw in text.splitlines():
        line = raw.strip()
        dm = _DEVICE_RE.search(line)
        if dm:
            out.append({"guid": guid, "created": created, "volume": volume, "device": dm.group(1)})
            volume = ""
            continue
        g = _GUID_RE.search(line)
        if g:
            guid = g.group(0)
        d = _DATE_RE.search(line)
        if d and not g:
            created = d.group(1).strip()
        v = re.search(r"\(([A-Za-z]:)\)\\\\\?\\Volume", line)
        if v:
            volume = v.group(1).upper()
    return out


def parse_cim_json(text: str) -> list[dict]:
    """Parse JSON from ``Get-CimInstance Win32_ShadowCopy | ConvertTo-Json``."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for d in data if isinstance(data, list) else []:
        if not isinstance(d, dict) or not d.get("DeviceObject"):
            continue
        created = d.get("InstallDate") or ""
        if isinstance(created, dict):                       # PowerShell 5.1 wraps some dates
            created = created.get("DateTime") or created.get("value") or ""
        created = str(created)
        m = re.search(r"/Date\((\d+)\)/", created)          # old PowerShell JSON date form
        if m:
            created = _iso(int(m.group(1)) / 1000)
        # VolumeName is "\\?\Volume{guid}\\", which has no drive letter. The PowerShell
        # command joins Win32_Volume and gives "Drive" (for example "C:"); it may be empty.
        drive = str(d.get("Drive") or "").strip().upper()
        out.append({"guid": str(d.get("ID") or ""), "created": created,
                    "volume": drive if re.fullmatch(r"[A-Z]:", drive) else "",
                    "device": str(d["DeviceObject"])})
    return out


def _list_vss(path: Path, notes: list[str]) -> list[Snapshot]:
    rows: list[dict] = []
    ps = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
          "$v=@{}; Get-CimInstance Win32_Volume | ForEach-Object { $v[$_.DeviceID]=$_.DriveLetter }; "
          "Get-CimInstance Win32_ShadowCopy | Select-Object ID,InstallDate,DeviceObject,VolumeName,"
          "@{n='Drive';e={$v[$_.VolumeName]}} | ConvertTo-Json"]
    rc, out, err = _run(ps)
    if rc == 0 and out.strip():
        rows = parse_cim_json(out)
    if not rows:
        rc2, out2, err2 = _run(["vssadmin", "list", "shadows"])
        if rc2 == 0:
            rows = parse_vssadmin(out2)
            if not rows:
                notes.append("vss: no shadow copies found. Ransomware often deletes them.")
        else:
            notes.append(f"vss: could not list shadow copies (admin rights are needed): "
                         f"{(err2 or err).strip()[:200]}")
    drive = path.drive[:2].upper() if path.drive else ""
    snaps = []
    for r in rows:
        if drive and r.get("volume") and r["volume"] != drive:
            continue
        dev = r["device"].rstrip("\\")
        snaps.append(Snapshot(f"vss:{r['guid'] or dev.rsplit(chr(92), 1)[-1]}", "vss",
                              r["created"], dev + "\\", r.get("volume", "")))
    return snaps


# ---------------------------------------------------------------------------
# Btrfs
# ---------------------------------------------------------------------------

_BTRFS_RE = re.compile(r"^ID\s+(\d+)\s+gen\s+\d+(?:\s+cgen\s+\d+)?\s+top level\s+(\d+)"
                       r"(?:\s+otime\s+(\S+\s+\S+))?\s+path\s+(.+)$")


def parse_btrfs_list(text: str) -> list[dict]:
    """Parse ``btrfs subvolume list -s`` output."""
    rows = []
    for line in text.splitlines():
        m = _BTRFS_RE.match(line.strip())
        if m:
            rows.append({"id": m.group(1), "top": m.group(2), "otime": m.group(3) or "",
                         "path": m.group(4).strip()})
    return rows


def _mount_point(path: Path) -> Path:
    for p in _ancestors(path):
        try:
            if os.path.ismount(p):
                return p
        except OSError:
            continue
    return Path(path.anchor or "/")


def _list_btrfs(path: Path, notes: list[str]) -> list[Snapshot]:
    rc, out, err = _run(["btrfs", "subvolume", "list", "-s", str(path)])
    if rc == 127:
        return []
    if rc != 0:
        if "not a btrfs" in err.lower():
            return []
        notes.append(f"btrfs: could not list snapshots (root rights may be needed): {err.strip()[:200]}")
        return []
    mp = _mount_point(path)
    snaps = []
    for r in parse_btrfs_list(out):
        sub = Path(r["path"])
        root = mp / sub
        notes_root = ""
        if not root.exists():
            notes_root = " (not mounted here: mount the top-level subvolume read-only to read it)"
            notes.append(f"btrfs: snapshot {r['id']} path {r['path']} is not under {mp}{notes_root}")
        snaps.append(Snapshot(f"btrfs:{r['id']}", "btrfs", r["otime"].replace(" ", "T"), str(root),
                              r["path"]))
    return snaps


# ---------------------------------------------------------------------------
# Folder based sources: snapper, timeshift, zfs
# ---------------------------------------------------------------------------

def _list_snapper(path: Path, notes: list[str]) -> list[Snapshot]:
    import xml.etree.ElementTree as ET
    snaps: list[Snapshot] = []
    seen: set[Path] = set()
    for anc in _ancestors(path):
        base = anc / ".snapshots"
        if base in seen or not base.is_dir():
            continue
        seen.add(base)
        try:
            kids = sorted((k for k in base.iterdir() if k.name.isdigit()), key=lambda k: int(k.name))
        except OSError as e:
            notes.append(f"snapper: cannot read {base}: {e}")
            continue
        for k in kids:
            root = k / "snapshot"
            if not root.is_dir():
                continue
            created, desc = "", ""
            try:
                tree = ET.parse(k / "info.xml").getroot()
                created = (tree.findtext("date") or "").strip().replace(" ", "T")
                desc = (tree.findtext("description") or "").strip()
            except (OSError, ET.ParseError):
                pass
            snaps.append(Snapshot(f"snapper:{k.name}", "snapper", created, str(root), desc))
    return snaps


def _timeshift_bases(path: Path) -> list[Path]:
    bases = [path / "timeshift" / "snapshots", path / "timeshift-btrfs" / "snapshots"]
    if path.name == "snapshots":
        bases.append(path)
    if _platform().startswith("linux"):
        bases += [Path("/timeshift/snapshots"), Path("/run/timeshift/backup/timeshift/snapshots")]
    out: list[Path] = []
    for b in bases:
        if b not in out:
            out.append(b)
    return out


def _list_timeshift(path: Path, notes: list[str]) -> list[Snapshot]:
    snaps: list[Snapshot] = []
    for base in _timeshift_bases(path):
        try:
            if not base.is_dir():
                continue
            kids = sorted(k for k in base.iterdir() if k.is_dir())
        except OSError as e:
            notes.append(f"timeshift: cannot read {base}: {e}")
            continue
        for k in kids:
            m = re.match(r"^(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})$", k.name)
            created = f"{m.group(1)}T{m.group(2)}:{m.group(3)}:{m.group(4)}" if m else ""
            # rsync snapshots keep the files in "localhost"; btrfs mode keeps "@".
            root = next((k / s for s in ("localhost", "@") if (k / s).is_dir()), k)
            desc = ""
            try:
                desc = str(json.loads((k / "info.json").read_text()).get("comments", ""))
            except (OSError, ValueError, AttributeError):
                pass
            snaps.append(Snapshot(f"timeshift:{k.name}", "timeshift", created, str(root), desc))
    return snaps


def _list_zfs(path: Path, notes: list[str]) -> list[Snapshot]:
    snaps: list[Snapshot] = []
    for anc in _ancestors(path):
        base = anc / ".zfs" / "snapshot"
        try:
            if not base.is_dir():
                continue
            kids = sorted(k for k in base.iterdir() if k.is_dir())
        except OSError as e:
            notes.append(f"zfs: cannot read {base}: {e}")
            continue
        for k in kids:
            try:
                created = _iso(k.stat().st_mtime)
            except OSError:
                created = ""
            snaps.append(Snapshot(f"zfs:{k.name}", "zfs", created, str(k), str(anc)))
        break                                  # the nearest dataset only
    return snaps


# ---------------------------------------------------------------------------
# LVM
# ---------------------------------------------------------------------------

def parse_lvs_json(text: str) -> list[dict]:
    """Parse ``lvs --reportformat json`` output; keep snapshot volumes only."""
    try:
        data = json.loads(text)
        rows = data["report"][0]["lv"]
    except (ValueError, KeyError, IndexError, TypeError):
        return []
    out = []
    for r in rows:
        attr = str(r.get("lv_attr", ""))
        if attr[:1] in ("s", "S") or (r.get("origin") and attr[:1] != "t"):
            out.append(r)
    return out


def _list_lvm(path: Path, notes: list[str]) -> list[Snapshot]:
    rc, out, err = _run(["lvs", "--reportformat", "json", "-o",
                         "lv_name,vg_name,lv_attr,origin,lv_time,lv_path"])
    if rc == 127:
        return []
    if rc != 0:
        notes.append(f"lvm: could not list volumes (root rights may be needed): {err.strip()[:200]}")
        return []
    mounts = _proc_mounts()
    snaps = []
    for r in parse_lvs_json(out):
        dev = r.get("lv_path") or f"/dev/{r.get('vg_name')}/{r.get('lv_name')}"
        alt = f"/dev/mapper/{r.get('vg_name', '').replace('-', '--')}-{r.get('lv_name', '').replace('-', '--')}"
        mp = next((m for d, m in mounts if d in (dev, alt)), None)
        if mp is None:
            notes.append(f"lvm: snapshot {dev} is not mounted. Mount it read-only yourself, "
                         "for example: mount -o ro DEVICE /mnt/snap (needs root; "
                         "XFS also needs -o nouuid). Waregone does not mount anything.")
        snaps.append(Snapshot(f"lvm:{r.get('vg_name')}/{r.get('lv_name')}", "lvm",
                              str(r.get("lv_time", "")).replace(" ", "T"), mp or dev,
                              f"origin {r.get('origin', '')}"))
    return snaps


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def list_snapshots_with_notes(path: Path) -> tuple[list[Snapshot], list[str]]:
    """List snapshots that may hold older copies of files under `path`.

    Returns (snapshots, notes). Notes explain what could not be checked. Never raises
    for a missing tool, a missing permission or an odd folder.
    """
    path = Path(path)
    notes: list[str] = []
    snaps: list[Snapshot] = []
    plat = _platform()
    funcs = []
    if plat.startswith("win"):
        funcs.append(_list_vss)
    else:
        funcs += [_list_btrfs, _list_snapper, _list_timeshift, _list_zfs]
        if plat.startswith("linux"):
            funcs.append(_list_lvm)
    for fn in funcs:
        try:
            snaps.extend(fn(path, notes))
        except Exception as e:  # noqa: BLE001 - a broken source must not stop the others
            notes.append(f"{fn.__name__.removeprefix('_list_')}: error: {e}")
    if not snaps:
        notes.append("No snapshots found. This is common after ransomware: some families delete "
                     "shadow copies. Check external backups and cloud version history.")
    return snaps, notes


def list_snapshots(path: Path) -> list[Snapshot]:
    """Return snapshots for `path` (see `list_snapshots_with_notes` for the notes)."""
    snaps, notes = list_snapshots_with_notes(path)
    for n in notes:
        log.info("snapshots: %s", n)
    return snaps


def find_snapshot(snapshot_id: str, path: Path) -> Snapshot:
    """Find a snapshot by full id ("snapper:3") or by native id when it is unique."""
    snaps, _ = list_snapshots_with_notes(path)
    exact = [s for s in snaps if s.id == snapshot_id]
    if not exact:
        exact = [s for s in snaps if s.id.split(":", 1)[-1] == snapshot_id]
    if len(exact) == 1:
        return exact[0]
    if not exact:
        raise SnapshotError(f"No snapshot with id {snapshot_id!r} for {path}.")
    raise SnapshotError(f"Id {snapshot_id!r} is not unique. Use the full id: "
                        + ", ".join(s.id for s in exact))


def _safe_rel(rel_path, path_cls=Path):
    """Return `rel_path` as a relative path object or raise ValueError.

    Rejects anything with an anchor: "/x" (rooted, not absolute on Windows), "C:x"
    (drive-relative), "C:/x" and UNC paths. ".." is rejected too.
    """
    rel = path_cls(str(rel_path).replace("\\", "/"))
    if rel.anchor or rel.drive or rel.root or ".." in rel.parts:
        raise ValueError("rel_path must be a relative path inside the snapshot.")
    return rel


def restore_from_snapshot(snap: Snapshot, rel_path: Path, out_dir: Path, *,
                          cancelled: Callable[[], bool] = lambda: False) -> list[Path]:
    """Copy a file or folder out of a snapshot into `out_dir` (read-only on the snapshot).

    `rel_path` is relative to the snapshot root. The tree is kept under `out_dir`.
    Symbolic links are skipped. Existing output files are not overwritten: they get a
    numeric suffix. Returns the list of files written.
    """
    return restore_with_report(snap, rel_path, out_dir, cancelled=cancelled, on_issue=log.warning)


def restore_with_report(snap: Snapshot, rel_path: Path, out_dir: Path, *,
                        cancelled: Callable[[], bool], on_issue: Callable[[str], None]) -> list[Path]:
    """Restore readable files and report each skipped entry or failed copy."""
    rel = _safe_rel(rel_path)
    root = Path(snap.root)
    if not root.is_dir():
        raise SnapshotError(f"Snapshot root {snap.root} is not readable as a folder. "
                            "For LVM or unmounted Btrfs snapshots, mount the snapshot read-only first.")
    src = root / rel
    if not (src.exists() or src.is_symlink()):
        raise FileNotFoundError(f"{rel} does not exist in snapshot {snap.id}")
    out_dir = Path(out_dir)
    try:
        if out_dir.resolve() == root.resolve() or root.resolve() in out_dir.resolve().parents:
            raise ValueError("The output folder must not be inside the snapshot.")
    except OSError:
        pass
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    def _copy(s: Path, d: Path) -> None:
        d.parent.mkdir(parents=True, exist_ok=True)
        target, i = d, 1
        with s.open("rb") as source:
            while True:
                try:
                    output = target.open("xb")
                    break
                except FileExistsError:
                    target = d.with_name(f"{d.name}.{i}")
                    i += 1
            try:
                with output:
                    shutil.copyfileobj(source, output)
            except OSError:
                target.unlink(missing_ok=True)
                raise
        try:
            shutil.copystat(s, target)
        except OSError:
            pass
        written.append(target)

    if src.is_symlink():
        raise SnapshotError("The path is a symbolic link; Waregone does not follow links in snapshots.")
    if src.is_file():
        if not cancelled():
            _copy(src, out_dir / rel)
    else:
        def walk_error(exc: OSError) -> None:
            on_issue(f"Cannot read folder: {exc}")

        for dirpath, dirnames, filenames in os.walk(src, onerror=walk_error, followlinks=False):
            if cancelled():
                return written
            for name in dirnames.copy():
                folder = Path(dirpath) / name
                if folder.is_symlink():
                    dirnames.remove(name)
                    on_issue(f"Skipped symbolic link: {folder}")
            for fn in filenames:
                if cancelled():
                    return written
                s = Path(dirpath) / fn
                if s.is_symlink() or not s.is_file():
                    on_issue(f"Skipped entry: {s}")
                    continue
                try:
                    _copy(s, out_dir / rel / s.relative_to(src))
                except OSError as e:
                    on_issue(f"Could not copy {s}: {e}")
    return written
