"""`waregone recover ...` commands. The older `xor-recover` and `ransom-id` stay in cli.py."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def register(sub) -> None:
    r = sub.add_parser("recover", help="ransomware recovery tools (plan, snapshots, salvage, break, carve)")
    rs = r.add_subparsers(dest="recover_cmd", required=True)

    p = rs.add_parser("plan", help="make a recovery plan for a folder of encrypted files")
    p.add_argument("dir")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_plan)

    p = rs.add_parser("snapshots", help="list snapshots and shadow copies (read-only)")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_snapshots)

    p = rs.add_parser("restore", help="copy a file or folder out of a snapshot")
    p.add_argument("snapshot_id")
    p.add_argument("rel_path", help="path relative to the snapshot root")
    p.add_argument("--out", required=True, help="output folder (must be a different place)")
    p.add_argument("--path", default=".", help="a path on the affected volume (used to find snapshots)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_restore)

    p = rs.add_parser("salvage", help="recover the intact parts of partly encrypted files")
    p.add_argument("path", help="file or folder")
    p.add_argument("--out", required=True)
    p.add_argument("--sparse-image", action="store_true",
                   help="for large files also write a sparse image of the non-encrypted ranges")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_salvage)

    p = rs.add_parser("break", help="test for weak crypto from an original+encrypted pair")
    p.add_argument("original")
    p.add_argument("encrypted")
    p.add_argument("--decrypt-dir", help="folder of encrypted files to decrypt with the result")
    p.add_argument("--ext", help="extension the ransomware appended, for example .locked")
    p.add_argument("--out", default="recovered")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_break)

    p = rs.add_parser("carve", help="carve deleted files from a disk image (read-only)")
    p.add_argument("image")
    p.add_argument("--out", required=True, help="output folder on a DIFFERENT disk")
    p.add_argument("--types", help="comma list: jpg,png,gif,pdf,zip (default all)")
    p.add_argument("--max-files", type=int, default=10000)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_carve)


def _err(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 2


def cmd_plan(a) -> int:
    from ..recovery import plan
    d = Path(a.dir)
    if not d.exists():
        return _err(f"no such file or folder: {d}")
    rp = plan(d)
    if a.json:
        print(json.dumps(rp.to_dict(), indent=2))
        return 0
    print("Likely families:", ", ".join(c["family"] for c in rp.family_candidates[:3]) or "unknown")
    print(f"Snapshots found: {len(rp.snapshots)}")
    print(f"Files with salvageable parts: {len(rp.salvageable)}")
    print("Weak-crypto evidence:", {True: "yes", False: "none seen", None: "not testable"}[rp.breakable])
    print("\nSteps:")
    for i, s in enumerate(rp.steps, 1):
        print(f"{i}. {s}")
    if rp.decryptors:
        print("\nDecryptor sources (never run automatically):")
        for x in rp.decryptors:
            print(f"- {x.name} ({x.vendor}): {x.url}" + ("" if x.verified else "  [unverified]"))
    return 0


def cmd_snapshots(a) -> int:
    from ..recovery.snapshots import list_snapshots_with_notes
    snaps, notes = list_snapshots_with_notes(Path(a.path))
    if a.json:
        print(json.dumps({"snapshots": [s.to_dict() for s in snaps], "notes": notes}, indent=2))
        return 0
    for s in snaps:
        print(f"{s.id}\t{s.created}\t{s.root}\t{s.description}")
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return 0


def cmd_restore(a) -> int:
    from ..recovery.snapshots import SnapshotError, find_snapshot, restore_from_snapshot
    try:
        snap = find_snapshot(a.snapshot_id, Path(a.path))
        files = restore_from_snapshot(snap, Path(a.rel_path), Path(a.out))
    except (SnapshotError, FileNotFoundError, ValueError, OSError) as e:
        return _err(str(e))
    if a.json:
        print(json.dumps({"snapshot": snap.id, "files": [str(f) for f in files]}, indent=2))
    else:
        print(f"Restored {len(files)} file(s) from {snap.id} into {a.out}")
    return 0 if files else 1


def cmd_salvage(a) -> int:
    from ..recovery.salvage import salvage_path
    src = Path(a.path)
    if not src.exists():
        return _err(f"no such file or folder: {src}")
    results = salvage_path(src, Path(a.out), a.sparse_image)
    if a.json:
        print(json.dumps([{"file": f, **r.to_dict()} for f, r in results], indent=2))
    else:
        got = 0
        for f, r in results:
            got += r.recovered_bytes > 0
            print(f"{f}: {r.method}, {r.recovered_bytes} of {r.total_bytes} bytes"
                  + (f" -> {r.output}" if r.output else ""))
            for n in r.notes[-3:]:
                print(f"    {n}")
        print(f"{got} of {len(results)} file(s) had recoverable parts. Output: {a.out}")
    return 0 if any(r.recovered_bytes for _, r in results) else 1


def cmd_break(a) -> int:
    from ..recovery import breakers
    from .. import ransomware
    try:
        orig = Path(a.original).read_bytes()
        enc = Path(a.encrypted).read_bytes()
    except OSError as e:
        return _err(str(e))
    res = breakers.try_all(orig, enc)
    if res is None and a.decrypt_dir:
        res = breakers.keystream_candidate(orig, enc)
    out: dict = {"result": res.to_dict() if res else None}
    if res is None:
        msg = ("No weak encryption found. The data looks like strong encryption: it cannot be "
               f"broken without the key. Check {ransomware.NO_MORE_RANSOM}")
        if a.json:
            out["message"] = msg
            print(json.dumps(out, indent=2))
        else:
            print(msg)
        return 2
    if not a.json:
        print(f"Method: {res.method}" + ("" if res.verified else " (UNCONFIRMED guess)"))
        print(f"Key/keystream: {res.key[:32].hex()}" + ("..." if len(res.key) > 32 else ""))
        print(res.note)
    if a.decrypt_dir:
        try:
            files = breakers.decrypt_files(res, Path(a.decrypt_dir), Path(a.out), a.ext)
        except (ValueError, OSError) as e:
            return _err(str(e))
        out["files"] = files
        if not a.json:
            ok = sum(f["status"] in ("ok", "unverified", "partial") for f in files)
            print(f"Wrote {ok} of {len(files)} file(s) into {a.out}")
            for f in files:
                if f["status"] in ("mismatch", "skipped", "error"):
                    print(f"  not recovered ({f['status']}): {f['file']}")
            if any(f["status"] == "partial" for f in files):
                print("  .partial files: the keystream was shorter than the file; the end is lost.")
    if a.json:
        print(json.dumps(out, indent=2))
    return 0


def cmd_carve(a) -> int:
    from ..recovery.carve import carve_image
    img = Path(a.image)
    if not img.exists():
        return _err(f"no such file or device: {img}")
    types = [t.strip().lower() for t in a.types.split(",")] if a.types else None
    try:
        res = carve_image(img, Path(a.out), types, a.max_files)
    except (ValueError, OSError) as e:
        return _err(str(e))
    if a.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        for f in res.files:
            print(f"{f.offset:#014x}  {f.size:>10}  {f.type}  {f.path}")
        print(f"Carved {len(res.files)} file(s) from {res.scanned_bytes} bytes.")
        for n in res.notes:
            print(f"note: {n}")
    return 0 if res.files else 1
