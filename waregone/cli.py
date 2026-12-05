"""Command line interface: python -m waregone <command> ..."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, ransomware, unpack
from .quarantine import DEFAULT_VAULT, Quarantine
from .scanner import Scanner

COLORS = {"malicious": "\033[91m", "suspicious": "\033[93m", "clean": "\033[92m", "error": "\033[90m"}


def cmd_scan(a):
    sc = Scanner(threshold=a.threshold)
    q = Quarantine(Path(a.vault)) if a.quarantine else None
    results, flagged = [], 0
    for f in sc.scan(Path(a.path)):
        if f.verdict == "clean" and not a.all:
            continue
        results.append(f.to_dict())
        if f.verdict in ("malicious", "suspicious"):
            flagged += 1
        if not a.json:
            c = COLORS.get(f.verdict, "")
            print(f"{c}[{f.verdict.upper():10}]\033[0m {f.score:3d}  {f.path}")
            for r in f.reasons:
                print(f"               - {r}")
        if q and f.verdict == "malicious":
            qid = q.add(Path(f.path), f.reasons, f.sha256)
            if not a.json:
                print(f"               -> quarantined as {qid}")
    if a.json:
        print(json.dumps(results, indent=2))
    elif not flagged:
        print("No threats found.")
    return 1 if flagged else 0


def cmd_quarantine(a):
    q = Quarantine(Path(a.vault))
    if a.action == "list":
        for m in q.list():
            print(f"{m['id']}  {m['quarantined_at']}  {m['original_path']}")
    elif a.action == "restore":
        print("Restored to", q.restore(a.id, Path(a.dest) if a.dest else None))
    elif a.action == "delete":
        q.delete(a.id)
        print("Deleted", a.id)
    return 0


def cmd_ransom_id(a):
    print(json.dumps(ransomware.identify(Path(a.path)), indent=2))
    return 0


def cmd_xor_recover(a):
    key = ransomware.recover_xor_key(Path(a.original).read_bytes(), Path(a.encrypted).read_bytes())
    if key is None:
        print("No repeating XOR key found. This family likely uses strong encryption; "
              f"check {ransomware.NO_MORE_RANSOM}")
        return 2
    print(f"Recovered {len(key)}-byte key: {key.hex()}")
    if a.decrypt_dir:
        res = ransomware.decrypt_folder(key, Path(a.decrypt_dir), Path(a.out), a.ext)
        ok = sum(r["status"] != "mismatch" for r in res)
        print(f"Decrypted {ok}/{len(res)} files into {a.out}")
        for r in res:
            if r["status"] == "mismatch":
                print("  could not verify:", r["file"])
    return 0


def cmd_unpack(a):
    print(json.dumps(unpack.analyze(Path(a.sample), Path(a.out) if a.out else None), indent=2))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="waregone", description="Defensive malware detection and recovery toolkit")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--vault", default=str(DEFAULT_VAULT), help="quarantine folder")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a file or folder")
    s.add_argument("path")
    s.add_argument("--quarantine", action="store_true", help="quarantine malicious files")
    s.add_argument("--threshold", type=int, default=50)
    s.add_argument("--all", action="store_true", help="also list clean files")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)

    q = sub.add_parser("quarantine", help="list/restore/delete quarantined files")
    q.add_argument("action", choices=["list", "restore", "delete"])
    q.add_argument("id", nargs="?")
    q.add_argument("--dest")
    q.set_defaults(fn=cmd_quarantine)

    r = sub.add_parser("ransom-id", help="identify ransomware family from a folder of encrypted files")
    r.add_argument("path")
    r.set_defaults(fn=cmd_ransom_id)

    x = sub.add_parser("xor-recover", help="recover weak XOR ransomware key from an original+encrypted pair")
    x.add_argument("original")
    x.add_argument("encrypted")
    x.add_argument("--decrypt-dir")
    x.add_argument("--out", default="recovered")
    x.add_argument("--ext", help="extension the ransomware appended, e.g. .locked")
    x.set_defaults(fn=cmd_xor_recover)

    u = sub.add_parser("unpack", help="static deobfuscation of a sample (never executes it)")
    u.add_argument("sample")
    u.add_argument("--out", help="folder for unpacked output")
    u.set_defaults(fn=cmd_unpack)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
