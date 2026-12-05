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
    clam = True if a.clamav else (False if a.no_clamav else None)
    sc = Scanner(threshold=a.threshold, clamav=clam, vt=a.vt or None,
                 max_deep_size=int(a.max_size_mb * (1 << 20)))
    for w in sc.warnings:
        print(f"note: {w}", file=sys.stderr)
    q = Quarantine(Path(a.vault)) if a.quarantine else None
    results, flagged = [], 0
    root = Path(a.path)
    if not root.exists():
        print(f"error: no such file or folder: {root}", file=sys.stderr)
        return 2
    excluded = (Path(a.vault), *(Path(e) for e in a.exclude))
    for f in sc.scan(root, exclude=excluded, jobs=max(1, a.jobs)):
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
            try:
                qid = q.add(Path(f.path), f.reasons, f.sha256)
            except OSError as e:
                results[-1]["quarantine_error"] = str(e)
                if not a.json:
                    print(f"               -> could not quarantine: {e}")
            else:
                results[-1]["quarantine_id"] = qid
                if not a.json:
                    print(f"               -> quarantined as {qid}")
    if a.json:
        print(json.dumps(results, indent=2))
    elif not flagged:
        print("No threats found.")
    return 1 if flagged else 0


def cmd_quarantine(a):
    q = Quarantine(Path(a.vault))
    if a.action in ("restore", "delete") and not a.id:
        print(f"error: 'quarantine {a.action}' needs an ID (see 'quarantine list')", file=sys.stderr)
        return 2
    if a.action != "list" and not q.exists(a.id):
        print(f"error: no quarantined item with ID {a.id}", file=sys.stderr)
        return 2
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
    if not Path(a.path).exists():
        print(f"error: no such file or folder: {a.path}", file=sys.stderr)
        return 2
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
    s.add_argument("--exclude", action="append", default=[], metavar="PATH",
                   help="skip this file or folder (repeat the flag for more)")
    s.add_argument("--jobs", type=int, default=1, metavar="N", help="scan with N threads")
    s.add_argument("--max-size-mb", type=float, default=64, metavar="MB",
                   help="deep analysis (PE/ELF/archive) only for files up to this size")
    s.add_argument("--vt", action="store_true",
                   help="VirusTotal hash lookup (needs env WAREGONE_VT_API_KEY; sends only SHA-256)")
    eng = s.add_mutually_exclusive_group()
    eng.add_argument("--clamav", action="store_true", help="use ClamAV (also allows slow clamscan)")
    eng.add_argument("--no-clamav", action="store_true", help="do not use ClamAV even if a daemon exists")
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

    _load_plugin_commands(sub)

    a = p.parse_args(argv)
    return a.fn(a)


def _load_plugin_commands(sub) -> None:
    """Load every module in waregone/commands/ that defines register(subparsers).

    Each feature area adds its subcommands in its own file, so cli.py does not change.
    A module that fails to import (for example, a missing optional dependency) is
    skipped with a note on stderr; the other commands still work.
    """
    import importlib
    import pkgutil

    from . import commands

    for info in sorted(pkgutil.iter_modules(commands.__path__), key=lambda m: m.name):
        if info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{commands.__name__}.{info.name}")
        except ImportError as e:
            print(f"note: '{info.name}' commands not available ({e})", file=sys.stderr)
            continue
        register = getattr(mod, "register", None)
        if register is not None:
            register(sub)


if __name__ == "__main__":
    sys.exit(main())
