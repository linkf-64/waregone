#!/usr/bin/env python3
"""Stage a sample folder for the lab ISO. The host never runs or unpacks a sample.

Run with:  python -I lab/host/stage_samples.py --samples DIR --out NEWDIR [--archive]

DIR holds one sub-folder for each set:
  malware       files that Waregone should flag
  clean         files that Waregone should not flag (false-positive test)
  ransom        harmless simulators. The guest runs them with the test folder as argument.
  ransom-real   REAL ransomware. Needs --allow-real. The guest runs it with no argument.

The script copies each file as opaque bytes, hashes it (SHA-256), and writes
manifest.json and MANIFEST.sha256 in NEWDIR. With --archive it puts each file in a
password-protected 7z archive (password "infected") with the 7z program. 7z only reads.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

SETS = ("malware", "clean", "ransom", "ransom-real")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
PASSWORD = "infected"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stage(samples: Path, out: Path, archive: bool, allow_real: bool) -> dict:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"error: {out} is not empty. Use a new folder.")
    out.mkdir(parents=True, exist_ok=True)
    manifest = {
        "version": 1,
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "allow_real": allow_real,
        "archive_password": PASSWORD if archive else None,
        "sets": {s: [] for s in SETS},
    }
    for s in SETS:
        src = samples / s
        if not src.is_dir():
            continue
        if s == "ransom-real" and not allow_real:
            if any(src.iterdir()):
                raise SystemExit("error: samples/ransom-real is not empty. Add --allow-real "
                                 "only after the lab review (docs/lab.md).")
            continue
        dst = out / "samples" / s
        dst.mkdir(parents=True)
        for f in sorted(src.iterdir()):
            if f.is_symlink() or not f.is_file():
                raise SystemExit(f"error: {f} is not a plain file (links and folders are refused)")
            if not SAFE_NAME.match(f.name):
                raise SystemExit(f"error: unsafe file name {f.name!r}. Rename it "
                                 "(letters, digits, dot, dash, underscore).")
            digest = sha256_file(f)
            entry = {"name": f.name, "sha256": digest, "size": f.stat().st_size, "archived": archive}
            if archive:
                target = dst / (f.name + ".7z")
                if not shutil.which("7z"):
                    raise SystemExit("error: --archive needs the 7z program on the host")
                r = subprocess.run(["7z", "a", f"-p{PASSWORD}", "-mx=1", "-bso0", "-bsp0",
                                    str(target), "--", str(f)], capture_output=True, text=True)
                if r.returncode != 0:
                    raise SystemExit(f"error: 7z failed for {f.name}: {r.stderr.strip()}")
                entry["file"] = target.name
            else:
                shutil.copyfile(f, dst / f.name)
                entry["file"] = f.name
            manifest["sets"][s].append(entry)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    lines = []
    for s in SETS:
        for e in manifest["sets"][s]:
            lines.append(f"{e['sha256']}  {s}/{e['name']}")
    (out / "MANIFEST.sha256").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--samples", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--archive", action="store_true", help="password-protected 7z (password: infected)")
    ap.add_argument("--allow-real", action="store_true", help="allow the ransom-real set")
    a = ap.parse_args(argv)
    if not a.samples.is_dir():
        print(f"error: {a.samples} is not a folder", file=sys.stderr)
        return 2
    m = stage(a.samples, a.out, a.archive, a.allow_real)
    for s in SETS:
        print(f"{s:12} {len(m['sets'][s])} file(s)")
    print(f"staged in {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
