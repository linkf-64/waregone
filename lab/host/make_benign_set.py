#!/usr/bin/env python3
"""Write the default BENIGN sample set. No real malware is used or downloaded.

Run with:  python -I lab/host/make_benign_set.py --out NEWDIR

  malware/eicar.com.txt  the EICAR antivirus test string (harmless by design)
  malware/eicar-crlf.com.txt  EICAR with a Windows line end
  clean/*                plain text, random bytes, a harmless script
  ransom/fake-ransom.sh and fake-ransom.ps1   simulators for the guest (test folder only)

Your antivirus program on the host may remove the EICAR files. This is normal.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

# The string is split so that this source file is not itself an EICAR file.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
GUEST = Path(__file__).resolve().parent.parent / "guest"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    out: Path = a.out
    if out.exists() and any(out.iterdir()):
        print(f"error: {out} is not empty. Use a new folder.", file=sys.stderr)
        return 2
    for s in ("malware", "clean", "ransom"):
        (out / s).mkdir(parents=True, exist_ok=True)
    (out / "malware" / "eicar.com.txt").write_text(EICAR + "\n", encoding="ascii")
    (out / "malware" / "eicar-crlf.com.txt").write_bytes(EICAR.encode("ascii") + b"\r\n")
    (out / "clean" / "readme.txt").write_text("Hello. This is a harmless text file.\n")
    (out / "clean" / "notes.md").write_text("# Notes\n\n- milk\n- bread\n")
    (out / "clean" / "random.bin").write_bytes(os.urandom(4096))
    (out / "clean" / "hello.sh").write_text("#!/bin/sh\necho hello\n")
    (out / "clean" / "hello.ps1").write_text("Write-Output 'hello'\n")
    for name in ("fake-ransom.sh", "fake-ransom.ps1"):
        shutil.copyfile(GUEST / name, out / "ransom" / name)
    print(f"benign set written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
