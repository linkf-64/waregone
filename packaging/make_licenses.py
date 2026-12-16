"""Write the licences of everything that the built app contains.

    python packaging/make_licenses.py OUT_DIR

It writes LICENSE.txt (Waregone), LGPL-3.0.txt (Qt, PySide6) and THIRD-PARTY.txt: the name,
the version, the licence and the licence files of each Rust crate (from `cargo metadata`),
each Python package and Python itself. Run it with the Python that builds the app.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAMES = re.compile(r"^(licen[cs]e|copying|notice|copyright|unlicense)", re.I)


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace").strip()


def rust_packages() -> list[tuple[str, str, str, list[str]]]:
    host = re.search(r"^host: (.+)$", subprocess.run(["rustc", "-vV"], check=True, capture_output=True,
                                                     text=True).stdout, re.M).group(1)
    out = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", host],
                         cwd=ROOT / "rust", check=True, capture_output=True, encoding="utf-8").stdout
    meta = json.loads(out)
    own = set(meta["workspace_members"])
    res = []
    for p in meta["packages"]:
        if p["id"] in own:
            continue
        folder = Path(p["manifest_path"]).parent
        texts = [read(f) for f in sorted(folder.iterdir()) if f.is_file() and NAMES.match(f.name)]
        res.append((f"{p['name']} {p['version']} (Rust)", p["license"] or "see the text",
                    p["repository"] or "", texts))
    return res


def python_packages() -> list[tuple[str, str, str, list[str]]]:
    from packaging.requirements import Requirement  # PyInstaller needs it too
    seen: dict[str, md.Distribution] = {}
    todo = [("waregone", ("all",))]
    while todo:
        name, extras = todo.pop()
        key = re.sub(r"[-_.]+", "-", name).lower()
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            continue
        if key in seen and not extras:
            continue
        seen[key] = dist
        for line in dist.requires or []:
            r = Requirement(line)
            if r.marker is None or any(r.marker.evaluate({"extra": e}) for e in ("", *extras)):
                rkey = re.sub(r"[-_.]+", "-", r.name).lower()
                if rkey not in seen or (rkey == "waregone" and set(r.extras) - {"all"}):
                    todo.append((r.name, tuple(r.extras)))
    del seen["waregone"]
    res = []
    for dist in seen.values():
        m = dist.metadata
        lic = m.get("License-Expression") or "; ".join(
            c.split("::")[-1].strip() for c in m.get_all("Classifier", []) if c.startswith("License")) or (
            m.get("License") or "see the text").splitlines()[0]
        files = [Path(dist.locate_file(f)) for f in dist.files or [] if NAMES.match(Path(str(f)).name)
                 and Path(str(f)).suffix.lower() in ("", ".txt", ".md", ".rst", ".apache", ".bsd", ".psf")]
        res.append((f"{m['Name']} {m['Version']} (Python)", lic, m.get("Home-page") or "",
                    [read(f) for f in sorted(files) if f.is_file()]))
    return res


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "LICENSE", out / "LICENSE.txt")
    shutil.copyfile(ROOT / "packaging" / "licenses" / "LGPL-3.0.txt", out / "LGPL-3.0.txt")
    std = Path(sysconfig.get_path("stdlib"))
    py = next((p for p in (std / "LICENSE.txt", Path(sys.base_prefix) / "LICENSE.txt",
                           Path(sys.base_prefix) / "LICENSE") if p.is_file()), None)
    items = [(f"Python {sys.version.split()[0]}", "PSF-2.0", "https://www.python.org", [read(py)] if py else [])]
    items += sorted(python_packages() + rust_packages(), key=lambda i: i[0].lower())
    texts: dict[str, tuple[int, str]] = {}
    lines = ["Waregone contains parts of these projects. Each project keeps its own licence.",
             "Qt and PySide6 are used under the LGPL 3 (file LGPL-3.0.txt). They are separate library",
             "files in the folder _internal, and you can replace them with your own build.", ""]
    for name, lic, url, found in items:
        refs = []
        for t in found:
            n, _ = texts.setdefault(hashlib.sha256(t.encode()).hexdigest(), (len(texts) + 1, t))
            refs.append(f"[{n}]")
        lines.append(f"{name}: {lic}" + (f", {url}" if url else "") + (f"  texts {' '.join(refs)}" if refs else ""))
    for n, t in texts.values():
        lines += ["", "=" * 78, f"[{n}]", "=" * 78, t]
    lines += ["", "=" * 78, "Code that Waregone contains as a port", "=" * 78, read(ROOT / "THIRD-PARTY.md")]
    (out / "THIRD-PARTY.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"licences: {len(items)} projects, {len(texts)} texts -> {out}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
