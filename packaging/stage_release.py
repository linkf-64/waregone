"""Validate the three GitHub package artifacts before attestation (Python 3.11+)."""
import hashlib
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path


def check_version(tag: str) -> str:
    with Path("pyproject.toml").open("rb") as stream:
        version = tomllib.load(stream)["project"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or tag != f"v{version}":
        raise ValueError(f"Tag {tag!r} does not match the project version {version!r}")
    with Path("rust/Cargo.toml").open("rb") as stream:
        rust_version = tomllib.load(stream)["workspace"]["package"]["version"]
    init = Path("waregone/__init__.py").read_text(encoding="utf-8")
    python_versions = re.findall(r"""^__version__\s*=\s*['"]([^'"]+)['"]""", init, re.MULTILINE)
    if rust_version != version or python_versions != [version]:
        raise ValueError(f"Rust and Python must both specify version {version}")
    notes = Path("docs/releases") / f"{tag}.md"
    if not notes.is_file() or not notes.read_text(encoding="utf-8").strip():
        raise ValueError(f"Missing or empty release notes: {notes}")
    return version


def installers(version: str) -> list[Path]:
    expected = {
        "waregone-deb": f"waregone_{version}_amd64.deb",
        "waregone-arch": f"waregone-{version}-1-x86_64.pkg.tar.zst",
        "waregone-msi": f"waregone-{version}-x64.msi",
    }
    found = {}
    for path in Path("files").rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Unexpected symbolic link: {path}")
        if path.is_dir():
            continue
        group = path.parts[1]
        # The Windows artifact also contains test logs alongside its dist folder.
        if group == "waregone-msi" and path.match("msi-*.log"):
            continue
        if expected.get(group) != path.name or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Unexpected or empty release file: {path}")
        if group in found:
            raise ValueError(f"Duplicate installer: {path.name}")
        found[group] = path
    missing = sorted(expected.keys() - found.keys())
    if missing:
        raise ValueError(f"Missing installers: {', '.join(missing)}")
    return sorted(found.values(), key=lambda path: path.name)


def stage_release(tag: str) -> None:
    sources = installers(check_version(tag))
    output = Path("out")
    if output.exists():
        raise ValueError("Release output directory already exists")
    # Keep the downloaded artifacts intact. Expose the directory only after every copy succeeds.
    with tempfile.TemporaryDirectory(dir=".") as temp:
        staging = Path(temp) / "out"
        staging.mkdir()
        with (staging / "SHA256SUMS").open("w", encoding="ascii", newline="\n") as manifest:
            for source in sources:
                target = staging / source.name
                shutil.copyfile(source, target)
                with target.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                manifest.write(f"{digest}  {target.name}\n")
        staging.rename(output)


if __name__ == "__main__":
    try:
        stage_release(sys.argv[1])
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(f"Release staging failed: {exc}")
