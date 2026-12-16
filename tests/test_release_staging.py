"""Run the release staging command offline with small stand-ins for the installers."""
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("tomllib")  # The release job uses Python 3.11+ on Ubuntu.
SCRIPT = Path(__file__).resolve().parents[1] / "packaging/stage_release.py"
DEB = "files/waregone-deb/waregone_1.2.3_amd64.deb"
ARCH = "files/waregone-arch/waregone-1.2.3-1-x86_64.pkg.tar.zst"
MSI = "files/waregone-msi/dist/waregone-1.2.3-x64.msi"
NOTES = "docs/releases/v1.2.3.md"


@pytest.fixture
def release(tmp_path):
    files = {
        "pyproject.toml": '[project]\nversion = "1.2.3"',
        "rust/Cargo.toml": '[workspace.package]\nversion = "1.2.3"',
        "waregone/__init__.py": '__version__ = "1.2.3"',
        NOTES: "# Waregone 1.2.3",
        DEB: "Debian",
        ARCH: "Arch",
        MSI: "Windows",
        "files/waregone-msi/msi-install.log": "test log",
    }
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return tmp_path


def run_stage(root, tag="v1.2.3"):
    return subprocess.run([sys.executable, str(SCRIPT), tag], cwd=root, text=True, capture_output=True)


def test_stage_exact_files_and_digests(release):
    result = run_stage(release)
    assert result.returncode == 0, result.stderr
    output = release / "out"
    assert len(list(output.iterdir())) == 4
    manifest = (output / "SHA256SUMS").read_text().splitlines()
    assert len(manifest) == 3
    for name in (DEB, ARCH, MSI):
        source = release / name
        assert (output / source.name).read_bytes() == source.read_bytes()
        assert f"{hashlib.sha256(source.read_bytes()).hexdigest()}  {source.name}" in manifest
    assert run_stage(release).returncode != 0
    assert (output / "SHA256SUMS").read_text().splitlines() == manifest


@pytest.mark.parametrize("name", [DEB, ARCH, MSI, NOTES])
@pytest.mark.parametrize("empty", [False, True])
def test_missing_or_empty_input(release, name, empty):
    source = release / name
    if empty:
        source.write_bytes(b"")
    else:
        source.unlink()
    assert run_stage(release).returncode != 0
    assert not (release / "out").exists()


@pytest.mark.parametrize("name", ["rust/Cargo.toml", "waregone/__init__.py", "pyproject.toml", MSI])
def test_version_mismatch(release, name):
    path = release / name
    if name == MSI:
        path.rename(path.with_name(path.name.replace("1.2.3", "1.2.4")))
    else:
        path.write_text(path.read_text().replace("1.2.3", "1.2.4"))
    assert run_stage(release).returncode != 0
    assert not (release / "out").exists()


def test_reject_duplicate_before_flattening(release):
    extra = release / "files/waregone-msi" / Path(MSI).name
    extra.write_text("duplicate")
    assert run_stage(release).returncode != 0
    assert not (release / "out").exists()


def test_reject_inexact_tag(release):
    assert run_stage(release, "v1x2x3").returncode != 0
    assert not (release / "out").exists()
