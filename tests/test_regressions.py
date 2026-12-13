"""Regression tests for the bugs found in the v0.1 review."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from waregone import ransomware, scanner
from waregone.cli import main
from waregone.quarantine import Quarantine
from waregone.scanner import Scanner

ROOT = Path(__file__).resolve().parent.parent


def test_bug1_sources_have_no_backslash_in_fstring_expressions():
    # Python 3.10/3.11 reject backslashes inside f-string {...}. Compile with the
    # oldest feature level we can: ast.parse(feature_version=(3, 10)).
    import ast
    for p in (ROOT / "waregone").rglob("*.py"):
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p), feature_version=(3, 10))
        for node in ast.walk(ast.parse(p.read_text())):
            if isinstance(node, ast.FormattedValue):
                seg = ast.get_source_segment(p.read_text(), node.value) or ""
                assert "\\" not in seg, f"backslash in f-string expression in {p}"


def test_bug2_mention_of_eicar_name_is_not_malicious(tmp_path):
    f = tmp_path / "notes.md"
    f.write_text("Use the EICAR-STANDARD-ANTIVIRUS-TEST-FILE to test your AV.")
    assert Scanner().scan_file(f).verdict == "clean"


def test_bug2_builtin_fallback_matches_only_full_eicar(tmp_path):
    sc = Scanner()
    sc.rules = None  # force the built-in path (no yara)
    real = tmp_path / "eicar.com"
    real.write_bytes(scanner.EICAR)
    assert sc.scan_file(real).verdict == "malicious"
    mention = tmp_path / "doc.txt"
    mention.write_text("EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
    assert sc.scan_file(mention).verdict == "clean"


def test_bug3_scan_skips_own_signatures_and_vault(tmp_path):
    sc = Scanner()
    flagged = [f.path for f in sc.scan(scanner.SIG_DIR.parent) if f.verdict != "clean"]
    assert not any(str(scanner.SIG_DIR) in p for p in flagged)

    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "x.txt").write_text("vssadmin delete shadows /all")
    assert list(sc.scan(tmp_path, exclude=(vault,))) == []


def test_bug4_missing_path_is_an_error(tmp_path, capsys):
    assert main(["--vault", str(tmp_path / "v"), "scan", str(tmp_path / "nope")]) == 2
    assert "no such file" in capsys.readouterr().err
    with pytest.raises(FileNotFoundError):
        list(Scanner().scan(tmp_path / "nope"))


def test_bug5_signatures_are_inside_the_package():
    assert scanner.DEFAULT_RULES.is_dir()
    assert scanner.DEFAULT_HASHES.is_file()
    assert scanner.SIG_DIR.parent.name == "waregone"


def test_bug6_music_folder_is_not_teslacrypt(tmp_path):
    for i in range(5):
        (tmp_path / f"song{i}.mp3").write_bytes(os.urandom(32))
    assert ransomware.identify(tmp_path)["candidates"] == []
    (tmp_path / "photo.jpg.mp3").write_bytes(os.urandom(32))
    assert ransomware.identify(tmp_path)["candidates"][0]["family"] == "TeslaCrypt"


def test_stop_djvu_extension_is_used(tmp_path):
    (tmp_path / "_readme.txt").write_text("ATTENTION! support@example.com")
    for i in range(4):
        (tmp_path / f"photo{i}.jpg.qwer").write_bytes(os.urandom(32))
    out = ransomware.identify(tmp_path)
    assert out["candidates"][0]["family"] == "STOP/Djvu"
    assert out["candidates"][0]["score"] >= 25 + 10 + 4


def test_quarantine_cli_without_id(tmp_path, capsys):
    assert main(["--vault", str(tmp_path), "quarantine", "restore"]) == 2
    assert main(["--vault", str(tmp_path), "quarantine", "delete", "../../etc"]) == 2


def test_quarantine_rejects_path_traversal_ids(tmp_path):
    q = Quarantine(tmp_path)
    with pytest.raises(KeyError):
        q.restore("../../etc/passwd")
    with pytest.raises(KeyError):
        q.delete("../x")


def test_quarantine_failure_does_not_stop_scan(tmp_path, monkeypatch, capsys):
    for n in ("a.bat", "b.bat"):
        (tmp_path / n).write_text("vssadmin delete shadows /all\n")

    def boom(self, *a, **k):
        raise PermissionError("locked")
    monkeypatch.setattr(Quarantine, "add", boom)
    rc = main(["--vault", str(tmp_path / "vault"), "scan", str(tmp_path), "--quarantine"])
    out = capsys.readouterr().out
    assert rc == 1 and out.count("could not quarantine") == 2


def test_non_editable_install_ships_signatures(tmp_path):
    whl = tmp_path / "whl"
    r = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "-q", "-w", str(whl), str(ROOT)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"pip wheel not available: {r.stderr[-200:]}")
    import zipfile
    names = zipfile.ZipFile(next(whl.glob("*.whl"))).namelist()
    assert "waregone/signatures/rules/basic.yar" in names
    assert "waregone/signatures/hashes.txt" in names
