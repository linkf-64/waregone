"""False-positive reduction, allowlist, user signatures, cli flags, performance options."""
import json
import importlib.util
from pathlib import Path

import pytest

from test_detect_samples import home  # noqa: F401  (fixture)

from waregone import scanner
from waregone.cli import main
from waregone.detect.allowlist import Allowlist
from waregone.detect.filetype import classify
from waregone.scanner import Scanner

needs_yara = pytest.mark.skipif(importlib.util.find_spec("yara") is None, reason="yara-python not installed")
needs_pefile = pytest.mark.skipif(importlib.util.find_spec("pefile") is None, reason="pefile not installed")

RANSOM_TEXT = ("vssadmin delete shadows /all /quiet\n"
               "powershell -enc AAAA \nInvoke-Expression $x\n"
               "your files have been encrypted, pay bitcoin\n")


def sc(**kw):
    kw.setdefault("clamav", False)
    return Scanner(**kw)


def test_python_source_with_malware_strings_is_clean(home, tmp_path):
    f = tmp_path / "test_x.py"
    f.write_text("def t():\n    s = 'vssadmin delete shadows /all'\n" + RANSOM_TEXT.replace("\n", "\n# "))
    assert sc().scan_file(f).verdict == "clean"


def test_pyc_is_clean(home, tmp_path):
    f = tmp_path / "x.cpython-312.pyc"
    f.write_bytes(b"\xcb\r\r\n" + RANSOM_TEXT.encode())
    assert sc().scan_file(f).verdict == "clean"


def test_markdown_and_yara_files_are_clean(home, tmp_path):
    for n in ("doc.md", "rules.yar"):
        (tmp_path / n).write_text(RANSOM_TEXT)
        assert sc().scan_file(tmp_path / n).verdict == "clean", n


def test_script_extensions_stay_malicious(home, tmp_path):
    for n in ("a.bat", "b.ps1", "c.vbs", "d.cmd", "e.hta"):
        (tmp_path / n).write_text(RANSOM_TEXT)
        assert sc().scan_file(tmp_path / n).verdict == "malicious", n


def test_plain_text_gets_lower_weight(home, tmp_path):
    t = tmp_path / "notes.txt"
    t.write_text("vssadmin delete shadows /all\n")
    b = tmp_path / "notes.bat"
    b.write_text("vssadmin delete shadows /all\n")
    ft, fb = sc().scan_file(t), sc().scan_file(b)
    assert 0 < ft.score < fb.score
    assert any("reduced" in r for r in ft.reasons)


@needs_yara
def test_ransom_note_text_still_flagged(home, tmp_path):
    t = tmp_path / "README_DECRYPT.txt"
    t.write_text("Your files have been encrypted. Send bitcoin to decrypt.")
    assert sc().scan_file(t).score >= 30


def test_eicar_in_source_file_still_malicious(home, tmp_path):
    f = tmp_path / "eicar.py"
    f.write_bytes(scanner.EICAR)
    assert sc().scan_file(f).verdict == "malicious"


def test_shebang_python_is_not_script(head=b"#!/usr/bin/env python3\nprint(1)\n"):
    assert classify("tool", head) == "source" or classify("tool", head) == "text"
    assert classify("tool", b"#!/bin/bash\necho hi\n") == "script"
    assert classify("tool", b"#!/usr/bin/env bash\n") == "script"


def test_classify_kinds():
    assert classify("a.bin", b"MZ" + b"\0" * 100) == "pe"
    assert classify("a", b"\x7fELF" + b"\0" * 20) == "elf"
    assert classify("a.docx", b"PK\x03\x04rest") == "zip"
    assert classify("a.dat", bytes(range(256)) * 4) == "binary"


def test_repo_scan_has_no_false_positives(home):
    root = Path(__file__).resolve().parent.parent
    flagged = [f.path for f in sc().scan(root, exclude=(root / ".venv", root / "build", root / "rust" / "target",
                                                             root / ".claude"))
               if f.verdict in ("malicious", "suspicious")]
    assert flagged == []


# --- allowlist ---------------------------------------------------------------------------

def test_allowlist_hash_and_glob(home, tmp_path):
    bad = tmp_path / "x.bat"
    bad.write_text(RANSOM_TEXT)
    other = tmp_path / "sub" / "y.bat"
    other.parent.mkdir()
    other.write_text(RANSOM_TEXT)
    third = tmp_path / "z.bat"
    third.write_text(RANSOM_TEXT + "rem different\n")
    h = sc().scan_file(bad).sha256
    (home / "allowlist.txt").write_text(f"# comment\n{h} my tool\n{tmp_path}/sub/*\n")
    s = sc()
    r1, r2, r3 = s.scan_file(bad), s.scan_file(other), s.scan_file(third)
    assert r1.verdict == "clean" and r1.details["allowlisted"] == "sha256"
    assert r2.verdict == "clean" and r2.details["allowlisted"] == "path"
    assert r3.verdict == "malicious"


def test_allowlist_glob_without_slash_matches_name(tmp_path):
    p = tmp_path / "al.txt"
    p.write_text("*.generated.js\n")
    al = Allowlist.load(p)
    assert al.path_allowed("/a/b/x.generated.js") and not al.path_allowed("/a/b/x.js")


def test_allowlist_missing_file_is_empty(home):
    assert not Allowlist.load()


# --- user signatures ---------------------------------------------------------------------

@needs_yara
def test_user_hashes_and_rules_are_loaded(home, tmp_path):
    sig = home / "signatures"
    (sig / "rules").mkdir(parents=True)
    f = tmp_path / "sample.dat"
    f.write_bytes(b"unique-marker-string-123" + bytes(range(256)))
    s0 = sc().scan_file(f)
    assert s0.verdict == "clean"
    (sig / "hashes.txt").write_text(f"{s0.sha256} Test.Family\n")
    assert "Test.Family" in " ".join(sc().scan_file(f).reasons)
    (sig / "hashes.txt").write_text("")
    (sig / "rules" / "good.yar").write_text('rule UserRule { meta: score = 70 strings: $a = "unique-marker-string-123" condition: $a }')
    (sig / "rules" / "bad.yar").write_text("rule Broken { condition: nonsense_identifier }")
    s = sc()
    assert s.rule_errors and "bad.yar" in s.rule_errors[0]
    r = s.scan_file(f)
    assert r.verdict == "malicious" and r.engine_hits["yara"] == ["UserRule"]
    assert sc(user_signatures=False).scan_file(f).verdict == "clean"


# --- size limit, jobs, exclude -----------------------------------------------------------

@needs_pefile
def test_deep_size_limit(home, tmp_path):
    from test_detect_samples import build_pe
    f = tmp_path / "big.exe"
    f.write_bytes(build_pe([(".evil", 0xE0000020, b"\x90" * 600)]))
    assert any("writable and executable" in r for r in sc().scan_file(f).reasons)
    r = sc(max_deep_size=100).scan_file(f)
    assert "skipped" in r.details["deep_analysis"]
    assert not any("writable and executable" in x for x in r.reasons)


def test_scan_jobs_matches_serial(home, tmp_path):
    for i in range(12):
        (tmp_path / f"f{i}.bat").write_text(RANSOM_TEXT if i % 3 == 0 else "echo hi\n")
    s = sc()
    a = [(f.path, f.verdict) for f in s.scan(tmp_path)]
    b = [(f.path, f.verdict) for f in s.scan(tmp_path, jobs=4)]
    assert a == b and len(a) == 12


def test_cli_exclude_and_jobs(home, tmp_path, capsys):
    (tmp_path / "keep").mkdir()
    (tmp_path / "skip").mkdir()
    (tmp_path / "keep" / "a.bat").write_text(RANSOM_TEXT)
    (tmp_path / "skip" / "b.bat").write_text(RANSOM_TEXT)
    rc = main(["--vault", str(tmp_path / "v"), "scan", str(tmp_path), "--json", "--no-clamav",
               "--exclude", str(tmp_path / "skip"), "--jobs", "2"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and [Path(o["path"]).name for o in out] == ["a.bat"]
    rc = main(["--vault", str(tmp_path / "v"), "scan", str(tmp_path), "--json", "--no-clamav",
               "--exclude", str(tmp_path / "skip"), "--exclude", str(tmp_path / "keep")])
    assert rc == 0


def test_finding_has_new_fields_with_defaults():
    f = scanner.Finding(path="p", sha256="s")
    d = f.to_dict()
    assert d["engine_hits"] == {} and d["details"] == {}


def test_rust_binaries_do_not_flag_themselves(home):
    """The Rust binaries embed the rules encoded, so scanners do not flag them."""
    root = Path(__file__).resolve().parent.parent
    bins = [root / "rust" / "target" / "release" / n for n in ("wg", "wg-agent")]
    bins = [b for b in bins if b.exists()]
    if not bins:
        pytest.skip("Rust release binaries not built")
    for b in bins:
        assert sc().scan_file(b).verdict not in ("malicious", "suspicious"), b
