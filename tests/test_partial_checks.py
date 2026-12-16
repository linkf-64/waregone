"""Checks that did not run are reported, and patterns are found in the full file."""
from __future__ import annotations

import json
import os
import subprocess
import zipfile

import pytest

from waregone import rust_engine
from waregone.detect.clamav import ClamAV
from waregone.scanner import BLOCK_OVERLAP, HEAD_SIZE, Scanner, _search_blocks

WG = rust_engine.find_rust_binary("wg")
BAD = b"\nvssadmin delete shadows /all /quiet\n"   # text only: nothing runs it


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


class BrokenClam(ClamAV):
    def __init__(self):
        super().__init__("socket", "none")

    def scan(self, path):
        raise RuntimeError("clamd stopped")


def rust_scan(path) -> dict:
    r = subprocess.run([str(WG), "scan", str(path), "--json", "--all", "--no-clamav"],
                       capture_output=True, text=True, env=dict(os.environ), timeout=120)
    return json.loads(r.stdout)[0]


def test_pattern_after_4_mb_gets_the_same_verdict(tmp_path):
    near, far = tmp_path / "near.ps1", tmp_path / "far.ps1"
    near.write_bytes(BAD)
    far.write_bytes(b"# filler\n" * ((5 << 20) // 9) + BAD)
    sc = Scanner(clamav=False)
    a, b = sc.scan_file(near), sc.scan_file(far)
    assert a.verdict == b.verdict == "malicious" and a.score == b.score
    assert a.partial == b.partial == []


def test_pattern_on_a_block_border():
    import re
    rx = re.compile(rb"vssadmin delete")
    for shift in (1, 7, 14, BLOCK_OVERLAP):
        data = b"x" * (HEAD_SIZE - shift) + b"vssadmin delete" + b"x" * HEAD_SIZE
        assert _search_blocks(rx, data)
    assert not _search_blocks(rx, b"") and not _search_blocks(rx, b"x" * (HEAD_SIZE * 2))


def test_size_limit_is_reported(tmp_path):
    p = tmp_path / "big.ps1"
    p.write_bytes(b"#" * (6 << 20) + BAD)
    f = Scanner(clamav=False, max_deep_size=5 << 20).scan_file(p)
    assert f.verdict == "clean"
    assert f.partial == ["rules and patterns read only the first 5 MB"]


def test_clamav_failure_is_reported(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("hello")
    f = Scanner(clamav=BrokenClam()).scan_file(p)
    assert f.verdict == "clean" and f.partial == ["ClamAV failed"]


def test_yara_failure_is_reported(tmp_path):
    class BrokenRules:
        def match(self, **_kw):
            raise RuntimeError("timeout")

    p = tmp_path / "a.txt"
    p.write_text("hello")
    sc = Scanner(clamav=False)
    sc.rules = BrokenRules()
    assert sc.scan_file(p).partial == ["YARA scan failed"]


@pytest.mark.skipif(WG is None, reason="Rust wg binary not built")
def test_rust_and_python_agree(tmp_path):
    far = tmp_path / "far.ps1"
    far.write_bytes(b"#" * (5 << 20) + BAD)
    big = tmp_path / "big.bin"
    with open(big, "wb") as fh:
        fh.truncate((64 << 20) + 1)
    enc = tmp_path / "enc.zip"
    with zipfile.ZipFile(enc, "w") as z:
        z.writestr("a.txt", "hello")
    raw = bytearray(enc.read_bytes())           # set the "encrypted" flag in both headers
    raw[6] |= 1
    raw[raw.index(b"PK\x01\x02") + 8] |= 1
    enc.write_bytes(raw)
    sc = Scanner(clamav=False)
    for p in (far, big, enc):
        rs, py = rust_scan(p), sc.scan_file(p)
        assert (rs["verdict"], rs["score"]) == (py.verdict, py.score), p.name
        assert rs["details"].get("partial", []) == py.partial, p.name
    assert sc.scan_file(enc).partial == ["1 encrypted archive member(s)"]
