import os
import random
from pathlib import Path

import pytest

from waregone.recovery import breakers
from waregone.recovery.breakers import BreakResult, keystream_candidate, try_all

_rng = random.Random(1234)
PLAIN = b"%PDF-1.4 " + bytes(_rng.choice(b"abcdefghij klmnopqrstuvwxyz\n0123456789") for _ in range(2000))


def _xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def test_single_byte_xor():
    r = try_all(PLAIN, _xor(PLAIN, b"\x5a"))
    assert r and r.method == "xor_single" and r.key == b"\x5a"
    other = b"other data here, longer than 16"
    assert r.decrypt(_xor(other, b"\x5a")) == other


def test_repeating_xor():
    key = b"s3cretKey!"
    r = try_all(PLAIN, _xor(PLAIN, key))
    assert r and r.method == "xor_repeating" and r.key == key
    assert r.decrypt(_xor(PLAIN, key)) == PLAIN


def test_byte_add_and_sub():
    for k in (7, 200):
        enc = bytes((b + k) & 255 for b in PLAIN)
        r = try_all(PLAIN, enc)
        assert r and r.method == "byte_add"
        assert r.decrypt(enc) == PLAIN


def test_rotation():
    enc = bytes(((b << 3) | (b >> 5)) & 255 for b in PLAIN)
    r = try_all(PLAIN, enc)
    assert r and r.method == "rotate" and r.params["bits"] == 3
    assert r.decrypt(enc) == PLAIN


def test_incrementing_xor():
    enc = bytes(b ^ ((17 + 3 * i) & 255) for i, b in enumerate(PLAIN))
    r = try_all(PLAIN, enc)
    assert r and r.method == "xor_increment"
    assert r.decrypt(enc) == PLAIN


def test_header_only_plain_head_xor():
    enc = _xor(PLAIN[:64], b"K") + PLAIN[64:]
    r = try_all(PLAIN, enc)
    assert r and r.params["header_len"] == 64 and r.method == "xor_single"
    assert r.decrypt(enc) == PLAIN


def test_header_only_random_head_is_flagged_unverified():
    enc = os.urandom(64) + PLAIN[64:]
    r = try_all(PLAIN, enc)
    assert r and r.method == "header_only" and not r.verified
    assert r.decrypt(enc)[64:] == PLAIN[64:]


def test_random_data_is_rejected():
    for _ in range(20):
        assert try_all(os.urandom(4096), os.urandom(4096)) is None
    # Strong encryption: a fresh random stream per file.
    assert try_all(PLAIN, os.urandom(len(PLAIN))) is None


def test_identical_and_tiny_inputs():
    assert try_all(PLAIN, PLAIN) is None
    assert try_all(b"abc", b"xyz") is None


def test_keystream_reuse_needs_second_pair():
    ks = os.urandom(2000)          # same keystream (RC4/CTR style) for every file
    p1, p2 = os.urandom(300) + b"A" * 300, b"%PDF-1.7 " + b"B" * 900
    e1, e2 = _xor(p1, ks), _xor(p2, ks)
    assert try_all(p1, e1) is None                       # one pair cannot prove reuse
    r = try_all(p1, e1, others=[(p2, e2)])
    assert r and r.method == "keystream_reuse" and r.verified
    p3 = b"%PDF-1.7 third file " * 20
    assert r.decrypt(_xor(p3, ks)) == p3[:len(r.key)]
    assert try_all(p1, e1, others=[(p2, os.urandom(len(p2)))]) is None


def test_keystream_length_limit(tmp_path):
    ks = os.urandom(100)
    orig = b"%PDF-1.4 " + b"x" * 91
    cand = keystream_candidate(orig, _xor(orig, ks))
    assert cand and not cand.verified and cand.max_length == 100
    d = tmp_path / "enc"
    d.mkdir()
    (d / "a.pdf.locked").write_bytes(_xor(b"%PDF-1.5 " + b"y" * 400, ks))   # longer than ks
    (d / "b.pdf.locked").write_bytes(os.urandom(300))                       # another key
    res = {Path(r["file"]).name: r for r in breakers.decrypt_files(cand, d, tmp_path / "out", ".locked")}
    assert res["a.pdf.locked"]["status"] == "partial"
    assert res["b.pdf.locked"]["status"] == "mismatch" and res["b.pdf.locked"]["output"] is None
    assert (tmp_path / "out" / "a.pdf.partial").stat().st_size == 100


def test_decrypt_files_checks_magic_and_never_touches_input(tmp_path):
    d = tmp_path / "enc"
    d.mkdir()
    key = b"abcd"
    plain_pdf = b"%PDF-1.4 content " * 5
    good = _xor(plain_pdf, key)
    (d / "x.pdf.enc").write_bytes(good)
    (d / "y.txt.enc").write_bytes(_xor(b"just text here\n" * 3, key))
    before = {p.name: p.read_bytes() for p in d.iterdir()}
    r = try_all(plain_pdf, good)
    out = breakers.decrypt_files(r, d, tmp_path / "o", ".enc")
    assert {x["status"] for x in out} == {"ok"}
    assert (tmp_path / "o" / "x.pdf").read_bytes().startswith(b"%PDF")
    assert before == {p.name: p.read_bytes() for p in d.iterdir()}
    with pytest.raises(ValueError):
        breakers.decrypt_files(r, d, d)


def test_to_dict():
    r = try_all(PLAIN, _xor(PLAIN, b"ab"))
    assert BreakResult.to_dict(r)["key"] == "6162"
