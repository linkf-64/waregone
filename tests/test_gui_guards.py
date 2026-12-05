"""Tests for Qt-free GUI helpers."""
from waregone.gui.guards import is_web_url, validate_output_dir
from waregone.gui.settings import Settings


def test_output_guard(tmp_path):
    enc = tmp_path / "enc"
    enc.mkdir()
    assert validate_output_dir(enc, enc)
    assert validate_output_dir(enc, enc / "sub")
    assert validate_output_dir(enc, tmp_path)  # parent contains the encrypted folder
    assert validate_output_dir(enc, enc / ".." / "enc")
    assert validate_output_dir(enc, "")
    assert validate_output_dir(enc, tmp_path / "out") is None
    f = tmp_path / "file"
    f.write_text("x")
    assert validate_output_dir(enc, f)


def test_only_web_urls():
    assert is_web_url("https://example.org")
    assert not is_web_url("javascript:alert(1)")
    assert not is_web_url("file:///etc/passwd")


def test_settings_roundtrip_and_bad_file(tmp_path):
    p = tmp_path / "gui.json"
    p.write_text("{not json")
    s = Settings(p)
    assert s.get("threshold") == 50
    s.set("threshold", 10)
    assert Settings(p).get("threshold") == 10
