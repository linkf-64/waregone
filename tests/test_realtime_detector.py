"""Unit tests for the mass-encryption detector (no watchdog needed)."""
import os

import pytest

from waregone.realtime.detector import MassEncryptionDetector
from waregone.realtime.magic import magic_matches, shannon_entropy


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))


def _make(tmp_path, n, ext, data):
    out = []
    for i in range(n):
        p = tmp_path / f"f{i}{ext}"
        p.write_bytes(data() if callable(data) else data)
        out.append(str(p))
    return out


def test_entropy_and_magic():
    assert shannon_entropy(b"a" * 1000) == 0.0
    assert shannon_entropy(os.urandom(8192)) > 7.9
    assert magic_matches(".docx", b"PK\x03\x04xx") is True
    assert magic_matches(".pdf", b"\x00\x01") is False
    assert magic_matches(".unknownext", b"x") is None


def test_in_place_encryption_triggers(tmp_path):
    det = MassEncryptionDetector()
    for p in _make(tmp_path, 12, ".docx", lambda: os.urandom(4096)):
        det.note_modified(p, 0.0)
        assert det.inspect_content(p, 0.0)
    trig = det.evaluate(1.0)
    assert trig and "high-entropy" in trig.detail
    assert det.evaluate(2.0) is None  # cooldown: one alert per burst


def test_mass_rename_to_unknown_extension_triggers(tmp_path):
    det = MassEncryptionDetector()
    for i in range(25):
        det.note_rename(str(tmp_path / f"a{i}.docx"), str(tmp_path / f"a{i}.docx.zzlock"), 0.0)
    trig = det.evaluate(1.0)
    assert trig and ".zzlock" in trig.detail


def test_ransom_note_adds_score(tmp_path):
    det = MassEncryptionDetector()
    note = tmp_path / "HOW_TO_DECRYPT.txt"
    note.write_text("Your files are encrypted. Send bitcoin to this wallet to decrypt.")
    det.note_created(str(note), 0.0)
    det.inspect_content(str(note), 0.0)
    for p in _make(tmp_path, 6, ".pdf", lambda: os.urandom(4096)):
        det.inspect_content(p, 0.0)
    trig = det.evaluate(1.0)
    assert trig and "ransom-note" in trig.detail


def test_plain_readme_is_not_a_note(tmp_path):
    det = MassEncryptionDetector()
    r = tmp_path / "README.txt"
    r.write_text("Install with pip. Run the tests.")
    det.note_created(str(r), 0.0)
    det.inspect_content(str(r), 0.0)
    assert det.evaluate(1.0) is None


def test_normal_activity_does_not_trigger(tmp_path):
    det = MassEncryptionDetector()
    # many text edits
    for p in _make(tmp_path, 200, ".txt", b"hello world " * 200):
        det.note_modified(p, 0.0)
        assert not det.inspect_content(p, 0.0)
    # valid zip/docx/png/jpg with correct magic but random body (compressed data)
    for ext, magic in ((".zip", b"PK\x03\x04"), (".docx", b"PK\x03\x04"),
                       (".png", b"\x89PNG"), (".jpg", b"\xff\xd8\xff")):
        for p in _make(tmp_path / ".", 30, ext, lambda m=magic: m + os.urandom(4096)):
            det.note_modified(p, 0.0)
            assert not det.inspect_content(p, 0.0)
    # downloads finishing: .crdownload / .part -> .zip
    for i in range(50):
        det.note_rename(str(tmp_path / f"d{i}.crdownload"), str(tmp_path / f"d{i}.zip"), 0.0)
        det.note_rename(str(tmp_path / f"e{i}.docx"), str(tmp_path / f"e{i}.docx.bak"), 0.0)
    assert det.evaluate(1.0) is None


def test_window_expires(tmp_path):
    det = MassEncryptionDetector(window=10)
    for p in _make(tmp_path, 8, ".docx", lambda: os.urandom(4096)):
        det.inspect_content(p, 0.0)
    assert det.evaluate(60.0) is None  # all events are too old
