"""Offline checks for signature updates and their saved outcomes."""
import json
from pathlib import Path

import pytest

from waregone.detect import updates


@pytest.fixture
def feeds(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path))
    data = {}
    monkeypatch.setattr(updates, "_download", data.__getitem__)
    monkeypatch.setattr(updates, "check_rule_file",
                        lambda path: "invalid" if path.read_bytes() == b"bad" else None)
    return data


def test_partial_update_retains_failed_source(feeds):
    a, b = "https://example.invalid/a.yar", "https://example.invalid/b.yar"
    feeds.update({a: b"original", b: b"previous"})
    assert updates.update_signatures(sources=[a, b])["outcome"] == "success"
    dest = updates.user_signature_dir()
    good = updates.update_status(dest)["success"]
    feeds.update({a: b"bad", b: b"replacement"})
    result = updates.update_signatures(sources=[a, b])
    assert result["outcome"] == "partial"
    assert {f.read_bytes() for f in (dest / "rules").glob("*.yar")} == {b"original", b"replacement"}
    assert updates.update_status(dest)["success"] == good


def test_failed_update_keeps_cached_hashes(feeds):
    url = "https://example.invalid/list"
    feeds[url] = b"1" * 64
    updates.update_signatures(sources=[url])
    feeds[url] = b""
    result = updates.update_signatures(sources=[url])
    assert result["outcome"] == "failed"
    assert result["hashes"] == 1


def test_empty_driver_source_is_not_success(feeds):
    url = "https://example.invalid/drivers"
    feeds[url] = b'[{"KnownVulnerableSamples": ["invalid"]}]'
    result = updates.update_signatures(sources=["drivers:" + url])
    assert result["outcome"] == "failed"
    assert updates.update_status(updates.user_signature_dir())["success"] is None


def test_failed_rule_swap_restores_previous_set(feeds, monkeypatch):
    url = "https://example.invalid/a.yar"
    feeds[url] = b"original"
    updates.update_signatures(sources=[url])
    replace = updates.os.replace

    def fail_swap(src, dest):
        if Path(src).name == "rules.new":
            raise OSError("cannot swap")
        replace(src, dest)

    monkeypatch.setattr(updates.os, "replace", fail_swap)
    feeds[url] = b"replacement"
    with pytest.raises(OSError, match="cannot swap"):
        updates.update_signatures(sources=[url])
    dest = updates.user_signature_dir()
    assert next((dest / "rules").glob("*.yar")).read_bytes() == b"original"
    assert updates.update_status(dest)["outcome"] == "failed"


def test_last_update_details_after_restart(feeds, tmp_path):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from waregone.gui.pages.settings_page import SettingsPage
    from waregone.gui.settings import Settings

    app = QApplication.instance() or QApplication([])
    folder = updates.user_signature_dir()
    folder.mkdir()
    saved = folder / "update.json"
    saved.write_text(json.dumps({"outcome": "partial", "success": 1700000000, "attempt": 1750000000,
                                 "errors": ["one", "two"]}))
    page = SettingsPage(Settings(tmp_path / "gui.json"))
    page.details_btn.click()
    text = page.update_log.toPlainText()
    assert "Partial update" in text and "Last attempt: 2025" in text and "Last success: 2023" in text
    assert "Error: one" in text and "Error: two" in text
    saved.write_text("{")
    page.details_btn.click()
    assert "No update record" in page.update_log.toPlainText()
    page.close()
    app.processEvents()
