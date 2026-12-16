"""Offline plan export through the recovery page."""
from test_gui_app import (install_fake_recovery, isolated_home, make_window,  # noqa: F401
                          patch_dialogs, qapp, wait_for)

from waregone.gui import dialogs
from waregone.gui.pages import recovery


def test_export_current_plan_only(tmp_path, monkeypatch):
    install_fake_recovery(monkeypatch, [])
    calls = patch_dialogs(monkeypatch)
    window = make_window(tmp_path)
    page = window.recovery
    folder = tmp_path / "résumé"
    folder.mkdir()
    page.enc_edit.setText(str(folder))
    page.log.appendPlainText("Previous recovery log")
    assert not page.save_plan_btn.isEnabled()
    assert page.analyze()
    assert not page.save_plan_btn.isEnabled()
    wait_for(lambda: page._worker is None)
    assert page.save_plan_btn.isEnabled()
    report = tmp_path / "analysis.txt"
    monkeypatch.setattr(dialogs, "save_file", lambda *args: str(report))
    page.save_plan_btn.click()
    text = report.read_text(encoding="utf-8")
    assert str(folder) in text and "FakeLock" in text and "btrfs" in text
    assert "Isolate the machine." in text and "https://example.org/tool" in text
    assert "javascript:" not in text and "Previous recovery log" not in text
    report.write_text("keep")
    assert not page.save_analysis()
    assert report.read_text() == "keep" and "already exists" in calls["error"][-1]
    report = folder / "inside.txt"
    assert not page.save_analysis() and not report.exists()
    page.enc_edit.setText(str(tmp_path))
    assert not page.save_plan_btn.isEnabled() and not page.save_analysis()
    assert not page.snap_combo.count() and "FakeLock" not in page.report.toPlainText()
    window.close()


def test_failed_reanalysis_discards_old_result(tmp_path, monkeypatch):
    window = make_window(tmp_path)
    page = window.recovery
    page._api = None
    page.enc_edit.setText(str(tmp_path))
    assert page.analyze()
    wait_for(lambda: page._worker is None)
    assert page.save_plan_btn.isEnabled()

    def fail(*args):
        raise OSError("test failure")

    monkeypatch.setattr(recovery, "analyze_folder", fail)
    assert page.analyze()
    wait_for(lambda: page._worker is None)
    assert "test failure" in page.report.toPlainText()
    assert not page.save_plan_btn.isEnabled() and not page.save_analysis()
    window.close()
