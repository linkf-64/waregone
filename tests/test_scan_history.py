"""Exercise history and worker limits through the desktop app."""
import csv
import json

from test_gui_app import isolated_home, make_window, qapp, wait_for  # noqa: F401

from waregone.gui import dialogs
from waregone.gui.pages.history import ScanHistory
from waregone.gui.settings import HISTORY_LIMIT, Settings
from waregone.rust_engine import HybridScan


def test_legacy_history_cap_and_pause(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"last_scan": {"result": "Earlier scan"}}))
    settings = Settings(path)
    assert settings.history() == [{"result": "Earlier scan"}]
    for i in range(HISTORY_LIMIT + 1):
        settings.set("last_scan", {"started_at": str(i), "scanned": i})
    rows = Settings(path).history()
    assert len(rows) == HISTORY_LIMIT
    assert rows[0]["scanned"] == HISTORY_LIMIT and rows[-1]["scanned"] == 1
    assert settings.change_history(keep=False)
    settings.set("last_scan", {"result": "Cancelled"})
    assert Settings(path).history() == rows


def test_retry_export_clear_and_restart(tmp_path, monkeypatch):
    window = make_window(tmp_path)
    missing = tmp_path / "private-name"
    window.scan.start_scan([missing])
    wait_for(lambda: not window.scan.busy)
    assert window.settings.history()[0]["errors"] == 1
    missing.write_text("hello")
    window.scan.retry_btn.click()
    wait_for(lambda: not window.scan.busy)
    history = ScanHistory(Settings(window.settings.path))
    assert history.table.rowCount() == 1
    dest = tmp_path / "history.csv"
    monkeypatch.setattr(dialogs, "save_file", lambda *args: str(dest))
    history.export_btn.click()
    with dest.open(encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    assert len(rows) == 1 and rows[0]["Errors"] == "0" and rows[0]["Files"] == "1"
    assert missing.name not in dest.read_text(encoding="utf-8")
    monkeypatch.setattr(dialogs, "confirm", lambda *args: False)
    history.clear_btn.click()
    assert history.table.rowCount() == 1
    monkeypatch.setattr(dialogs, "confirm", lambda *args: True)
    history.clear_btn.click()
    assert not history.export_btn.isEnabled()
    assert not Settings(window.settings.path).history()
    assert Settings(window.settings.path).get("last_scan") is None
    history.close()
    window.close()


def test_rust_job_setting(tmp_path):
    window = make_window(tmp_path)
    page = window.settings_page
    assert page.jobs.value() == 0
    page.jobs.setValue(1)
    page.save_btn.click()
    jobs = Settings(window.settings.path).rust_jobs
    assert jobs == 1
    cmd = HybridScan(wg=tmp_path / "wg", jobs=jobs).command([tmp_path])
    assert cmd[cmd.index("--jobs") + 1] == "1"
    page.engine.setCurrentIndex(page.engine.findData("python"))
    assert not page.jobs.isEnabled()
    window.close()


def test_history_write_failure_and_invalid_preference(tmp_path, monkeypatch):
    path = tmp_path / "gui.json"
    path.write_text(json.dumps({"last_scan": {"scanned": 2}, "keep_history": "false"}))
    settings = Settings(path)
    history = ScanHistory(settings)
    assert not history.keep.isChecked()
    errors = []
    monkeypatch.setattr(settings, "save", lambda: False)
    monkeypatch.setattr(dialogs, "confirm", lambda *args: True)
    monkeypatch.setattr(dialogs, "error", lambda *args: errors.append(args[-1]))
    history.keep.click()
    history.clear_btn.click()
    assert not history.keep.isChecked() and len(errors) == 2
    assert history.table.rowCount() == 1 and settings.history() == Settings(path).history()
    history.close()
