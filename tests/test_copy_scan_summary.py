"""Check the summary button with an isolated clipboard and harmless files."""
from threading import Event
from types import SimpleNamespace

from test_gui_app import isolated_home, make_window, qapp, wait_for  # noqa: F401

from waregone import __version__
from waregone.gui.pages import scan
from waregone.scanner import Finding, Scanner


def test_copy_summary_omits_file_and_error_details(tmp_path, monkeypatch):
    copied = []
    clipboard = SimpleNamespace(setText=copied.append)
    monkeypatch.setattr(scan, "QGuiApplication", SimpleNamespace(clipboard=lambda: clipboard))

    release = Event()
    release.set()

    def results(self, root, **kwargs):
        assert release.wait(3)
        self.rule_errors.append("private-rule")
        yield Finding("private-file", "private-hash", verdict="suspicious", reasons=["private-reason"])
        item = Finding("private-partial", "")
        item.not_checked("private-check")
        yield item
        yield Finding("private-error", "", verdict="error", reasons=["private-detail"])

    monkeypatch.setattr(Scanner, "scan", results)
    window = make_window(tmp_path)
    window.settings.set("scan_engine", "python")
    page = window.scan
    assert not page.summary_btn.isEnabled()
    page.start_scan([tmp_path / "private-target"])
    assert not page.summary_btn.isEnabled()
    wait_for(lambda: not page.busy)
    page.search.setText("hide everything")
    page.summary_btn.click()
    text = copied.pop()
    assert "private" not in text and str(tmp_path) not in text
    assert f"Waregone {__version__}" in text and "UTC" in text
    assert "Status: Incomplete" in text and "Engine: Python" in text
    for line in ("Files scanned: 3", "Threats: 1", "Partly checked: 1", "Errors: 1", "Rule errors: 1"):
        assert line in text.splitlines()
    assert page.summary_btn.text() == "Copied"
    release.clear()
    page.start_scan([tmp_path])
    assert page.summary_btn.text() == "Copy summary"
    page.cancel()
    release.set()
    wait_for(lambda: not page.busy)
    page.summary_btn.click()
    assert "Status: Cancelled" in copied.pop()
    window.close()
