"""Scan table, report and retry regression tests with harmless synthetic results."""
import json

from test_gui_app import isolated_home, make_window, qapp, wait_for  # noqa: F401

from waregone.scanner import Finding, Scanner


def test_search_matches_paths_reasons_and_partial_checks(tmp_path, monkeypatch):
    def results(self, root, **kwargs):
        yield Finding("Folder/Report.txt", "", verdict="suspicious", reasons=["Review needed"])
        partial = Finding("Folder/notes.txt", "")
        partial.not_checked("Review unavailable")
        yield partial
        yield Finding("other.txt", "", verdict="error", reasons=["Permission denied"])

    monkeypatch.setattr(Scanner, "scan", results)
    w = make_window(tmp_path)
    w.settings.set("scan_engine", "python")
    page = w.scan
    page.start_scan([tmp_path])
    wait_for(lambda: not page.busy)
    assert page.match_count.text() == "3 of 3 rows"
    page.table.selectRow(2)
    page.search.setText(" REPORT ")
    assert page.match_count.text() == "1 of 3 rows"
    assert not page.table.isRowHidden(0)
    assert not page._selected_rows()
    page.search.setText("review")
    assert page.match_count.text() == "2 of 3 rows"
    page.filter.setCurrentText("Partly checked")
    assert page.match_count.text() == "1 of 3 rows"
    assert not page.table.isRowHidden(1)
    page.filter.setCurrentText("error")
    assert page.match_count.text() == "0 of 3 rows"
    page.search.clear()
    assert page.match_count.text() == "1 of 3 rows"
    dest = tmp_path / "report.json"
    assert page.export_json(str(dest), full=True)
    assert len(json.loads(dest.read_text())["findings"]) == 3
    page.search.setText("old search")
    page.start_scan([tmp_path])
    wait_for(lambda: not page.busy)
    assert page.match_count.text() == "3 of 3 rows"
    assert not page.search.text() and page.filter.currentText() == "All"
    w.close()


def test_overflow_export_and_retry_rollback(tmp_path, monkeypatch):
    def results(self, root, **kwargs):
        for index in range(105):
            item = Finding(f"{root.name}-{index}", "")
            item.not_checked("omitted" + "x" * 220000 if index >= 100 else "incomplete")
            yield item
        if root.name == "first":
            yield Finding("retry", "", verdict="error", reasons=["missing"])
        else:
            raise RuntimeError("retry failed")

    monkeypatch.setattr(Scanner, "scan", results)
    w = make_window(tmp_path)
    w.settings.set("scan_engine", "python")
    page = w.scan
    page.start_scan([tmp_path / "first"])
    wait_for(lambda: not page.busy)
    assert page.table.rowCount() == 101
    dest = tmp_path / "report.json"
    assert page.export_json(str(dest))
    assert len(json.loads(dest.read_text())) == 101
    assert page.export_json(str(dest), full=True)
    original = json.loads(dest.read_text())
    assert original["partial_rows_omitted"] == 5
    assert len(original["findings"]) == 106
    assert original["findings"][-1]["path"] == "first-104"
    assert page.retry_errors()
    wait_for(lambda: not page.busy)
    assert "retry failed" in page.status.text()
    assert page.export_json(str(dest), full=True)
    assert json.loads(dest.read_text()) == original
    assert page.match_count.text() == "101 of 101 rows"
    monkeypatch.setattr(Scanner, "scan", lambda *a, **k: iter(()))
    page.start_scan([tmp_path])
    wait_for(lambda: not page.busy)
    assert page.export_json(str(dest), full=True)
    assert json.loads(dest.read_text())["findings"] == []
    w.close()
