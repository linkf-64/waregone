"""Regression tests for the scan, recovery and signature handoff."""
import json
import time

import pytest

from test_gui_app import isolated_home, make_window, qapp, wait_for  # noqa: F401
from waregone.detect import updates
from waregone.gui.pages.dashboard import signature_info
from waregone.scanner import EICAR, Finding, Scanner


@pytest.mark.parametrize("engine", ["python", "auto"])
def test_retry_keeps_threat_and_report(tmp_path, engine):
    w = make_window(tmp_path)
    w.settings.set("scan_engine", engine)
    flagged, missing = tmp_path / "flagged", tmp_path / "missing"
    flagged.write_bytes(EICAR)
    assert w.scan.start_scan([flagged, missing])
    wait_for(lambda: not w.scan.busy)
    assert w.dashboard.v_scan.text() == "Scan incomplete"
    assert w.scan.summary["threats"] == 1
    assert w.scan.retry_btn.isEnabled()
    missing.write_text("hello")
    w.scan.threshold.setValue(150)
    assert w.scan.retry_errors()
    wait_for(lambda: not w.scan.busy)
    assert w.scan.summary["complete"]
    assert not w.scan.retry_btn.isEnabled()
    report = tmp_path / "report.json"
    assert w.scan.export_json(str(report), full=True)
    data = json.loads(report.read_text())
    assert data["threshold"] == 50
    assert data["targets"] == [str(flagged), str(missing)]
    assert data["status"] == "complete"
    assert data["started_at"] <= data["ended_at"]
    assert data["counts"] == dict(scanned=2, threats=1, clean=1, errors=0, partial=0)
    assert data["findings"][0]["path"] == str(flagged)
    assert w.scan.export_json(str(report))
    assert json.loads(report.read_text()) == data["findings"]
    w.close()


def test_partial_results_and_legacy_dashboard(tmp_path, monkeypatch):
    w = make_window(tmp_path)
    w.settings.set("last_scan", {"result": "Previous", "scanned": 5})
    w.refresh_dashboard()
    assert w.dashboard.v_scan.text() == "Previous"
    w.settings.set("scan_engine", "python")

    def partial(self, root, **kwargs):
        self.rule_errors.append("Example rule error")
        for index in range(120):
            item = Finding(str(index), "")
            item.not_checked("Check unavailable")
            yield item

    monkeypatch.setattr(Scanner, "scan", partial)
    w.scan.start_scan([tmp_path])
    wait_for(lambda: not w.scan.busy)
    assert w.scan.table.rowCount() == 100
    assert w.scan.table.item(0, 4).text() == "Partly checked"
    w.scan.filter.setCurrentText("Partly checked")
    assert not w.scan.table.isRowHidden(0)
    assert "Scan incomplete" in w.scan.status.text()
    assert w.settings.get("last_scan")["partial"] == 120
    assert "120 partial" in w.dashboard.d_scan.text()
    report = tmp_path / "report.json"
    w.scan.export_json(str(report), full=True)
    data = json.loads(report.read_text())
    assert data["partial_rows_omitted"] == 20
    assert data["rule_errors"] == ["Example rule error"]
    w.close()


def test_signature_counts_and_failed_update(tmp_path, monkeypatch):
    before = len(Scanner(clamav=False).bad_hashes)
    payload = "".join(f"{i:064x}\n" for i in range(1000)).encode()
    monkeypatch.setattr(updates, "_download", lambda url: payload)
    source = ["https://example.invalid/list"]
    updates.update_signatures(sources=source)
    assert signature_info()[0].startswith(f"{before + 1000} hashes")
    dest = updates.user_signature_dir()
    good = updates.update_status(dest)["success"]

    def offline(url):
        raise updates.UpdateError("offline")

    monkeypatch.setattr(updates, "_download", offline)
    monkeypatch.setattr(updates.time, "time", lambda: good + 8 * 86400)
    updates.update_signatures(sources=source)
    assert updates.update_status(dest)["success"] == good
    detail = signature_info()[1]
    assert "offline" in detail and "overdue" in detail


def test_cancel_between_files(tmp_path):
    from waregone import ransomware
    from waregone.recovery import breakers, snapshots

    source = tmp_path / "source"
    source.mkdir()
    for name in ("a", "b", "c"):
        (source / name).write_bytes(b"test" * 10)
    snap = snapshots.Snapshot("1", "btrfs", "", str(source))
    out = tmp_path / "copy"
    files = snapshots.restore_from_snapshot(snap, ".", out, cancelled=lambda: any(out.iterdir()))
    assert len(files) == 1
    out = tmp_path / "basic"
    assert len(ransomware.decrypt_folder(b"x", source, out, cancelled=lambda: any(out.iterdir()))) == 1
    result = breakers.try_all(b"A" * 100, b"B" * 100)
    out = tmp_path / "advanced"
    assert len(breakers.decrypt_files(result, source, out, cancelled=lambda: any(out.iterdir()))) == 1


def test_salvage_cancel_has_one_final_status(tmp_path, monkeypatch):
    from types import SimpleNamespace

    w = make_window(tmp_path)
    page = w.recovery
    source = tmp_path / "source"
    source.mkdir()
    for name in ("one", "two", "three"):
        (source / name).write_bytes(b"test")
    out = tmp_path / "saved"
    page.enc_edit.setText(str(source))
    page.out_edit.setText(str(out))

    def salvage(path, sub):
        wait_until = time.monotonic() + 3
        while page._worker is None and time.monotonic() < wait_until:
            time.sleep(0.001)
        page._worker.cancel()
        return SimpleNamespace(recovered_bytes=4, total_bytes=4, method="test")

    monkeypatch.setattr(page._api.salvage, "salvage_file", salvage)
    assert page.salvage()
    wait_for(lambda: page._worker is None)
    log = page.log.toPlainText()
    assert "Processed 1 file" in log and str(out) in log
    assert log.endswith("Cancelled.") and "Done." not in log
    w.close()


def test_cancelled_retry_preserves_pending_paths(tmp_path):
    w = make_window(tmp_path)
    w.settings.set("scan_engine", "python")
    files = [tmp_path / str(i) for i in range(3)]
    w.scan.start_scan(files)
    wait_for(lambda: not w.scan.busy)
    assert len(w.scan.summary["errors"]) == 3
    assert w.scan.retry_errors()
    w.scan.cancel()
    wait_for(lambda: not w.scan.busy)
    assert set(w.scan.summary["retry_paths"]) == set(map(str, files))
    report = tmp_path / "cancelled.json"
    assert w.scan.export_json(str(report), full=True)
    assert json.loads(report.read_text())["status"] == "cancelled"
    assert w.dashboard.v_scan.text() == "Cancelled"
    for path in files:
        path.write_text("ok")
    assert w.scan.retry_errors()
    wait_for(lambda: not w.scan.busy)
    assert w.scan.summary["complete"] and w.scan.summary["clean"] == 3
    w.close()


def test_export_write_failure_keeps_previous_report(tmp_path, monkeypatch):
    from waregone.gui import dialogs

    w = make_window(tmp_path)
    target = tmp_path / "report.json"
    target.write_text("previous")
    errors = []
    monkeypatch.setattr(dialogs, "error", lambda parent, title, message: errors.append(message))

    def fail(data, stream, **kwargs):
        stream.write("[")
        raise OSError("disk full")

    monkeypatch.setattr(json, "dump", fail)
    assert not w.scan.export_json(str(target))
    assert target.read_text() == "previous"
    assert errors == ["disk full"]
    w.close()


@pytest.mark.parametrize("verdict,label,symbol", [
    ("clean", "No malware detected", "✓"),
    ("suspicious", "Potential threat", "−"),
    ("malicious", "Malware detected", "⚠︎"),
])
def test_dashboard_verdict_survives_restart(tmp_path, monkeypatch, verdict, label, symbol):
    w = make_window(tmp_path)
    assert w.dashboard.scan_verdict.text() == "No conclusive scan result"
    w.settings.set("scan_engine", "python")
    monkeypatch.setattr(Scanner, "scan", lambda *args, **kwargs: iter([
        Finding("example.txt", "", verdict=verdict)
    ]))
    assert w.scan.start_scan([tmp_path])
    wait_for(lambda: not w.scan.busy)
    assert w.dashboard.scan_verdict.text() == label
    w.close()
    reopened = make_window(tmp_path)
    assert reopened.dashboard.scan_icon.text() == symbol
    assert reopened.dashboard.scan_verdict.text() == label
    reopened.close()
