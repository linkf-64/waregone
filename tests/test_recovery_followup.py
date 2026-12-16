"""Recovery outcomes and export, with harmless files only."""
from test_gui_app import isolated_home, make_window, qapp, wait_for  # noqa: F401

from waregone.gui import dialogs
from waregone.gui.pages.recovery import _decryption_result
from waregone.recovery import snapshots
from waregone.recovery.salvage import SalvageResult


def test_mixed_salvage_and_log_export(tmp_path, monkeypatch):
    w = make_window(tmp_path)
    page = w.recovery
    source = tmp_path / "source"
    source.mkdir()
    for name in ("bad", "empty", "ranges", "saved"):
        (source / name).write_text("original")
    page.enc_edit.setText(str(source))
    page.out_edit.setText(str(tmp_path / "out"))

    def salvage(path, dest):
        if path.name == "bad":
            raise OSError("test read error")
        if path.name == "empty":
            return SalvageResult(0, 0, None, "none")
        if path.name == "ranges":
            return SalvageResult(5, 10, "file.json", "intact_ranges")
        return SalvageResult(6, 10, "file.txt", "text_regions")

    monkeypatch.setattr(page._api.salvage, "salvage_file", salvage)
    assert not page.save_log_btn.isEnabled()
    assert page.salvage()
    wait_for(lambda: page._worker is None)
    log = page.log.toPlainText()
    assert "test read error" in log and "6/10" in log
    assert "Files with recovered data: 1. Reports only: 1. No data: 1. Failed: 1." in log
    assert log.endswith("Recovery incomplete.")
    assert page.save_log_btn.isEnabled()
    dest = tmp_path / "recovery.txt"
    monkeypatch.setattr(dialogs, "save_file", lambda *args: str(dest))
    page.save_log_btn.click()
    saved = dest.read_text(encoding="utf-8")
    assert "5,000 lines" in saved and log in saved
    dest = source / "saved"
    errors = []
    monkeypatch.setattr(dialogs, "error", lambda parent, title, msg: errors.append(msg))
    assert not page.save_log()
    assert errors and dest.read_text() == "original"
    w.close()


def test_snapshot_copy_error_preserves_originals(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    for name in ("a", "b"):
        (root / name).write_bytes(b"original")
    snap = snapshots.Snapshot("1", "btrfs", "", str(root))
    out = tmp_path / "out"
    out.mkdir()
    (out / "b").write_bytes(b"earlier")
    real_copy = snapshots.shutil.copyfileobj

    def copy(src, dst):
        if src.name.endswith("a"):
            dst.write(b"part")
            raise OSError("simulated failure")
        real_copy(src, dst)

    monkeypatch.setattr(snapshots.shutil, "copyfileobj", copy)
    issues = []
    files = snapshots.restore_with_report(snap, ".", out, cancelled=lambda: False, on_issue=issues.append)
    assert len(issues) == 1 and "simulated failure" in issues[0]
    assert files == [out / "b.1"]
    assert (out / "b").read_bytes() == b"earlier"
    assert (out / "b.1").read_bytes() == b"original"
    assert not (out / "a").exists()
    assert (root / "a").read_bytes() == b"original"


def test_decryption_result_includes_partial_and_errors(tmp_path):
    lines, status = _decryption_result([
        {"file": "one", "status": "partial"},
        {"file": "two", "status": "error", "error": "disk full"},
        {"file": "three", "status": "skipped"},
    ], tmp_path)
    assert "Saved 1/3" in lines[0]
    assert "partial: 1" in lines[1] and "skipped: 1" in lines[1]
    assert any("disk full" in line for line in lines)
    assert status == "Recovery incomplete."
    assert _decryption_result([], tmp_path)[1] == "No files recovered."
