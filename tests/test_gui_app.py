"""Offscreen tests of the desktop GUI (no pytest-qt)."""
import os
import sys
import threading
import time
import types
from dataclasses import dataclass
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from waregone.scanner import EICAR  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch, qapp):
    home = tmp_path / "wghome"
    monkeypatch.setenv("WAREGONE_HOME", str(home))
    # No real dialogs: any unpatched dialog fails the test instead of blocking.
    from waregone.gui import dialogs

    def boom(*a, **k):
        raise AssertionError("unexpected dialog")

    for name in ("confirm", "info", "error", "choose_dir", "choose_files", "choose_file", "save_file"):
        monkeypatch.setattr(dialogs, name, boom)
    return home


def wait_for(cond, timeout=15.0):
    """Run the Qt event loop until cond() is true or the timeout expires."""
    loop = QEventLoop()
    timer = QTimer()
    timer.setInterval(20)
    deadline = time.monotonic() + timeout

    def tick():
        if cond() or time.monotonic() > deadline:
            loop.quit()

    timer.timeout.connect(tick)
    timer.start()
    tick()
    if not cond():
        loop.exec()
    timer.stop()
    assert cond(), "timed out waiting for condition"


def make_window(tmp_path):
    from waregone.gui.mainwindow import MainWindow
    from waregone.gui.settings import Settings

    st = Settings(tmp_path / "gui.json")
    st.set("vault", str(tmp_path / "vault"))
    return MainWindow(st)


def patch_dialogs(monkeypatch, confirm=True):
    from waregone.gui import dialogs

    calls = {"confirm": [], "error": [], "info": []}
    monkeypatch.setattr(dialogs, "confirm", lambda p, t, x: calls["confirm"].append(t) or confirm)
    monkeypatch.setattr(dialogs, "error", lambda p, t, x: calls["error"].append(x))
    monkeypatch.setattr(dialogs, "info", lambda p, t, x: calls["info"].append(x))
    return calls


def block_modules(monkeypatch):
    for m in ("waregone.realtime", "waregone.recovery"):
        monkeypatch.setitem(sys.modules, m, None)  # makes the import raise ImportError


# ---------------------------------------------------------------- window and pages

def test_window_builds_and_every_page_opens(tmp_path):
    w = make_window(tmp_path)
    for i in range(len(w.pages)):
        w.show_page(i)
        assert w.stack.currentIndex() == i
    from waregone.gui.mainwindow import PAGE_NAMES
    assert w.nav.count() == len(PAGE_NAMES) == 9
    w.close()


def test_dashboard_shows_state(tmp_path):
    w = make_window(tmp_path)
    assert w.dashboard.v_scan.text() == "Never"
    assert "0 item" in w.dashboard.v_quar.text()
    assert "hashes" in w.dashboard.v_sig.text()
    w.close()


# ---------------------------------------------------------------- scan, quarantine

def scan_eicar(w, tmp_path):
    target = tmp_path / "docs"
    target.mkdir()
    (target / "eicar.com").write_bytes(EICAR)
    (target / "notes.txt").write_text("hello")
    w.scan.start_scan([target])
    wait_for(lambda: not w.scan.busy)
    return target


@pytest.mark.parametrize("engine", ["python", "auto"])
def test_scan_counts_unreadable_file_as_error(tmp_path, engine):
    target = tmp_path / "docs"
    target.mkdir()
    (target / "notes.txt").write_text("hello")
    locked = target / "locked.txt"
    locked.write_text("x")
    locked.chmod(0)
    if os.access(locked, os.R_OK):
        pytest.skip("file modes do not stop reads here (Windows or root)")
    w = make_window(tmp_path)
    w.settings.set("scan_engine", engine)
    got = []
    w.scan.scan_finished.connect(got.append)
    w.scan.start_scan([target])
    wait_for(lambda: not w.scan.busy)
    assert len(got[0]["errors"]) == 1 and "locked.txt" in got[0]["errors"][0]
    assert got[0]["threats"] == 0
    assert "Errors: 1." in w.scan.status.text()
    assert "locked.txt" in w.scan.status.toolTip()
    w.close()


def test_scan_worker_finds_eicar(tmp_path):
    w = make_window(tmp_path)
    scan_eicar(w, tmp_path)
    assert w.scan.table.rowCount() == 1
    assert w.scan.table.item(0, 0).text() == "malicious"
    assert "eicar.com" in w.scan.table.item(0, 2).text()
    assert "Files scanned: 2" in w.scan.status.text()
    assert w.settings.get("last_scan")["threats"] == 1
    # filter hides the row
    w.scan.filter.setCurrentText("suspicious")
    assert w.scan.table.isRowHidden(0)
    w.scan.filter.setCurrentText("All")
    # export
    out = tmp_path / "r.json"
    assert w.scan.export_json(str(out))
    assert "eicar.com" in out.read_text()
    w.close()


def test_scan_cancel(tmp_path):
    w = make_window(tmp_path)
    d = tmp_path / "many"
    d.mkdir()
    for i in range(300):
        (d / f"f{i}.txt").write_text("x" * 100)
    assert w.scan.start_scan([d])
    w.scan.cancel()
    wait_for(lambda: not w.scan.busy)
    assert w.scan.start_btn.isEnabled()
    w.close()


def test_quarantine_then_restore_through_pages(tmp_path, monkeypatch):
    calls = patch_dialogs(monkeypatch, True)
    w = make_window(tmp_path)
    target = scan_eicar(w, tmp_path)
    w.scan.table.selectRow(0)
    w.scan.quarantine_selected()
    assert not (target / "eicar.com").exists()
    assert w.scan.table.item(0, 4).text() == "quarantined"
    w.show_page(2)
    assert w.quarantine.table.rowCount() == 1
    w.quarantine.table.selectRow(0)
    assert w.quarantine.restore_selected()
    assert (target / "eicar.com").read_bytes() == EICAR
    assert w.quarantine.table.rowCount() == 0
    assert calls["confirm"]
    w.close()


def test_restore_over_existing_asks_and_keeps_old(tmp_path, monkeypatch):
    calls = patch_dialogs(monkeypatch, True)
    w = make_window(tmp_path)
    target = scan_eicar(w, tmp_path)
    w.scan.table.selectRow(0)
    w.scan.quarantine_selected()
    (target / "eicar.com").write_text("other")
    w.show_page(2)
    w.quarantine.table.selectRow(0)
    n = len(calls["confirm"])
    assert w.quarantine.restore_selected()
    assert len(calls["confirm"]) == n + 2  # restore + overwrite question
    assert (target / "eicar.com").read_bytes() == EICAR
    assert any(p.name.startswith("eicar.com.waregone-old") for p in target.iterdir())
    w.close()


def test_delete_needs_confirmation(tmp_path, monkeypatch):
    patch_dialogs(monkeypatch, False)
    w = make_window(tmp_path)
    scan_eicar(w, tmp_path)
    w.scan.table.selectRow(0)
    w.scan.quarantine_selected()  # declined: nothing happens
    assert w.scan.table.item(0, 4).text() == ""
    patch_dialogs(monkeypatch, True)
    w.scan.quarantine_selected()
    w.show_page(2)
    w.quarantine.table.selectRow(0)
    patch_dialogs(monkeypatch, False)
    assert not w.quarantine.delete_selected()
    assert w.quarantine.table.rowCount() == 1
    patch_dialogs(monkeypatch, True)
    assert w.quarantine.delete_selected()
    assert w.quarantine.table.rowCount() == 0
    w.close()


# ---------------------------------------------------------------- real-time

@dataclass
class FakeEvent:
    kind: str
    path: str
    detail: str
    time: float
    pid: int | None = None
    process: str | None = None
    action: str = "alerted"


def install_fake_realtime(monkeypatch):
    mod = types.ModuleType("waregone.realtime")
    created = []

    class Monitor:
        def __init__(self, paths, on_event, scanner=None, canaries=True, response="alert",
                     quarantine=None):
            self.paths, self.on_event, self.canaries = paths, on_event, canaries
            self.response, self.quarantine = response, quarantine
            self.running = False
            created.append(self)

        def start(self):
            self.running = True

        def stop(self):
            self.running = False

    mod.Monitor, mod.Event = Monitor, FakeEvent
    monkeypatch.setitem(sys.modules, "waregone.realtime", mod)
    return created


def test_realtime_not_available(tmp_path, monkeypatch):
    block_modules(monkeypatch)
    w = make_window(tmp_path)
    assert not w.realtime.available
    assert "not available" in w.realtime.unavailable_label.text()
    assert w.dashboard.v_prot.text() == "Not available"
    w.close()


def test_realtime_events_from_background_thread(tmp_path, monkeypatch):
    created = install_fake_realtime(monkeypatch)
    calls = patch_dialogs(monkeypatch, True)
    w = make_window(tmp_path)
    rt = w.realtime
    assert rt.available
    watch = tmp_path / "watch"
    watch.mkdir()
    rt.paths.addItem(str(watch))
    rt.response.setCurrentText("kill")
    rt.auto_q.setChecked(True)
    assert rt.start_protection()
    assert "Kill mode" in calls["confirm"][0]
    wait_for(lambda: rt.running and not rt.busy)
    mon = created[0]
    assert mon.response == "kill" and mon.quarantine is not None and mon.paths == [watch]
    assert w.dashboard.v_prot.text() == "On"

    def emit():
        mon.on_event(FakeEvent("malware", str(watch / "x.exe"), "EICAR", time.time(), 42, "x.exe",
                               "quarantined"))
        mon.on_event(FakeEvent("info", "", "hello", time.time()))

    t = threading.Thread(target=emit)
    t.start()
    t.join()
    wait_for(lambda: rt.event_count() == 2)
    assert rt.table.item(0, 1).text() == "malware"
    assert "x.exe (42)" in rt.table.item(0, 4).text()
    assert w.last_notification and "Malware" in w.last_notification[0]

    rt.stop_protection()
    wait_for(lambda: not rt.running and not rt.busy)
    assert not mon.running
    assert w.dashboard.v_prot.text() == "Off"
    w.close()


def test_realtime_kill_declined_does_not_start(tmp_path, monkeypatch):
    created = install_fake_realtime(monkeypatch)
    patch_dialogs(monkeypatch, False)
    w = make_window(tmp_path)
    w.realtime.paths.addItem(str(tmp_path))
    w.realtime.response.setCurrentText("kill")
    assert not w.realtime.start_protection()
    assert not created
    w.close()


def test_close_hides_to_tray_only_when_available(tmp_path, monkeypatch):
    install_fake_realtime(monkeypatch)
    w = make_window(tmp_path)
    w.realtime.paths.addItem(str(tmp_path))
    w.realtime.start_protection()
    wait_for(lambda: w.realtime.running and not w.realtime.busy)
    w.close()  # offscreen: no tray, so the window really closes and stops protection
    assert not w.realtime.running or w.tray is not None


# ---------------------------------------------------------------- recovery

def install_fake_recovery(monkeypatch, record):
    pkg = types.ModuleType("waregone.recovery")
    snaps = types.ModuleType("waregone.recovery.snapshots")
    salv = types.ModuleType("waregone.recovery.salvage")
    brk = types.ModuleType("waregone.recovery.breakers")
    dec = types.ModuleType("waregone.recovery.decryptors")

    @dataclass
    class Snapshot:
        id: str
        source: str
        created: str
        root: str

    @dataclass
    class DecryptorInfo:
        name: str
        vendor: str
        url: str
        notes: str

    @dataclass
    class RecoveryPlan:
        family_candidates: list
        snapshots: list
        salvageable: list
        breakable: object
        decryptors: list
        steps: list

    def plan(enc_dir):
        return RecoveryPlan([{"family": "FakeLock", "score": 9, "decryptor": "x"}],
                            [Snapshot("s1", "btrfs", "2024-01-01", "/")], ["a.txt"], True,
                            [DecryptorInfo("FakeTool", "Vendor", "https://example.org/tool", "n"),
                             DecryptorInfo("Evil", "V", "javascript:alert(1)", "")],
                            ["Isolate the machine."])

    def restore_from_snapshot(snap, rel_path, out_dir, *, cancelled):
        record.append(("snap", snap.id, rel_path, out_dir))
        return [Path(out_dir) / "r.txt"]

    @dataclass
    class SalvageResult:
        recovered_bytes: int
        total_bytes: int
        output: str
        method: str
        notes: str = ""

    def salvage_file(enc, out_dir):
        record.append(("salvage", enc.name, out_dir))
        return SalvageResult(5, 10, str(out_dir), "head")

    class BreakResult:
        method, key, params = "xor", b"k", {}

        def decrypt(self, data):
            return bytes(b ^ 1 for b in data)

    def try_all(original, encrypted):
        return BreakResult() if original != encrypted else None

    snaps.list_snapshots, snaps.restore_from_snapshot, snaps.Snapshot = (
        lambda p: [], restore_from_snapshot, Snapshot)
    salv.salvage_file, salv.SalvageResult = salvage_file, SalvageResult
    brk.try_all, brk.BreakResult = try_all, BreakResult
    dec.recommend, dec.DecryptorInfo = (lambda f: []), DecryptorInfo
    pkg.plan, pkg.RecoveryPlan = plan, RecoveryPlan
    for name, m in (("waregone.recovery", pkg), ("waregone.recovery.snapshots", snaps),
                    ("waregone.recovery.salvage", salv), ("waregone.recovery.breakers", brk),
                    ("waregone.recovery.decryptors", dec)):
        monkeypatch.setitem(sys.modules, name, m)


def test_recovery_not_available_uses_basic_mode(tmp_path, monkeypatch):
    block_modules(monkeypatch)
    patch_dialogs(monkeypatch)
    w = make_window(tmp_path)
    rp = w.recovery
    assert "not available" in rp.unavailable_label.text()
    assert "cannot be decrypted without" in rp.honest_label.text()
    enc = tmp_path / "enc"
    enc.mkdir()
    (enc / "photo.jpg.wncry").write_bytes(os.urandom(50))
    (enc / "@Please_Read_Me@.txt").write_text("Wana Decrypt0r")
    rp.enc_edit.setText(str(enc))
    assert rp.analyze()
    wait_for(lambda: rp.plan_result is not None and rp._worker is None)
    text = rp.report.toPlainText()
    assert "WannaCry" in text and "No More Ransom" in text
    assert not rp.salvage_btn.isEnabled()
    w.close()


def test_recovery_basic_xor_break(tmp_path, monkeypatch):
    block_modules(monkeypatch)
    patch_dialogs(monkeypatch)
    w = make_window(tmp_path)
    rp = w.recovery
    enc, out = tmp_path / "enc", tmp_path / "out"
    enc.mkdir()
    key = b"SECRET"
    plain = b"%PDF-1.4 hello hello hello hello hello hello world" * 3
    (tmp_path / "doc.pdf").write_bytes(plain)
    enc_bytes = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
    (enc / "doc.pdf.locked").write_bytes(enc_bytes)
    rp.enc_edit.setText(str(enc))
    rp.out_edit.setText(str(out))
    rp.orig_edit.setText(str(tmp_path / "doc.pdf"))
    rp.pair_edit.setText(str(enc / "doc.pdf.locked"))
    assert rp.break_crypto()
    wait_for(lambda: rp._worker is None)
    assert (out / "doc.pdf").read_bytes() == plain
    assert (enc / "doc.pdf.locked").read_bytes() == enc_bytes  # original untouched
    w.close()


def test_recovery_with_fake_module(tmp_path, monkeypatch):
    record = []
    install_fake_recovery(monkeypatch, record)
    calls = patch_dialogs(monkeypatch)
    w = make_window(tmp_path)
    rp = w.recovery
    assert rp.available and not rp.unavailable_label.isVisibleTo(rp)
    enc, out = tmp_path / "enc", tmp_path / "out"
    enc.mkdir()
    (enc / "a.txt.locked").write_bytes(b"1234")
    rp.enc_edit.setText(str(enc))
    assert rp.analyze()
    wait_for(lambda: rp.plan_result is not None and rp._worker is None)
    html = rp.report.toHtml()
    assert "FakeLock" in rp.report.toPlainText() and "btrfs" in rp.report.toPlainText()
    assert "https://example.org/tool" in html
    assert "href=\"javascript" not in html.lower()
    assert rp.snap_combo.count() == 1 and rp.snap_btn.isEnabled()

    # guard: output = encrypted folder is refused, nothing runs
    rp.out_edit.setText(str(enc))
    assert not rp.salvage()
    assert "encrypted folder" in calls["error"][-1]
    rp.out_edit.setText(str(enc / "sub"))
    assert not rp.restore_snapshot()
    assert not record

    rp.out_edit.setText(str(out))
    assert rp.salvage()
    wait_for(lambda: rp._worker is None)
    assert record[-1][0] == "salvage" and "5/10" in rp.log.toPlainText()
    assert rp.restore_snapshot()
    wait_for(lambda: rp._worker is None)
    assert record[-1][:2] == ("snap", "s1")
    (tmp_path / "a.txt").write_bytes(b"AAAA")
    rp.orig_edit.setText(str(tmp_path / "a.txt"))
    rp.pair_edit.setText(str(enc / "a.txt.locked"))
    assert rp.break_crypto()
    wait_for(lambda: rp._worker is None)
    assert (out / "a.txt").read_bytes() == bytes(b ^ 1 for b in b"1234")
    w.close()


# ---------------------------------------------------------------- settings, CLI

def test_settings_save_and_masked_key(tmp_path):
    from PySide6.QtWidgets import QLineEdit

    w = make_window(tmp_path)
    sp = w.settings_page
    assert sp.vt_key.echoMode() == QLineEdit.EchoMode.Password
    sp.vt_key.setText("abc123")
    sp.threshold.setValue(70)
    sp.save()
    from waregone.gui.settings import Settings

    again = Settings(tmp_path / "gui.json")
    assert again.get("vt_api_key") == "abc123" and again.get("threshold") == 70
    w.close()


def test_settings_default_path_uses_env(tmp_path, isolated_home):
    from waregone.gui.settings import Settings

    s = Settings()
    s.set("theme", "dark")
    assert (isolated_home / "gui.json").exists()


def test_update_signatures_guarded_and_worker(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "waregone.detect.updates", None)
    w = make_window(tmp_path)
    assert not w.settings_page.update_btn.isEnabled()
    mod = types.ModuleType("waregone.detect.updates")

    def update_signatures(dest=None, sources=None, progress=None):
        progress("fetching")
        return {"rules": 2, "hashes": 3, "errors": []}

    mod.update_signatures = update_signatures
    monkeypatch.setitem(sys.modules, "waregone.detect.updates", mod)
    w.settings_page.refresh()
    assert w.settings_page.update_btn.isEnabled()
    assert w.settings_page.update_signatures()
    wait_for(lambda: w.settings_page._worker is None)
    assert "hashes: 3" in w.settings_page.update_log.toPlainText()
    w.close()


def test_themes_apply(qapp):
    from waregone.gui.theme import apply_theme

    for name in ("dark", "light", "system"):
        apply_theme(qapp, name)


def test_cli_registers_gui_command():
    from waregone import cli

    import argparse

    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd")
    cli._load_plugin_commands(sub)
    assert "gui" in sub.choices
