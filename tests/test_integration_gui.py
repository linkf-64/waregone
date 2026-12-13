"""Integration: the GUI against the real realtime and recovery modules (not fakes)."""
import os
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
pytest.importorskip("watchdog")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from waregone import ransomware  # noqa: E402
from waregone.scanner import EICAR  # noqa: E402


def _wait(cond, secs):
    end = time.time() + secs
    while time.time() < end and not cond():
        loop = QEventLoop()
        QTimer.singleShot(50, loop.quit)
        loop.exec()
    return cond()


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))
    import waregone.gui.dialogs as dialogs
    errors = []
    monkeypatch.setattr(dialogs, "error", lambda _w, t, m: errors.append((t, m)))
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    QApplication.instance() or QApplication([])
    from waregone.gui.mainwindow import MainWindow
    w = MainWindow()
    w.errors = errors
    yield w
    w.realtime.shutdown()
    w.deleteLater()


def test_gui_realtime_with_real_monitor(window, tmp_path):
    rt = window.realtime
    assert rt.available
    watch = tmp_path / "watch"
    watch.mkdir()
    rt.paths.addItem(str(watch))
    rt.auto_q.setChecked(True)
    rt.canaries.setChecked(True)
    assert rt.start_protection()
    assert _wait(lambda: rt.running, 10)
    (watch / "eicar.com").write_bytes(EICAR)
    assert _wait(lambda: rt.event_count() >= 1 and not (watch / "eicar.com").exists(), 15)
    rt.stop_protection()
    assert _wait(lambda: not rt.running and not rt.busy, 10)
    assert not any("canary" in p.name for p in watch.iterdir())


def test_gui_recovery_break_uses_real_breakers(window, tmp_path):
    rp = window.recovery
    assert rp._api and rp._api.breakers
    enc, out = tmp_path / "enc", tmp_path / "out"
    enc.mkdir()
    key = b"K3y!xyz"
    pdf = b"%PDF-1.7\n" + os.urandom(3000)
    png = b"\x89PNG\r\n\x1a\n" + os.urandom(2000)
    (enc / "a.pdf.wncry").write_bytes(ransomware.xor_decrypt(pdf, key))
    (enc / "b.png.wncry").write_bytes(ransomware.xor_decrypt(png, key))
    (enc / "@Please_Read_Me@.txt").write_text("your files have been encrypted! Wana Decrypt0r")
    orig = tmp_path / "a.pdf"
    orig.write_bytes(pdf)

    rp.enc_edit.setText(str(enc))
    assert rp.analyze()
    assert _wait(lambda: rp.plan_result is not None and rp._worker is None, 30)

    rp.out_edit.setText(str(enc))
    assert rp.break_crypto() is False  # output = encrypted folder is refused

    rp.out_edit.setText(str(out))
    rp.orig_edit.setText(str(orig))
    rp.pair_edit.setText(str(enc / "a.pdf.wncry"))
    assert rp.break_crypto()
    assert _wait(lambda: (out / "b.png").exists() and rp._worker is None, 30)
    assert (out / "b.png").read_bytes() == png
    # The ransom note does not have the appended extension, so it is not "decrypted".
    assert sorted(p.name for p in out.rglob("*") if p.is_file()) == ["a.pdf", "b.png"]


def test_gui_system_check_page(window, monkeypatch):
    from waregone.system.report import SystemFinding, SystemReport
    import waregone.system as system
    sp = window.system
    assert window.pages.index(sp) == 5
    rep = SystemReport(findings=[
        SystemFinding("masquerade", "malicious", "Process svch0st.exe (PID 9) poses as another program",
                      "Name imitates svchost.exe", pid=9, path=r"C:\Users\x\svch0st.exe"),
        SystemFinding("kernel", "info", "Kernel is tainted", "W")], notes=["test note"])
    seen = {}
    monkeypatch.setattr(system, "run_checks", lambda **k: (seen.update(k), rep)[1])
    sp.cb_probe.setChecked(True)
    assert sp.run_check()
    assert _wait(lambda: not sp.busy and sp.report is rep, 10)
    assert seen["probe"] is True and seen["kernel"] is True
    assert sp.table.rowCount() == 2 and sp.table.item(0, 0).text() == "malicious"
    assert sp.table.item(0, 1).text() == "Poses as another app"
    assert "1 threat" in sp.status.text() and "test note" in sp.notes.text()


def test_gui_system_check_real_process_scan(window):
    sp = window.system
    sp.cb_kernel.setChecked(False)
    assert sp.run_check()
    assert _wait(lambda: not sp.busy and sp.report is not None, 30)
    assert sp.report.checks_run == ["processes"]


def test_gui_live_sensor_with_fake_backend(window, monkeypatch):
    import waregone.sensor as S
    from waregone.sensor.base import KernelSensor
    from waregone.sensor.events import SensorEvent

    class Fake(KernelSensor):
        name = "fake"
        platform = "linux"           # the test events are Linux paths

        @classmethod
        def available(cls):
            return True, ""

        def _run(self, emit):
            emit(SensorEvent("process_start", 900, 1, "sshd", "/dev/shm/sshd"))   # -> suspicious_exec
            emit(SensorEvent("process_start", 901, 1, "ls", "/usr/bin/ls"))
            self._stop.wait()

    monkeypatch.setattr(S, "_backend_classes", lambda p: [("fake", lambda: Fake)])
    sp = window.system
    sp._update_sensor_status()
    assert "Available: fake" in sp.sensor_status.text()
    assert sp.toggle_sensor() and sp.sensor_running
    assert _wait(lambda: len(sp.sensor_events) >= 1, 10)
    assert sp.table.item(0, 2).text().startswith("suspicious_exec") and sp.table.item(0, 1).text() == "Live kernel sensor"
    sp.copy_selected()
    from PySide6.QtGui import QGuiApplication
    assert '"kind": "suspicious_exec"' in QGuiApplication.clipboard().text()
    assert sp.toggle_sensor() is False and not sp.sensor_running


def test_gui_sensor_unavailable_shows_reason(window, monkeypatch):
    import waregone.sensor as S
    from waregone.sensor.base import KernelSensor

    class Off(KernelSensor):
        name = "off"

        @classmethod
        def available(cls):
            return False, "needs root"

    monkeypatch.setattr(S, "_backend_classes", lambda p: [("off", lambda: Off)])
    sp = window.system
    sp._update_sensor_status()
    assert "needs root" in sp.sensor_status.text()
    assert sp.toggle_sensor() is False
    assert window.errors and "needs root" in window.errors[-1][1]
