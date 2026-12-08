"""Desktop-app packaging helpers: elevation commands, root helper sensor, system helper."""
from __future__ import annotations

import json
import sys
import time

import pytest

from waregone import elevate
from waregone.sensor.helper import HelperSensor
from waregone.system import SystemFinding, SystemReport


def test_self_command_source_and_frozen(monkeypatch):
    assert elevate.self_command(["system"]) == [sys.executable, "-m", "waregone", "system"]
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert elevate.self_command(["system"]) == [sys.executable, "system"]


@pytest.mark.skipif(sys.platform == "win32", reason="pkexec is Linux only")
def test_elevated_command_uses_pkexec_and_keeps_home(monkeypatch, tmp_path):
    monkeypatch.setattr(elevate, "is_elevated", lambda: False)
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path))
    cmd = elevate.elevated_command(["sensor", "--json"])
    assert cmd[:3] == ["pkexec", "env", f"WAREGONE_HOME={tmp_path}"]
    assert cmd[-2:] == ["sensor", "--json"]
    monkeypatch.setattr(elevate, "is_elevated", lambda: True)
    assert elevate.elevated_command(["x"])[0] != "pkexec"


def test_report_round_trip():
    rep = SystemReport(findings=[SystemFinding("kernel", "malicious", "Hidden PID 4242", pid=4242, score=90)],
                       notes=["n"], checks_run=["kernel"], elevated=True)
    back = SystemReport.from_dict(json.loads(json.dumps(rep.to_dict())))
    assert back.to_dict() == rep.to_dict()
    assert back.flagged[0].pid == 4242


FAKE_HELPER = r'''
import json, sys
print(json.dumps({"kind": "hidden_process", "pid": 4242, "name": "evil", "severity": "malicious",
                  "detail": "x", "unknown_field": 1}), flush=True)
print("not json", flush=True)
sys.stdin.read()          # like --stop-on-stdin-close
'''


def _wait(cond, t=10.0):
    end = time.time() + t
    while time.time() < end and not cond():
        time.sleep(0.05)
    return cond()


def test_helper_sensor_reads_events_and_stops_on_close():
    got = []
    s = HelperSensor(cmd=[sys.executable, "-c", FAKE_HELPER])
    s.start(got.append)
    assert _wait(lambda: got)
    assert got[0].kind == "hidden_process" and got[0].pid == 4242 and got[0].severity == "malicious"
    s.stop()
    assert not s.running
    assert s.proc.returncode == 0
    assert len(got) == 1               # no error event after a normal stop


def test_helper_sensor_reports_cancelled_password():
    got = []
    s = HelperSensor(cmd=[sys.executable, "-c", "import sys; sys.exit(126)"])
    s.start(got.append)
    assert _wait(lambda: got)
    assert got[0].kind == "error" and "cancelled" in got[0].detail
    s.stop()


def test_sensor_cli_stops_on_stdin_close(monkeypatch):
    import io
    import threading

    from waregone.commands import sensor as cmd
    from waregone.sensor import base

    class Dummy(base.KernelSensor):
        name = "dummy"

        def _run(self, emit):
            self._stop.wait()

    monkeypatch.setattr("waregone.sensor.open_sensor", lambda *_a, **_k: Dummy())
    r, w = __import__("os").pipe()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.FileIO(r, "rb")))
    a = type("A", (), dict(list=False, backend="auto", all=False, json=True, duration=0,
                           stop_on_stdin_close=True))()
    out = []
    t = threading.Thread(target=lambda: out.append(cmd.run(a)), daemon=True)
    t.start()
    time.sleep(0.3)
    assert t.is_alive()
    __import__("os").close(w)
    t.join(5)
    assert out == [0]


def test_run_system_helper_parses_cli_json():
    pytest.importorskip("PySide6")
    from waregone.gui.pages.system import run_system_helper
    rep = run_system_helper(elevate.self_command(["system", "--json", "--no-kernel", "--no-processes"]))
    assert isinstance(rep, SystemReport) and rep.findings == []
    with pytest.raises(RuntimeError, match="No administrator rights"):
        run_system_helper([sys.executable, "-c", "import sys; sys.exit(126)"])


def test_system_page_admin_mode(qapp_env, monkeypatch):
    from waregone.gui.pages import system as page_mod
    page = qapp_env
    if sys.platform == "win32":
        pytest.skip("Linux helper mode")
    monkeypatch.setattr(page, "elevated", False)
    page.cb_admin.setEnabled(True)
    page.cb_admin.setChecked(True)
    assert page.use_helper
    cmd = page.helper_system_command(dict(kernel=True, processes=False, ports=True, probe=False,
                                          probe_seconds=5.0))
    assert "--no-processes" in cmd and "--ports" in cmd and "--no-kernel" not in cmd
    assert "pkexec" in page.sensor_status.text()
    seen = {}

    class FakeHelper:
        name = "helper"
        running = True

        def start(self, cb):
            seen["started"] = True

        def stop(self):
            seen["stopped"] = True

    monkeypatch.setattr("waregone.sensor.helper.HelperSensor", FakeHelper)
    assert page.toggle_sensor() is True and seen.get("started")
    page.stop_sensor()
    assert seen.get("stopped")
    page.cb_admin.setChecked(False)
    assert not page.use_helper
    del page_mod


@pytest.fixture
def qapp_env(tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path))
    from PySide6.QtWidgets import QApplication

    from waregone.gui.pages.system import SystemPage
    from waregone.gui.settings import Settings
    app = QApplication.instance() or QApplication([])  # noqa: F841
    page = SystemPage(Settings(tmp_path / "gui.json"))
    yield page
    page.shutdown()
