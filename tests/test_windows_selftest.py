"""Tests for `waregone selftest` (runs on Linux in CI; Windows-only checks must SKIP)."""
import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

from waregone import cli
from waregone.commands import selftest as st


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")


def test_check_names_are_unique():
    names = [n for n, _ in st.CHECKS]
    assert len(names) == len(set(names))


def test_report_and_cleanup(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    before = os.environ.get("WAREGONE_HOME")
    rep = st.run_checks(only=["environment", "scan_eicar", "quarantine_restore", "unicode_paths",
                              "long_path", "kernel_windows", "settings_file", "service_text",
                              "decoy_probe", "sensor_backends"])
    by = {r["name"]: r for r in rep["results"]}
    assert by["scan_eicar"]["status"] == "PASS"
    assert by["quarantine_restore"]["status"] == "PASS"
    assert by["unicode_paths"]["status"] == "PASS"
    assert by["service_text"]["status"] == "PASS"
    if sys.platform != "win32":
        assert by["long_path"]["status"] == "SKIP" and by["kernel_windows"]["status"] == "SKIP"
        assert by["decoy_probe"]["status"] == "SKIP"
    assert rep["summary"]["FAIL"] == 0 and rep["cleanup"] == "ok"
    assert not list(tmp_path.glob("waregone-selftest-*"))
    assert os.environ.get("WAREGONE_HOME") == before


def test_failure_is_reported_not_raised(monkeypatch):
    def boom(ctx):
        raise ValueError("broken")

    monkeypatch.setattr(st, "CHECKS", [("boom", boom), ("ok", lambda c: "fine")])
    rep = st.run_checks()
    assert [r["status"] for r in rep["results"]] == ["FAIL", "PASS"]
    assert "ValueError: broken" in rep["results"][0]["detail"]


def test_cli_json_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(st, "CHECKS", [("a", lambda c: "x"), ("b", lambda c: (_ for _ in ()).throw(st.Skip("no")))])
    assert cli.main(["selftest", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"] == {"PASS": 1, "FAIL": 0, "SKIP": 1}
    monkeypatch.setattr(st, "CHECKS", [("a", lambda c: 1 / 0)])
    assert cli.main(["selftest"]) == 1
    assert "[FAIL] a" in capsys.readouterr().out


def test_cli_unknown_check(capsys):
    assert cli.main(["selftest", "--only", "nope"]) == 2


def test_monitor_and_process_checks_pass_here():
    pytest.importorskip("watchdog")
    pytest.importorskip("psutil")
    rep = st.run_checks(only=["monitor_eicar", "monitor_canary", "monitor_mass_encryption",
                              "process_suspend_resume"])
    bad = [r for r in rep["results"] if r["status"] == "FAIL"]
    assert not bad, bad


def test_eicar_blocked_by_antivirus_is_skip(tmp_path, monkeypatch):
    def deny(self, data):
        raise PermissionError(13, "virus detected")

    monkeypatch.setattr(Path, "write_bytes", deny)
    with pytest.raises(st.Skip):
        st._write_eicar(tmp_path / "e.com")
